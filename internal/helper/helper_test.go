package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

type memAudit struct{ n int }

func (m *memAudit) AppendHistory(any) error { m.n++; return nil }

type henv struct {
	t    *testing.T
	root string
	logs string
	proc string
	p    *Processor
	seq  int
}

func newHenv(t *testing.T) *henv {
	t.Helper()
	root, _ := filepath.EvalSymlinks(t.TempDir())
	e := &henv{t: t, root: root, logs: filepath.Join(root, "log"), proc: filepath.Join(root, "proc")}
	for _, d := range []string{e.logs, e.proc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Cleanup.Logs.Directories = []string{e.logs}
	cfg.Cleanup.Diagnostics.Directories = nil
	cfg.Cleanup.Journal.Enabled = false
	cfg.Cleanup.PackageCache.Enabled = false
	cfg.Cleanup.DockerLogs.Enabled = false
	cfg.RemoteCleanup.Enabled = true
	cfg.RemoteCleanup.AllowedCategories = []string{"logs"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := Dirs{Base: filepath.Join(root, "helper")}
	if err := Init(d, -1); err != nil {
		t.Fatal(err)
	}
	e.p = &Processor{Dirs: d, Cfg: cfg, Audit: &memAudit{}, LockPath: filepath.Join(root, "cleanup.lock"), RequestUID: os.Getuid(), OutGID: -1,
		NewScanner: func(c *config.Config) *cleanup.Scanner {
			s := cleanup.NewScanner(c)
			s.ProcRoot = e.proc
			s.LookPath = func(string) (string, error) { return "", errors.New("not installed") }
			s.Run = func(context.Context, time.Duration, string, ...string) (string, error) {
				t.Fatal("no command may run")
				return "", nil
			}
			return s
		}}
	return e
}

func jobID(n int) string { return fmt.Sprintf("%032x", n) }

func (e *henv) file(name string, ageDays int) string {
	p := filepath.Join(e.logs, name)
	if err := os.WriteFile(p, []byte(strings.Repeat("x", 1000)), 0o644); err != nil {
		e.t.Fatal(err)
	}
	old := time.Now().Add(-time.Duration(ageDays) * 24 * time.Hour)
	_ = os.Chtimes(p, old, old)
	return p
}

func (e *henv) submitRaw(job string, body string) {
	e.t.Helper()
	e.seq++
	name := fmt.Sprintf("req-%d-%s.json", time.Now().UnixNano()+int64(e.seq), job)
	if err := os.WriteFile(filepath.Join(e.p.Dirs.Requests(), name), []byte(body), 0o640); err != nil {
		e.t.Fatal(err)
	}
}

func (e *henv) submit(r Request) {
	b, _ := json.Marshal(r)
	e.submitRaw(r.JobID, string(b))
}

func (e *henv) run() {
	e.t.Helper()
	if _, err := e.p.ProcessAll(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *henv) result(job string) *Response {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.p.Dirs.Out(), job+".json"))
	if err != nil {
		e.t.Fatalf("no result for %s: %v", job, err)
	}
	var r Response
	if err := json.Unmarshal(b, &r); err != nil {
		e.t.Fatal(err)
	}
	return &r
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestScanThenCleanup(t *testing.T) {
	e := newHenv(t)
	old := e.file("app.log.2.gz", 90)
	active := e.file("app.log", 90)
	scan := jobID(1)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	r := e.result(scan)
	if r.State != StateCompleted || r.Scan == nil || r.Scan.SafeItems != 1 || r.Scan.RecoverableBytes != 1000 {
		t.Fatalf("scan: %+v %+v", r, r.Scan)
	}
	if !exists(old) {
		t.Fatal("a scan deleted something")
	}
	if r.Scan.OpenIndexComplete != true || len(r.Scan.Candidates) == 0 {
		t.Fatalf("scan report: %+v", r.Scan)
	}
	clean := jobID(2)
	e.submit(Request{Version: 1, JobID: clean, Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}})
	e.run()
	c := e.result(clean)
	if c.State != StateCompleted || c.Run == nil || c.Run.Deleted != 1 || c.Run.ReclaimedBytes != 1000 || exists(old) || !exists(active) {
		t.Fatalf("cleanup: %+v %+v", c, c.Run)
	}
	// The plan is single-use.
	again := jobID(3)
	e.submit(Request{Version: 1, JobID: again, Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}})
	e.run()
	if a := e.result(again); a.State != StateFailed || !strings.Contains(a.Error, "already used") {
		t.Fatalf("reused plan: %+v", a)
	}
}

func TestReplayedJobIsNotExecutedTwice(t *testing.T) {
	e := newHenv(t)
	e.file("a.log.1", 90)
	scan := jobID(10)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	clean := jobID(11)
	req := Request{Version: 1, JobID: clean, Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}}
	e.submit(req)
	e.run()
	first, _ := os.ReadFile(filepath.Join(e.p.Dirs.Out(), clean+".json"))
	// New scan, then replay the same cleanup job id: ignored, original result untouched.
	b := e.file("b.log.1", 90)
	e.submit(Request{Version: 1, JobID: jobID(12), Op: OpScan})
	e.run()
	e.submit(Request{Version: 1, JobID: clean, Op: OpCleanup, ScanID: jobID(12), Categories: []string{"logs"}})
	e.run()
	after, _ := os.ReadFile(filepath.Join(e.p.Dirs.Out(), clean+".json"))
	if string(first) != string(after) || !exists(b) {
		t.Fatal("replayed job was executed")
	}
}

func TestRefusals(t *testing.T) {
	e := newHenv(t)
	f := e.file("a.log.1", 90)
	scan := jobID(20)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	cases := map[string]string{
		jobID(21): fmt.Sprintf(`{"version":1,"job_id":%q,"op":"cleanup","scan_id":%q,"categories":["docker_logs"]}`, jobID(21), scan),
		jobID(22): fmt.Sprintf(`{"version":1,"job_id":%q,"op":"cleanup","scan_id":%q,"categories":["diagnostics"]}`, jobID(22), scan),
		jobID(23): fmt.Sprintf(`{"version":1,"job_id":%q,"op":"cleanup","scan_id":%q,"categories":["logs"],"paths":["/etc"]}`, jobID(23), scan),
		jobID(24): fmt.Sprintf(`{"version":1,"job_id":%q,"op":"exec","command":"rm -rf /"}`, jobID(24)),
		jobID(25): fmt.Sprintf(`{"version":1,"job_id":%q,"op":"cleanup","scan_id":"../../etc/passwd","categories":["logs"]}`, jobID(25)),
		jobID(26): fmt.Sprintf(`{"version":1,"job_id":%q,"op":"cleanup","scan_id":%q,"categories":["logs"]}`, jobID(99), scan), // name/body mismatch
		jobID(27): `not json`,
		jobID(28): fmt.Sprintf(`{"version":1,"job_id":%q,"op":"cleanup","scan_id":%q,"categories":["logs"]}`, jobID(28), jobID(77)), // unknown scan
	}
	for job, body := range cases {
		e.submitRaw(job, body)
	}
	e.run()
	for job := range cases {
		if r := e.result(job); r.State != StateFailed {
			t.Fatalf("%s accepted: %+v", job, r)
		}
	}
	if !exists(f) {
		t.Fatal("a refused request deleted something")
	}
	// A request from another user, a symlink and a hard link are refused too.
	target := filepath.Join(e.root, "target.json")
	_ = os.WriteFile(target, []byte(fmt.Sprintf(`{"version":1,"job_id":%q,"op":"scan"}`, jobID(30))), 0o644)
	_ = os.Symlink(target, filepath.Join(e.p.Dirs.Requests(), "req-1-"+jobID(30)+".json"))
	_ = os.Link(target, filepath.Join(e.p.Dirs.Requests(), "req-2-"+jobID(31)+".json"))
	e.p.RequestUID = os.Getuid() + 1
	e.submit(Request{Version: 1, JobID: jobID(32), Op: OpScan})
	e.run()
	for _, j := range []int{30, 31, 32} {
		if r := e.result(jobID(j)); r.State != StateFailed {
			t.Fatalf("job %d accepted: %+v", j, r)
		}
	}
	if !exists(target) {
		t.Fatal("symlink target removed")
	}
	entries, _ := os.ReadDir(e.p.Dirs.Requests())
	if len(entries) != 0 {
		t.Fatalf("requests left behind: %v", entries)
	}
}

func TestDisabledAndExpired(t *testing.T) {
	e := newHenv(t)
	f := e.file("a.log.1", 90)
	scan := jobID(40)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	now := time.Now()
	e.p.Now = func() time.Time { return now.Add(31 * time.Minute) }
	e.submit(Request{Version: 1, JobID: jobID(41), Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}})
	e.run()
	if r := e.result(jobID(41)); r.State != StateFailed || !strings.Contains(r.Error, "older than") || !exists(f) {
		t.Fatalf("expired scan: %+v", r)
	}
	e.p.Now = nil
	e.p.Cfg.RemoteCleanup.Enabled = false
	e.submit(Request{Version: 1, JobID: jobID(42), Op: OpScan})
	e.run()
	if r := e.result(jobID(42)); r.State != StateFailed || !strings.Contains(r.Error, "disabled") {
		t.Fatalf("disabled: %+v", r)
	}
}

func TestCancelBeforeStart(t *testing.T) {
	e := newHenv(t)
	f := e.file("a.log.1", 90)
	scan := jobID(50)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	clean := jobID(51)
	e.submit(Request{Version: 1, JobID: clean, Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}})
	_ = os.WriteFile(filepath.Join(e.p.Dirs.Requests(), "cancel-"+clean), nil, 0o640)
	e.run()
	if r := e.result(clean); r.State != StateCancelled || !exists(f) {
		t.Fatalf("cancel: %+v", r)
	}
}

func TestChangedAfterScanIsSkippedRemotely(t *testing.T) {
	e := newHenv(t)
	f := e.file("a.log.1", 90)
	scan := jobID(60)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	_ = os.WriteFile(f, []byte("rewritten"), 0o644)
	e.submit(Request{Version: 1, JobID: jobID(61), Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}})
	e.run()
	r := e.result(jobID(61))
	if r.State != StateCompleted || r.Run.Deleted != 0 || r.Run.Skipped != 1 || !exists(f) {
		t.Fatalf("changed file: %+v %+v", r, r.Run)
	}
}

func TestRefuseAnswersEveryRequestWithoutTheConfiguration(t *testing.T) {
	e := newHenv(t)
	old := e.file("app.log.1", 90)
	scanJob, cleanJob := jobID(201), jobID(202)
	e.submit(Request{Version: 1, JobID: scanJob, Op: OpScan})
	e.submit(Request{Version: 1, JobID: cleanJob, Op: OpCleanup, ScanID: jobID(200), Categories: []string{"logs"}})
	e.p.Cfg = nil // refuse mode must never read it
	e.p.Refuse = "config.yaml must be owned by root and not writable by group or others"
	e.run()
	for _, j := range []string{scanJob, cleanJob} {
		r := e.result(j)
		if r == nil || r.State != StateFailed || !strings.Contains(r.Error, "refused to run") {
			t.Fatalf("%s: %+v", j, r)
		}
	}
	if left, _ := os.ReadDir(e.p.Dirs.Requests()); len(left) != 0 {
		t.Fatalf("spool not emptied: %d", len(left))
	}
	if !exists(old) {
		t.Fatal("a refused helper deleted a file")
	}
	// Once the configuration is fixed, the refused jobs can't be replayed: they are in the ledger.
	e.p.Refuse = ""
	e.p.Cfg = newHenv(t).p.Cfg
	e.submit(Request{Version: 1, JobID: scanJob, Op: OpScan})
	before := e.result(scanJob)
	e.run()
	if after := e.result(scanJob); after.State != StateFailed || after.Error != before.Error {
		t.Fatalf("refused job ran after the fix: %+v", after)
	}
}

// Scan-only mode: a scan reports every class and changes nothing; a cleanup is refused even for a fresh, valid scan.
func TestScanOnlyModeScansButNeverCleans(t *testing.T) {
	e := newHenv(t)
	e.p.Cfg.RemoteCleanup.AllowedCategories = []string{}
	if err := e.p.Cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	old := e.file("app.log.2.gz", 90)
	active := e.file("app.log", 90)
	e.file("wtmp.1", 90)             // PROTECTED: rotated login records
	hard := e.file("hard.log.1", 90) // REVIEW_REQUIRED: a second name for the same data
	if err := os.Link(hard, filepath.Join(e.logs, "hard-copy.data")); err != nil {
		t.Fatal(err)
	}
	held := e.file("held.log.1", 90) // IN_USE: open by a (fake) process
	if err := os.MkdirAll(filepath.Join(e.proc, "4242", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(held, filepath.Join(e.proc, "4242", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	before := treeState(t, e.logs)
	scan := jobID(301)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	r := e.result(scan)
	if r.State != StateCompleted || r.Scan == nil || r.Scan.SafeItems != 1 || len(r.Scan.AllowedCategories) != 0 {
		t.Fatalf("scan: %+v %+v", r, r.Scan)
	}
	classes := map[string]bool{}
	for _, c := range r.Scan.Candidates {
		classes[c.Classification] = true
	}
	if !classes["SAFE_TO_CLEAN"] || !classes["PROTECTED"] || !classes["REVIEW_REQUIRED"] || !classes["IN_USE"] {
		t.Fatalf("classes reported: %v", classes)
	}
	for _, j := range []string{jobID(302), jobID(303)} {
		e.submit(Request{Version: 1, JobID: j, Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}})
		e.run()
		if c := e.result(j); c.State != StateFailed || !strings.Contains(c.Error, "scans only") || c.Run != nil {
			t.Fatalf("cleanup in scan-only mode: %+v", c)
		}
	}
	if after := treeState(t, e.logs); after != before || !exists(old) || !exists(active) {
		t.Fatalf("scan-only run changed the scope:\n%s\n---\n%s", before, after)
	}
}

// treeState is a fingerprint of a directory tree: names, sizes, modes and modification times.
func treeState(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %d %v %d\n", p, fi.Size(), fi.Mode(), fi.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestManualSelectionIsAuthorizedByTheHelpersOwnConfiguration(t *testing.T) {
	e := newHenv(t)
	recent := e.file("app.log.1", 2)
	safe := e.file("app.log.2.gz", 90)

	// Configuration off: recent files aren't even listed, and confirmations are refused outright.
	scan := jobID(10)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	for _, c := range e.result(scan).Scan.Candidates {
		if c.ManuallySelectable || c.Resource == recent {
			t.Fatalf("listed without allow_manual_selection: %+v", c)
		}
	}
	forged := jobID(11)
	e.submit(Request{Version: 1, JobID: forged, Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}, Items: []string{"0123456789ab"}, ConfirmReview: true})
	e.run()
	if r := e.result(forged); r.State != StateFailed || !strings.Contains(r.Error, "allow_manual_selection") {
		t.Fatalf("confirmation accepted while disabled: %+v", r)
	}

	// Configuration on: the item is offered with its risk, and deleted only when selected and confirmed.
	e.p.Cfg.RemoteCleanup.AllowManualSelection = true
	scan = jobID(12)
	e.submit(Request{Version: 1, JobID: scan, Op: OpScan})
	e.run()
	var id string
	for _, c := range e.result(scan).Scan.Candidates {
		if c.Resource == recent {
			if !c.ManuallySelectable || c.Risk != "caution" || c.Classification != "REVIEW_REQUIRED" {
				t.Fatalf("recent file view: %+v", c)
			}
			id = c.ID
		}
	}
	if id == "" {
		t.Fatal("recent file not offered")
	}
	run := jobID(13)
	e.submit(Request{Version: 1, JobID: run, Op: OpCleanup, ScanID: scan, Categories: []string{"logs"}, Items: []string{id}, ConfirmReview: true})
	e.run()
	r := e.result(run)
	if r.State != StateCompleted || r.Run.Deleted != 1 || exists(recent) || !exists(safe) {
		t.Fatalf("manual run: %+v %+v", r, r.Run)
	}
}

func TestManualSelectionRequestShape(t *testing.T) {
	base := Request{Version: 1, JobID: jobID(1), Op: OpCleanup, ScanID: jobID(2), Categories: []string{"logs"}}
	bad := map[string]func(r *Request){
		"path instead of id": func(r *Request) { r.Items = []string{"/etc/passwd"} },
		"duplicate id":       func(r *Request) { r.Items = []string{"0123456789ab", "0123456789ab"} },
		"too many": func(r *Request) {
			for i := 0; i <= MaxSelectedItems; i++ {
				r.Items = append(r.Items, fmt.Sprintf("%012x", i))
			}
		},
		"confirmation without ids": func(r *Request) { r.ConfirmReview = true },
		"high risk without review": func(r *Request) { r.Items = []string{"0123456789ab"}; r.ConfirmHighRisk = true },
		"scan with items":          func(r *Request) { r.Op, r.ScanID, r.Categories, r.Items = OpScan, "", nil, []string{"0123456789ab"} },
	}
	for name, mutate := range bad {
		r := base
		mutate(&r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := base
	ok.Items, ok.ConfirmReview, ok.ConfirmHighRisk = []string{"0123456789ab"}, true, true
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Withdrawing a request and the helper taking it are exclusive: a withdrawn request never runs, and a request the
// helper already took can't be withdrawn (its result will appear).
func TestWithdrawAndClaimAreExclusive(t *testing.T) {
	e := newHenv(t)
	cl := &Client{Dirs: e.p.Dirs}
	a, b := jobID(71), jobID(72)
	if err := cl.Submit(&Request{Version: 1, Op: OpScan, JobID: a}); err != nil {
		t.Fatal(err)
	}
	if ok, err := cl.Withdraw(a); !ok || err != nil {
		t.Fatalf("withdraw queued: %v %v", ok, err)
	}
	e.run()
	if exists(filepath.Join(e.p.Dirs.Out(), a+".json")) {
		t.Fatal("a withdrawn request ran")
	}
	if err := cl.Submit(&Request{Version: 1, Op: OpScan, JobID: b}); err != nil {
		t.Fatal(err)
	}
	e.run()
	if ok, _ := cl.Withdraw(b); ok {
		t.Fatal("a request the helper already took was reported withdrawn")
	}
	if r := e.result(b); r.State != StateCompleted {
		t.Fatalf("taken request: %+v", r)
	}
	if names, _ := os.ReadDir(e.p.Dirs.Requests()); len(names) != 0 {
		t.Fatalf("spool not empty: %v", names)
	}
}

func TestRotationIsGatedAndAPreviewIsUsedOnce(t *testing.T) {
	e := newHenv(t)
	e.p.NewRotationEnv = func(c *config.Config, journal bool) *cleanup.RotationEnv {
		env := cleanup.NewRotationEnv(c, journal)
		env.ProcRoot = e.proc
		env.NginxPidFiles = []string{filepath.Join(e.root, "none.pid")}
		env.LookPath = func(string) (string, error) { return "", errors.New("not installed") }
		env.Signal = nil
		return env
	}
	// Disabled in the configuration: refused before anything is inspected.
	off := jobID(1)
	e.submit(Request{Version: 1, JobID: off, Op: OpRotatePreview})
	e.run()
	if r := e.result(off); r.State != StateFailed || !strings.Contains(r.Error, "allow_log_rotation") {
		t.Fatalf("disabled: %+v", r)
	}
	e.p.Cfg.RemoteCleanup.AllowLogRotation = true
	prev := jobID(2)
	e.submit(Request{Version: 1, JobID: prev, Op: OpRotatePreview})
	e.run()
	r := e.result(prev)
	if r.State != StateCompleted || r.Rotation == nil || len(r.Rotation.Services) < 3 || len(r.Rotation.Actions) != 0 {
		t.Fatalf("preview: %+v %+v", r, r.Rotation)
	}
	// Without the confirmation, with categories or with a path-like id: rejected by validation.
	for i, bad := range []string{
		`{"version":1,"job_id":"` + jobID(3) + `","op":"rotate","scan_id":"` + prev + `"}`,
		`{"version":1,"job_id":"` + jobID(4) + `","op":"rotate","scan_id":"` + prev + `","confirm_rotate":true,"categories":["logs"]}`,
		`{"version":1,"job_id":"` + jobID(5) + `","op":"rotate","scan_id":"../x","confirm_rotate":true}`,
		`{"version":1,"job_id":"` + jobID(6) + `","op":"cleanup","scan_id":"` + prev + `","categories":["logs"],"confirm_rotate":true}`,
	} {
		e.submitRaw(jobID(3+i), bad)
		e.run()
		if r := e.result(jobID(3 + i)); r.State != StateFailed || !strings.Contains(r.Error, "invalid request") {
			t.Errorf("case %d accepted: %+v", i, r)
		}
	}
	run := jobID(10)
	e.submit(Request{Version: 1, JobID: run, Op: OpRotate, ScanID: prev, ConfirmRotate: true})
	e.run()
	if r := e.result(run); r.State != StateCompleted || r.RotationRun == nil {
		t.Fatalf("rotate: %+v", r)
	}
	again := jobID(11)
	e.submit(Request{Version: 1, JobID: again, Op: OpRotate, ScanID: prev, ConfirmRotate: true})
	e.run()
	if r := e.result(again); r.State != StateFailed || !strings.Contains(r.Error, "already used") {
		t.Fatalf("a preview was used twice: %+v", r)
	}
}
