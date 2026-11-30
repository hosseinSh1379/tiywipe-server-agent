package cleanup

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
)

// All tests use synthetic files in t.TempDir() and a fake /proc. Nothing outside the temp directory is touched.

type memAudit struct{ records []any }

func (m *memAudit) AppendHistory(v any) error { m.records = append(m.records, v); return nil }

type env struct {
	t      *testing.T
	root   string // temp root
	logs   string // log scope
	tmp    string // temporary-files scope
	proc   string // fake /proc
	cfg    *config.Config
	audit  *memAudit
	lock   string
	future time.Duration
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	root, _ = filepath.EvalSymlinks(root)
	e := &env{t: t, root: root, logs: filepath.Join(root, "log"), tmp: filepath.Join(root, "tmp"),
		proc: filepath.Join(root, "proc"), audit: &memAudit{}, lock: filepath.Join(root, "cleanup.lock")}
	for _, d := range []string{e.logs, e.tmp, e.proc} {
		must(t, os.MkdirAll(d, 0o755))
	}
	cfg := config.Defaults()
	cfg.Cleanup.Logs.Directories = []string{e.logs}
	cfg.Cleanup.TemporaryFiles.Directories = []string{e.tmp}
	cfg.Cleanup.Diagnostics.Directories = nil
	cfg.Cleanup.Journal.Enabled = false
	cfg.Cleanup.PackageCache.Enabled = false
	cfg.Cleanup.DockerLogs.Enabled = false
	must(t, cfg.Validate())
	e.cfg = cfg
	return e
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// file creates a file with the given size and age (mtime).
func (e *env) file(path string, size int, ageDays int) string {
	e.t.Helper()
	must(e.t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(e.t, os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o644))
	old := time.Now().Add(-time.Duration(ageDays) * 24 * time.Hour)
	must(e.t, os.Chtimes(path, old, old))
	return path
}

func (e *env) scanner() *Scanner {
	s := NewScanner(e.cfg)
	s.ProcRoot = e.proc
	s.LookPath = func(string) (string, error) { return "", errors.New("not installed") }
	s.Run = func(context.Context, time.Duration, string, ...string) (string, error) {
		e.t.Fatal("no command may run in these tests")
		return "", nil
	}
	if e.future > 0 {
		s.Now = func() time.Time { return time.Now().Add(e.future) }
	}
	return s
}

// openByFakeProcess makes the fake /proc report path as open by pid 4242.
func (e *env) openByFakeProcess(path string) {
	fd := filepath.Join(e.proc, "4242", "fd")
	must(e.t, os.MkdirAll(fd, 0o755))
	must(e.t, os.Symlink(path, filepath.Join(fd, "3")))
}

func find(res *ScanResult, path string) *Candidate {
	for i := range res.Candidates {
		if res.Candidates[i].Resource == path {
			return &res.Candidates[i]
		}
	}
	return nil
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func TestScanClassifiesLogs(t *testing.T) {
	e := newEnv(t)
	oldRotated := e.file(filepath.Join(e.logs, "app", "app.log.3.gz"), 4096, 60)
	oldDated := e.file(filepath.Join(e.logs, "syslog-20250101"), 100, 90)
	recentRotated := e.file(filepath.Join(e.logs, "app", "app.log.1"), 100, 2)
	active := e.file(filepath.Join(e.logs, "app", "app.log"), 100, 60)
	wtmp := e.file(filepath.Join(e.logs, "wtmp.1"), 100, 90)
	auth := e.file(filepath.Join(e.logs, "auth.log.2.gz"), 100, 90)
	keyLike := e.file(filepath.Join(e.logs, "server.key.1"), 100, 90)
	journal := e.file(filepath.Join(e.logs, "journal", "system@x.journal"), 100, 90)

	res, err := e.scanner().Scan(context.Background())
	must(t, err)

	expect := map[string]Classification{oldRotated: Safe, oldDated: Safe, wtmp: Protected, auth: Review, keyLike: Protected}
	for path, want := range expect {
		c := find(res, path)
		if c == nil {
			t.Errorf("%s: not listed", path)
			continue
		}
		if c.Classification != want {
			t.Errorf("%s: classification %s, want %s (%s)", path, c.Classification, want, c.Reason)
		}
		if c.Reason == "" || c.Method == "" || c.ID == "" {
			t.Errorf("%s: reason/method/id missing: %+v", path, c)
		}
	}
	for _, path := range []string{recentRotated, active, journal} {
		if c := find(res, path); c != nil {
			t.Errorf("%s should not be a candidate, got %s", path, c.Classification)
		}
	}
	if c := find(res, oldRotated); c.RecoverableBytes <= 0 || c.AgeDays < 59 {
		t.Errorf("recoverable/age not computed: %+v", c)
	}
	if res.RecoverableBytes <= 0 || res.Totals[Safe] != 2 {
		t.Errorf("totals: %+v recoverable %d", res.Totals, res.RecoverableBytes)
	}
}

func TestLargeActiveLogIsReviewOnly(t *testing.T) {
	e := newEnv(t)
	e.cfg.Analysis.LargeFileMB = 1
	big := e.file(filepath.Join(e.logs, "huge.log"), 2<<20, 0)
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	c := find(res, big)
	if c == nil || c.Classification != Review || c.Method != MethodNone || !c.HasFlag(FlagActiveLog) {
		t.Fatalf("large active log: %+v", c)
	}
	e.cfg.Cleanup.Enabled = true
	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe})
	must(t, err)
	if !exists(big) || run.Deleted != 0 {
		t.Fatal("an active log was deleted")
	}
}

func TestSymlinksHardLinksAndOpenFilesAreNotSafe(t *testing.T) {
	e := newEnv(t)
	outside := e.file(filepath.Join(e.root, "outside", "precious.log.1"), 100, 90)
	link := filepath.Join(e.logs, "evil.log.1")
	must(t, os.Symlink(outside, link))
	hard := e.file(filepath.Join(e.logs, "hard.log.1"), 100, 90)
	must(t, os.Link(hard, filepath.Join(e.root, "outside", "hard-copy")))
	open := e.file(filepath.Join(e.logs, "open.log.1"), 100, 90)
	e.openByFakeProcess(open)

	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	if c := find(res, link); c == nil || c.Classification != Protected || !c.HasFlag(FlagSymlink) {
		t.Errorf("symlink: %+v", c)
	}
	if c := find(res, hard); c == nil || c.Classification != Review || !c.HasFlag(FlagHardLink) {
		t.Errorf("hard link: %+v", c)
	}
	if c := find(res, open); c == nil || c.Classification != InUse || !c.HasFlag(FlagOpen) {
		t.Errorf("open file: %+v", c)
	}

	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe})
	must(t, err)
	for _, p := range []string{outside, link, hard, open} {
		if !exists(p) {
			t.Errorf("%s was deleted", p)
		}
	}
	if run.Deleted != 0 {
		t.Errorf("deleted %d", run.Deleted)
	}
}

func TestSymlinkedDirectoryIsNotFollowed(t *testing.T) {
	e := newEnv(t)
	outsideDir := filepath.Join(e.root, "outside")
	victim := e.file(filepath.Join(outsideDir, "victim.log.1"), 100, 90)
	must(t, os.Symlink(outsideDir, filepath.Join(e.logs, "linkdir")))
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	if c := find(res, filepath.Join(e.logs, "linkdir", "victim.log.1")); c != nil {
		t.Fatalf("scan followed a directory symlink: %+v", c)
	}
	_, err = Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe})
	must(t, err)
	if !exists(victim) {
		t.Fatal("file behind a symlinked directory was deleted")
	}
}

func TestDryRunDeletesNothing(t *testing.T) {
	e := newEnv(t)
	f := e.file(filepath.Join(e.logs, "a.log.1"), 1000, 90)
	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeDryRun})
	must(t, err)
	if !exists(f) {
		t.Fatal("dry run deleted a file")
	}
	if run.WouldReclaimBytes <= 0 || run.Deleted != 0 || len(run.Outcomes) != 1 || run.Outcomes[0].Action != ActionWouldDelete {
		t.Fatalf("dry run result: %+v", run)
	}
	if len(e.audit.records) != 1 { // the run summary is still audited
		t.Fatalf("audit records: %d", len(e.audit.records))
	}
}

func TestSafeRunDeletesOnlySafeFilesAndAudits(t *testing.T) {
	e := newEnv(t)
	del1 := e.file(filepath.Join(e.logs, "a.log.1"), 1000, 90)
	del2 := e.file(filepath.Join(e.logs, "nested", "b.log.2.gz"), 1000, 90)
	keep := e.file(filepath.Join(e.logs, "a.log"), 1000, 90)
	keepRecent := e.file(filepath.Join(e.logs, "c.log.1"), 1000, 1)
	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe})
	must(t, err)
	if exists(del1) || exists(del2) {
		t.Error("safe candidates were not deleted")
	}
	if !exists(keep) || !exists(keepRecent) {
		t.Error("a non-candidate was deleted")
	}
	if !exists(filepath.Join(e.logs, "nested")) {
		t.Error("a directory was removed")
	}
	if run.Deleted != 2 || run.ReclaimedBytes <= 0 {
		t.Errorf("run: %+v", run)
	}
	items := 0
	for _, r := range e.audit.records {
		if it, ok := r.(ItemRecord); ok && it.Action == ActionDeleted {
			items++
		}
	}
	if items != 2 {
		t.Errorf("audit item records: %d", items)
	}
	if _, ok := e.audit.records[len(e.audit.records)-1].(*RunResult); !ok {
		t.Error("run summary not audited last")
	}
}

func TestTemporaryFilesUseRetentionAndSkipSystemEntries(t *testing.T) {
	e := newEnv(t)
	e.future = 30 * 24 * time.Hour // every file looks 30 days old (ctime can't be backdated)
	old := e.file(filepath.Join(e.tmp, "build-123", "obj.o"), 100, 0)
	sys := e.file(filepath.Join(e.tmp, "systemd-private-abc", "x"), 100, 0)
	sock := e.file(filepath.Join(e.tmp, ".X11-unix", "X0"), 10, 0)
	db := e.file(filepath.Join(e.tmp, "export.sql"), 10, 0)
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	if c := find(res, old); c == nil || c.Classification != Safe {
		t.Errorf("old temp file: %+v", c)
	}
	for _, p := range []string{sys, sock} {
		if c := find(res, p); c != nil {
			t.Errorf("%s should be skipped entirely", p)
		}
	}
	if c := find(res, db); c == nil || c.Classification != Protected {
		t.Errorf("database dump in tmp: %+v", c)
	}

	e.future = 0 // with the real clock nothing is old enough
	res, err = e.scanner().Scan(context.Background())
	must(t, err)
	if c := find(res, old); c != nil {
		t.Errorf("fresh temp file listed: %+v", c)
	}
}

func TestChangedFileIsRefusedAtDeletion(t *testing.T) {
	e := newEnv(t)
	f := e.file(filepath.Join(e.logs, "x.log.1"), 100, 90)
	s := e.scanner()
	res, err := s.Scan(context.Background())
	must(t, err)
	c := find(res, f)
	if c == nil || c.file == nil {
		t.Fatal("not a safe candidate")
	}
	// The file is rewritten between scan and deletion (TOCTOU).
	must(t, os.WriteFile(f, []byte("new contents"), 0o644))
	err = safefs.Remove(c.file.scopeRoot, c.file.scopeID, c.file.rel, c.file.expect)
	if !errors.Is(err, safefs.ErrChanged) {
		t.Fatalf("expected ErrChanged, got %v", err)
	}
	// Replaced by a different file with the same name.
	must(t, os.Remove(f))
	e.file(f, 100, 90)
	err = safefs.Remove(c.file.scopeRoot, c.file.scopeID, c.file.rel, c.file.expect)
	if !errors.Is(err, safefs.ErrChanged) {
		t.Fatalf("expected ErrChanged for a replaced file, got %v", err)
	}
	if !exists(f) {
		t.Fatal("changed file was deleted")
	}
}

func TestDirectorySwappedForSymlinkAfterScan(t *testing.T) {
	e := newEnv(t)
	f := e.file(filepath.Join(e.logs, "sub", "x.log.1"), 100, 90)
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	c := find(res, f)
	if c == nil || c.file == nil {
		t.Fatal("not a safe candidate")
	}
	// Attacker replaces "sub" with a symlink to a directory holding a file with the same name.
	outside := filepath.Join(e.root, "outside")
	victim := e.file(filepath.Join(outside, "x.log.1"), 100, 90)
	must(t, os.Rename(filepath.Join(e.logs, "sub"), filepath.Join(e.root, "moved")))
	must(t, os.Symlink(outside, filepath.Join(e.logs, "sub")))
	err = safefs.Remove(c.file.scopeRoot, c.file.scopeID, c.file.rel, c.file.expect)
	if !errors.Is(err, safefs.ErrSymlink) {
		t.Fatalf("expected ErrSymlink, got %v", err)
	}
	if !exists(victim) {
		t.Fatal("file outside the scope was deleted through a swapped symlink")
	}
}

func TestOpenedAfterScanIsSkipped(t *testing.T) {
	e := newEnv(t)
	f := e.file(filepath.Join(e.logs, "late.log.1"), 100, 90)
	s := e.scanner()
	s.afterScan = func() { e.openByFakeProcess(f) } // opened between scan and deletion
	run, err := Run(context.Background(), s, e.audit, e.lock, Options{Mode: ModeSafe})
	must(t, err)
	if !exists(f) || run.Skipped != 1 {
		t.Fatalf("a file opened after the scan was deleted: %+v", run)
	}
}

// holdOpen starts a separate process that keeps path open (as a running daemon would) until the test ends.
func holdOpen(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	must(t, err)
	cmd := exec.Command("sleep", "60")
	cmd.Stdin = f
	must(t, cmd.Start())
	f.Close()
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
}

// Staging regression (2026-11-17): the helper couldn't follow /proc/<pid>/fd links of a more privileged process, the
// index silently missed the file, and an open file was deleted. Now an incomplete index is reported, and each file is
// checked with a write lease right before unlinking: the file nobody has open is deleted, the held one is kept.
func TestIncompleteOpenIndexDeletesOnlyFilesNobodyHasOpen(t *testing.T) {
	e := newEnv(t)
	free := e.file(filepath.Join(e.logs, "a.log.1"), 100, 90)
	held := e.file(filepath.Join(e.logs, "b.log.1"), 100, 90)
	holdOpen(t, held)
	s := e.scanner()
	s.ProcRoot = filepath.Join(e.root, "no-such-proc") // the index sees no process at all
	s.ProbeInUse = nil                                 // as if the file were opened after the scan: only the deletion-time check can see it
	res, err := s.Scan(context.Background())
	must(t, err)
	if res.OpenIndexComplete || !find(res, free).HasFlag(FlagOpenUnverified) {
		t.Fatal("incomplete open-file check not reported")
	}
	run, err := Run(context.Background(), s, e.audit, e.lock, Options{Mode: ModeSafe})
	must(t, err)
	if exists(free) || !exists(held) || run.Deleted != 1 || run.Skipped != 1 {
		t.Fatalf("free deleted=%v held kept=%v run=%+v", !exists(free), exists(held), run)
	}
	for _, o := range run.Outcomes {
		if o.Resource == held && !strings.Contains(o.Detail, "open by a running process") {
			t.Fatalf("held file outcome: %+v", o)
		}
	}
}

func TestProtectedPathsAndConfiguredExclusions(t *testing.T) {
	e := newEnv(t)
	excluded := filepath.Join(e.logs, "keep")
	e.cfg.Cleanup.ProtectedPaths = []string{excluded}
	f := e.file(filepath.Join(excluded, "a.log.1"), 100, 90)
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	if c := find(res, f); c != nil && c.Classification == Safe {
		t.Fatalf("file under a protected path is safe: %+v", c)
	}
}

func TestPolicyGates(t *testing.T) {
	e := newEnv(t)
	f := e.file(filepath.Join(e.logs, "a.log.1"), 100, 90)
	e.cfg.Cleanup.Enabled = false
	if _, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe}); !errors.Is(err, ErrCleanupDisabled) {
		t.Errorf("disabled cleanup: %v", err)
	}
	e.cfg.Cleanup.Enabled = true
	if _, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe, Automatic: true}); !errors.Is(err, ErrAutomaticDisabled) {
		t.Errorf("automatic disabled: %v", err)
	}
	if _, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe, Categories: []string{"docker_logs"}}); err == nil {
		t.Error("docker_logs accepted for deletion")
	}
	if _, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe, Categories: []string{"journal"}}); err == nil {
		t.Error("disabled category accepted")
	}
	if _, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeInteractive}); !errors.Is(err, ErrNoConfirm) {
		t.Errorf("interactive without confirm: %v", err)
	}
	// Automatic only deletes automatic_categories.
	e.cfg.Cleanup.Automatic = true
	e.cfg.Cleanup.AutomaticCategories = []string{"temporary_files"}
	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe, Automatic: true})
	must(t, err)
	if !exists(f) || run.Deleted != 0 {
		t.Fatal("automatic cleanup deleted from a category not listed in automatic_categories")
	}
}

func TestInteractiveAndLimits(t *testing.T) {
	e := newEnv(t)
	a := e.file(filepath.Join(e.logs, "a.log.1"), 300, 90)
	b := e.file(filepath.Join(e.logs, "b.log.1"), 200, 90)
	c := e.file(filepath.Join(e.logs, "c.log.1"), 100, 90)
	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeInteractive,
		Confirm: func(cand *Candidate) Decision {
			if cand.Resource == a {
				return Yes
			}
			return No
		}})
	must(t, err)
	if exists(a) || !exists(b) || !exists(c) || run.Deleted != 1 || run.Skipped != 2 {
		t.Fatalf("interactive: %+v", run)
	}
	e.cfg.Cleanup.MaxDeletionsPerRun = 1
	run, err = Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe})
	must(t, err)
	if run.Deleted != 1 || run.Aborted == "" {
		t.Fatalf("limit: %+v", run)
	}
}

func TestConcurrentCleanupIsLocked(t *testing.T) {
	e := newEnv(t)
	l, err := safefs.TryLock(e.lock)
	must(t, err)
	defer l.Release()
	if _, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeSafe}); !errors.Is(err, safefs.ErrLocked) {
		t.Fatalf("expected ErrLocked, got %v", err)
	}
}

func TestMountBoundaryIsNotCrossed(t *testing.T) {
	// /proc is a different filesystem than the temp directory on every Linux system; use a bind-free check by
	// pointing a scope at a temp dir and verifying the scanner never lists entries from another device.
	e := newEnv(t)
	e.file(filepath.Join(e.logs, "a.log.1"), 100, 90)
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	st, _ := safefs.Lstat(e.logs)
	for _, c := range res.Candidates {
		cs, err := safefs.Lstat(c.Resource)
		if err == nil && cs.Dev != st.Dev {
			t.Fatalf("candidate on another device: %s", c.Resource)
		}
	}
}

func TestScopeValidation(t *testing.T) {
	for _, bad := range []string{"/", "/etc", "/home/user", "/var", "relative", "/tmp/../etc", "/var/log/*", "/usr/share"} {
		if config.ValidateScope(bad) == nil {
			t.Errorf("scope %q accepted", bad)
		}
	}
	for _, rel := range []string{"../x", "a/../../b", "/abs", "", ".", "a//b", "a/./b"} {
		if safefs.CheckRel(rel) == nil {
			t.Errorf("relative path %q accepted", rel)
		}
	}
}

func TestJournalAndPackageParsing(t *testing.T) {
	cases := map[string]int64{
		"Archived and active journals take up 1.5G in the file system.": 1610612736,
		"Journals take up 512.0M on disk.":                              512 << 20,
		"Archived and active journals take up 8.0M in the file system.": 8 << 20,
	}
	for in, want := range cases {
		got, ok := ParseJournalUsage(in)
		if !ok || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, ok, want)
		}
	}
	if _, ok := ParseJournalUsage("No journal files were found."); ok {
		t.Error("parsed garbage")
	}
	proc := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(proc, "77"), 0o755))
	must(t, os.WriteFile(filepath.Join(proc, "77", "comm"), []byte("apt-get\n"), 0o644))
	if !PackageManagerRunning(proc) {
		t.Error("package manager not detected")
	}
	must(t, os.WriteFile(filepath.Join(proc, "77", "comm"), []byte("bash\n"), 0o644))
	if PackageManagerRunning(proc) {
		t.Error("false positive")
	}
}

func TestJournalCandidateWithFakeJournalctl(t *testing.T) {
	e := newEnv(t)
	e.cfg.Cleanup.Journal.Enabled = true
	e.cfg.Cleanup.Journal.MaxSizeMB = 100
	s := e.scanner()
	s.LookPath = func(n string) (string, error) {
		if n == "journalctl" {
			return "/usr/bin/journalctl", nil
		}
		return "", errors.New("no")
	}
	var calls []string
	s.Run = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "Archived and active journals take up 300.0M in the file system.", nil
	}
	res, err := s.Scan(context.Background())
	must(t, err)
	c := find(res, "systemd-journal")
	if c == nil || c.Classification != Safe || c.RecoverableBytes != 200<<20 {
		t.Fatalf("journal candidate: %+v", c)
	}
	// Not root: vacuum must not run.
	s.Euid = 1000
	run, err := Run(context.Background(), s, e.audit, e.lock, Options{Mode: ModeSafe, Categories: []string{"journal"}})
	must(t, err)
	for _, call := range calls {
		if strings.Contains(call, "vacuum") {
			t.Fatal("journal vacuum ran without root")
		}
	}
	if run.Failed != 1 {
		t.Fatalf("run: %+v", run)
	}
}

func TestScanBudgetTruncates(t *testing.T) {
	e := newEnv(t)
	e.cfg.Analysis.MaxScanEntries = 1000
	for i := 0; i < 1100; i++ {
		e.file(filepath.Join(e.logs, "many", "f"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+"-"+strconv.Itoa(i)+".log.1"), 1, 90)
	}
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	if !res.Truncated {
		t.Fatal("scan budget not enforced")
	}
}

func TestRetentionBoundsKeepTotalsExact(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 20; i++ {
		e.file(filepath.Join(e.logs, "f"+strconv.Itoa(i)+".log.1"), 100, 90)
	}
	s := e.scanner()
	s.MaxKept = 5
	res, err := s.Scan(context.Background())
	must(t, err)
	if len(res.Candidates) != 5 || res.Omitted != 15 || res.Totals[Safe] != 20 || res.Categories[0].Candidates != 20 {
		t.Fatalf("kept %d omitted %d totals %v", len(res.Candidates), res.Omitted, res.Totals)
	}
	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeDryRun})
	must(t, err)
	if len(run.Outcomes) != 20 {
		t.Fatalf("a cleanup run must still see every safe candidate: %d", len(run.Outcomes))
	}
}

func TestUninspectableEntryIsUnknown(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	e := newEnv(t)
	dir := filepath.Join(e.logs, "locked")
	e.file(filepath.Join(dir, "app.log.1"), 100, 90)
	must(t, os.Chmod(dir, 0o444)) // names readable, metadata not (no search permission)
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	var found *Candidate
	for i := range res.Candidates {
		if strings.HasSuffix(res.Candidates[i].Resource, "locked/app.log.1") {
			found = &res.Candidates[i]
		}
	}
	if found == nil || found.Classification != Unknown || found.Method != MethodNone {
		t.Fatalf("want UNKNOWN candidate, got %+v", found)
	}
	run, err := Run(context.Background(), e.scanner(), e.audit, e.lock, Options{Mode: ModeDryRun})
	must(t, err)
	for _, o := range run.Outcomes {
		if strings.Contains(o.Resource, "locked") {
			t.Fatalf("UNKNOWN item acted on: %+v", o)
		}
	}
}

// Staging regression (2026-11-18): a sandboxed helper can't read /proc/<pid>/fd of more privileged processes, so files
// they held open were previewed as SAFE_TO_CLEAN. The scan now probes each deletable candidate with a write lease.
func TestScanReportsHeldFilesAsInUseWhenTheProcIndexIsBlind(t *testing.T) {
	e := newEnv(t)
	free := e.file(filepath.Join(e.logs, "a.log.1"), 100, 90)
	held := e.file(filepath.Join(e.logs, "b.log.1"), 100, 90)
	holdOpen(t, held)
	before, _ := os.Stat(held)
	s := e.scanner()
	s.ProcRoot = filepath.Join(e.root, "no-such-proc") // the index sees no process at all
	res, err := s.Scan(context.Background())
	must(t, err)
	if c := find(res, held); c == nil || c.Classification != InUse || !c.HasFlag(FlagOpen) || c.RecoverableBytes != 0 {
		t.Fatalf("held file: %+v", c)
	}
	if c := find(res, free); c == nil || c.Classification != Safe || c.HasFlag(FlagOpenUnverified) {
		t.Fatalf("free file: %+v", c)
	}
	if after, _ := os.Stat(held); !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Fatal("the probe changed the file")
	}
}
