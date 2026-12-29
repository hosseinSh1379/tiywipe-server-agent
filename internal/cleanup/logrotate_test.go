package cleanup

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

type rotAudit struct {
	mu    sync.Mutex
	items []ItemRecord
	runs  []RunResult
}

func (a *rotAudit) AppendHistory(v any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch x := v.(type) {
	case ItemRecord:
		a.items = append(a.items, x)
	case RunResult:
		a.runs = append(a.runs, x)
	}
	return nil
}

type rotEnv struct {
	t       *testing.T
	root    string
	proc    string
	nginx   string
	data    string
	pglog   string
	env     *RotationEnv
	signals int
	onSig   func()
	cmds    []string
	usage   int64
}

func newRotEnv(t *testing.T) *rotEnv {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (write leases on files of any owner, like the helper)")
	}
	root, _ := filepath.EvalSymlinks(t.TempDir())
	e := &rotEnv{t: t, root: root, proc: filepath.Join(root, "proc"), nginx: filepath.Join(root, "nginx"), data: filepath.Join(root, "pgdata")}
	e.pglog = filepath.Join(e.data, "log")
	for _, d := range []string{e.proc, e.nginx, e.pglog, filepath.Join(e.data, "pg_wal")} {
		rmust(t, os.MkdirAll(d, 0o755))
	}
	cfg := config.Defaults()
	cfg.Cleanup.ServiceLogs.NginxDirectories = []string{e.nginx}
	cfg.Cleanup.ServiceLogs.PostgresqlDirectories = []string{e.pglog}
	cfg.Cleanup.ServiceLogs.MinRotateMB = 1
	cfg.Cleanup.ServiceLogs.RetentionDays = 30
	cfg.RemoteCleanup.AllowLogRotation = true
	rmust(t, cfg.Validate())
	e.env = &RotationEnv{Cfg: cfg, ProcRoot: e.proc, Now: time.Now, Euid: 0, JournalSocket: filepath.Join(root, "no-journal-socket"),
		NginxPidFiles: []string{filepath.Join(root, "nginx.pid")}, ReopenTimeout: 2 * time.Second, Statfs: StatfsUsage, MaxActions: 500,
		LookPath: func(string) (string, error) { return "", errors.New("not installed") },
		Run: func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
			e.cmds = append(e.cmds, name+" "+strings.Join(args, " "))
			if len(args) > 0 && strings.HasPrefix(args[0], "--vacuum") {
				e.usage = 400 << 20
			}
			return fmt.Sprintf("Archived and active journals take up %dM in the file system.", e.usage>>20), nil
		},
		Signal: func(pid int, start uint64, sig unix.Signal) error {
			e.signals++
			if sig != unix.SIGUSR1 || pid != 4242 || start != 777 {
				t.Errorf("signal %v to %d/%d", sig, pid, start)
			}
			if e.onSig != nil {
				e.onSig()
			}
			return nil
		}}
	return e
}

func rmust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// process creates /proc/<pid>/{cmdline,stat} in the fake proc tree.
func (e *rotEnv) process(pid int, start uint64, args ...string) {
	d := filepath.Join(e.proc, fmt.Sprint(pid))
	rmust(e.t, os.MkdirAll(d, 0o755))
	rmust(e.t, os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644))
	stat := fmt.Sprintf("%d (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", pid, start)
	rmust(e.t, os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644))
}

func (e *rotEnv) nginxRunning() {
	e.process(4242, 777, "nginx: master process /usr/sbin/nginx -g daemon on;")
	rmust(e.t, os.WriteFile(filepath.Join(e.root, "nginx.pid"), []byte("4242\n"), 0o644))
}

// logLines writes a compressible log of about size bytes.
func logLines(size int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < size; i++ {
		fmt.Fprintf(&b, "203.0.113.%d - - [28/Dec/2026:10:00:%02d +0000] \"GET /index.html HTTP/1.1\" 200 612 \"-\" \"curl/8.5\"\n", i%250, i%60)
	}
	return b.Bytes()
}

func (e *rotEnv) write(path string, data []byte, ageDays int) {
	rmust(e.t, os.WriteFile(path, data, 0o640))
	if ageDays > 0 {
		old := time.Now().Add(-time.Duration(ageDays)*24*time.Hour - time.Hour)
		rmust(e.t, os.Chtimes(path, old, old))
	}
}

func service(p *RotationPlan, name string) ServiceStatus {
	for _, s := range p.Services {
		if s.Service == name {
			return s
		}
	}
	return ServiceStatus{}
}

func gunzip(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	rmust(t, err)
	defer f.Close()
	zr, err := gzip.NewReader(f)
	rmust(t, err)
	b, err := io.ReadAll(zr)
	rmust(t, err)
	return b
}

func TestRotationNothingRunning(t *testing.T) {
	e := newRotEnv(t)
	p := PlanRotation(context.Background(), e.env, "p1")
	if len(p.Actions) != 0 {
		t.Fatalf("actions without services: %+v", p.Actions)
	}
	for _, s := range []string{ServiceJournald, ServiceNginx, ServicePostgreSQL} {
		st := service(p, s)
		if st.Supported || st.Detected || st.Reason == "" {
			t.Errorf("%s: %+v", s, st)
		}
	}
}

func TestNginxRotateReopenCompress(t *testing.T) {
	e := newRotEnv(t)
	e.nginxRunning()
	access := filepath.Join(e.nginx, "access.log")
	content := logLines(3 << 20)
	e.write(access, content, 0)
	small := filepath.Join(e.nginx, "error.log")
	e.write(small, []byte("small\n"), 0)
	// nginx holds both open (a second descriptor on the inode, like the master's).
	held, err := os.OpenFile(access, os.O_WRONLY|os.O_APPEND, 0)
	rmust(t, err)
	heldSmall, _ := os.Open(small)
	defer heldSmall.Close()
	p := PlanRotation(context.Background(), e.env, "p1")
	ng := service(p, ServiceNginx)
	if !ng.Supported || len(p.Actions) != 1 || p.Actions[0].Resource != access || p.Actions[0].EstimateBytes <= 0 || len(ng.Risks) == 0 {
		t.Fatalf("plan: %+v %+v", ng, p.Actions)
	}
	if len(p.Filesystems) == 0 || p.Filesystems[0].TotalBytes <= 0 {
		t.Fatalf("no disk usage: %+v", p.Filesystems)
	}
	if e.signals != 0 {
		t.Fatal("the preview signalled nginx")
	}
	// On SIGUSR1, "nginx" creates a new access.log and closes the old one.
	e.onSig = func() {
		rmust(t, os.WriteFile(access, nil, 0o640))
		held.Close()
	}
	audit := &rotAudit{}
	res, err := ExecuteRotation(context.Background(), e.env, audit, filepath.Join(e.root, "lock"), p, "r1")
	rmust(t, err)
	if e.signals != 1 || len(res.Outcomes) != 1 || res.Outcomes[0].Action != ActionCompressed || res.ReclaimedBytes <= 0 {
		t.Fatalf("result: signals=%d %+v", e.signals, res)
	}
	st, err := os.Stat(access)
	if err != nil || st.Size() != 0 {
		t.Fatalf("new access.log: %v %v", st, err)
	}
	gz, _ := filepath.Glob(filepath.Join(e.nginx, "access.log-*.gz"))
	plain, _ := filepath.Glob(filepath.Join(e.nginx, "access.log-*[0-9]"))
	if len(gz) != 1 || len(plain) != 0 {
		t.Fatalf("rotated files: gz=%v plain=%v", gz, plain)
	}
	if !bytes.Equal(gunzip(t, gz[0]), content) {
		t.Fatal("the compressed copy differs from the log")
	}
	if gst, _ := os.Stat(gz[0]); gst.Mode().Perm() != 0o640 {
		t.Fatalf("mode of the compressed copy: %v", gst.Mode())
	}
	if len(audit.items) != 1 || len(audit.runs) != 1 || audit.runs[0].Mode != "log-rotation" {
		t.Fatalf("audit: %+v", audit)
	}
	if len(res.Before) == 0 || len(res.After) == 0 {
		t.Fatalf("before/after: %+v", res)
	}
}

func TestNginxNoReopenRenamesBack(t *testing.T) {
	e := newRotEnv(t)
	e.nginxRunning()
	e.env.ReopenTimeout = 600 * time.Millisecond
	access := filepath.Join(e.nginx, "access.log")
	content := logLines(2 << 20)
	e.write(access, content, 0)
	held, err := os.OpenFile(access, os.O_WRONLY|os.O_APPEND, 0)
	rmust(t, err)
	defer held.Close()
	p := PlanRotation(context.Background(), e.env, "p1")
	if len(p.Actions) != 1 {
		t.Fatalf("plan: %+v", p)
	}
	res, err := ExecuteRotation(context.Background(), e.env, &rotAudit{}, filepath.Join(e.root, "lock"), p, "r1")
	rmust(t, err)
	if res.Outcomes[0].Action != ActionRestored {
		t.Fatalf("outcome: %+v", res.Outcomes)
	}
	got, _ := os.ReadFile(access)
	left, _ := filepath.Glob(filepath.Join(e.nginx, "access.log-*"))
	if !bytes.Equal(got, content) || len(left) != 0 {
		t.Fatalf("not restored: %d bytes, leftovers %v", len(got), left)
	}
}

func TestNginxRefusals(t *testing.T) {
	e := newRotEnv(t)
	// A pid file whose process isn't nginx (stale pid reused by another program).
	e.process(4242, 777, "/usr/bin/python3", "app.py")
	rmust(t, os.WriteFile(filepath.Join(e.root, "nginx.pid"), []byte("4242"), 0o644))
	p := PlanRotation(context.Background(), e.env, "p1")
	if s := service(p, ServiceNginx); s.Detected || !strings.Contains(s.Reason, "isn't an nginx master") {
		t.Fatalf("foreign pid: %+v", s)
	}
	e.nginxRunning()
	// Not open by anyone: not an active log, so this action leaves it to the logs category.
	idle := filepath.Join(e.nginx, "idle.log")
	e.write(idle, logLines(2<<20), 0)
	// A symlink and a hard-linked file are never touched.
	rmust(t, os.Symlink("/etc/shadow", filepath.Join(e.nginx, "evil.log")))
	hard := filepath.Join(e.nginx, "hard.log")
	e.write(hard, logLines(2<<20), 0)
	rmust(t, os.Link(hard, filepath.Join(e.root, "hard-copy")))
	p = PlanRotation(context.Background(), e.env, "p2")
	s := service(p, ServiceNginx)
	if len(p.Actions) != 0 || s.Supported || !strings.Contains(strings.Join(s.Notes, "\n"), "isn't open by any process") ||
		!strings.Contains(strings.Join(s.Notes, "\n"), "hard link") {
		t.Fatalf("refusals: %+v %+v", s, p.Actions)
	}
	// Disabled category or unapproved directory.
	e.env.Cfg.Cleanup.ServiceLogs.NginxDirectories = nil
	if s := service(PlanRotation(context.Background(), e.env, "p3"), ServiceNginx); s.Supported || !strings.Contains(s.Reason, "approved") {
		t.Fatalf("no directory: %+v", s)
	}
}

func (e *rotEnv) postgresRunning() {
	e.process(5000, 1, "/usr/bin/postgres", "-D", e.data)
	e.process(5001, 2, "postgres: logger ")
	rmust(e.t, os.WriteFile(filepath.Join(e.data, "current_logfiles"), []byte("stderr log/postgresql-Mon.log\n"), 0o600))
}

func TestPostgresInactiveLogs(t *testing.T) {
	e := newRotEnv(t)
	e.postgresRunning()
	active := filepath.Join(e.pglog, "postgresql-Mon.log")
	e.write(active, logLines(1<<20), 60) // old mtime, but active: never touched
	atRetention := filepath.Join(e.pglog, "postgresql-Tue.log")
	e.write(atRetention, logLines(1<<20), 30)
	beforeRetention := filepath.Join(e.pglog, "postgresql-Wed.log")
	wed := logLines(1 << 20)
	e.write(beforeRetention, wed, 29)
	today := filepath.Join(e.pglog, "postgresql-Thu.log")
	e.write(today, logLines(1<<20), 0)
	open := filepath.Join(e.pglog, "postgresql-Fri.log")
	e.write(open, logLines(1<<20), 40)
	held, _ := os.Open(open)
	defer held.Close()
	wal := filepath.Join(e.data, "pg_wal", "000000010000000000000001")
	e.write(wal, logLines(1<<20), 90)
	other := filepath.Join(e.pglog, "notes.txt")
	e.write(other, []byte("x"), 90)

	p := PlanRotation(context.Background(), e.env, "p1")
	s := service(p, ServicePostgreSQL)
	if !s.Supported || !strings.Contains(strings.Join(s.Notes, "\n"), "pg_rotate_logfile") {
		t.Fatalf("postgres: %+v", s)
	}
	kinds := map[string]string{}
	for _, a := range p.Actions {
		kinds[filepath.Base(a.Resource)] = a.Kind
	}
	want := map[string]string{"postgresql-Tue.log": KindPgDelete, "postgresql-Wed.log": KindPgCompress}
	if fmt.Sprint(kinds) != fmt.Sprint(want) {
		t.Fatalf("actions %v, want %v", kinds, want)
	}
	res, err := ExecuteRotation(context.Background(), e.env, &rotAudit{}, filepath.Join(e.root, "lock"), p, "r1")
	rmust(t, err)
	for _, o := range res.Outcomes {
		if o.Action != ActionDeleted && o.Action != ActionCompressed {
			t.Fatalf("outcome: %+v", o)
		}
	}
	for _, f := range []string{active, today, open, wal, other} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s was touched: %v", f, err)
		}
	}
	if _, err := os.Stat(atRetention); err == nil {
		t.Error("the log at the retention boundary wasn't deleted")
	}
	if _, err := os.Stat(beforeRetention); err == nil || !bytes.Equal(gunzip(t, beforeRetention+".gz"), wed) {
		t.Error("the log inside the retention wasn't compressed losslessly")
	}
	left, _ := filepath.Glob(filepath.Join(e.pglog, "*.tidywipe-*"))
	if len(left) != 0 || e.signals != 0 {
		t.Fatalf("leftovers %v, signals %d", left, e.signals)
	}
}

func TestPostgresUnsupportedSetups(t *testing.T) {
	e := newRotEnv(t)
	e.process(5000, 1, "/usr/lib/postgresql/16/bin/postgres", "-D", e.data)
	p := PlanRotation(context.Background(), e.env, "p1")
	if s := service(p, ServicePostgreSQL); s.Supported || !s.Detected || !strings.Contains(s.Reason, "logging collector is off") {
		t.Fatalf("no collector: %+v", s)
	}
	rmust(t, os.WriteFile(filepath.Join(e.data, "current_logfiles"), []byte("stderr log/postgresql-Mon.log\n"), 0o600))
	e.write(filepath.Join(e.pglog, "postgresql-Sun.log"), logLines(1<<20), 90)
	e.env.Cfg.Cleanup.ServiceLogs.PostgresqlDirectories = []string{"/var/lib/pgsql/data/log"}
	if s := service(PlanRotation(context.Background(), e.env, "p2"), ServicePostgreSQL); s.Supported || !strings.Contains(s.Reason, "isn't an approved directory") {
		t.Fatalf("unapproved: %+v", s)
	}
	e.env.Cfg.Cleanup.ServiceLogs.PostgresqlDirectories = []string{e.pglog}
	e.env.Cfg.Cleanup.ProtectedPaths = []string{e.data}
	if s := service(PlanRotation(context.Background(), e.env, "p3"), ServicePostgreSQL); s.Supported || !strings.Contains(s.Reason, "protected location") {
		t.Fatalf("protected: %+v", s)
	}
	e.env.Cfg.Cleanup.ProtectedPaths = nil
	// No -D on the command line: the data directory isn't guessed.
	rmust(t, os.RemoveAll(filepath.Join(e.proc, "5000")))
	e.process(5002, 1, "postgres")
	if s := service(PlanRotation(context.Background(), e.env, "p4"), ServicePostgreSQL); s.Supported || !strings.Contains(s.Reason, "data directory isn't on its command line") {
		t.Fatalf("no -D: %+v", s)
	}
}

func TestRotationRefusesChangedFiles(t *testing.T) {
	e := newRotEnv(t)
	e.postgresRunning()
	f := filepath.Join(e.pglog, "postgresql-Tue.log")
	e.write(f, logLines(1<<20), 45)
	p := PlanRotation(context.Background(), e.env, "p1")
	if len(p.Actions) != 1 {
		t.Fatalf("plan: %+v", p.Actions)
	}
	// Written to after the preview: the fresh check no longer offers the same action.
	fh, _ := os.OpenFile(f, os.O_WRONLY|os.O_APPEND, 0)
	fh.WriteString("late line\n")
	fh.Close()
	res, err := ExecuteRotation(context.Background(), e.env, &rotAudit{}, filepath.Join(e.root, "lock"), p, "r1")
	rmust(t, err)
	if res.Outcomes[0].Action != ActionSkipped {
		t.Fatalf("outcome: %+v", res.Outcomes)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("a changed file was removed")
	}
}

func TestJournalRotateAndVacuum(t *testing.T) {
	e := newRotEnv(t)
	sock := filepath.Join(e.root, "journal.sock")
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	rmust(t, err)
	defer unix.Close(fd)
	rmust(t, unix.Bind(fd, &unix.SockaddrUnix{Name: sock}))
	e.env.JournalSocket = sock
	e.env.LookPath = func(string) (string, error) { return "/usr/bin/journalctl", nil }
	e.usage = 900 << 20
	p := PlanRotation(context.Background(), e.env, "p1")
	if s := service(p, ServiceJournald); !s.Detected || s.Supported || !strings.Contains(s.Reason, "isn't allowed") {
		t.Fatalf("journal not allowed: %+v", s)
	}
	e.env.JournalAllowed = true
	e.cmds = nil
	p = PlanRotation(context.Background(), e.env, "p2")
	if s := service(p, ServiceJournald); !s.Supported || len(p.Actions) != 1 || p.Actions[0].EstimateBytes != 400<<20 {
		t.Fatalf("journal: %+v %+v", s, p.Actions)
	}
	if len(e.cmds) != 1 || e.cmds[0] != "journalctl --disk-usage" {
		t.Fatalf("the preview ran %v", e.cmds)
	}
	e.cmds = nil
	res, err := ExecuteRotation(context.Background(), e.env, &rotAudit{}, filepath.Join(e.root, "lock"), p, "r1")
	rmust(t, err)
	want := []string{"journalctl --disk-usage", "journalctl --disk-usage", "journalctl --rotate", "journalctl --vacuum-time=30d --vacuum-size=500M", "journalctl --disk-usage"}
	if strings.Join(e.cmds, "|") != strings.Join(want, "|") {
		t.Fatalf("commands:\n%s\nwant\n%s", strings.Join(e.cmds, "\n"), strings.Join(want, "\n"))
	}
	if res.Outcomes[0].Action != ActionVacuumed || res.Outcomes[0].Bytes != 500<<20 {
		t.Fatalf("outcome: %+v", res.Outcomes)
	}
}
