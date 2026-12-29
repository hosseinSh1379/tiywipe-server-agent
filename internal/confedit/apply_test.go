package confedit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/install"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
)

// fakeSystemd answers systemctl like a server whose agent is running, and records every call.
type fakeSystemd struct {
	mu          sync.Mutex
	calls       []string
	active      bool
	failRestart int // restarts that fail (the first N)
	failHealth  int // restarts after which the service reports failed (the first N)
	restarts    int
	unhealthy   bool
}

func (f *fakeSystemd) run(args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "is-active":
		if f.unhealthy {
			return "failed", errors.New("exit status 3")
		}
		if f.active {
			return "active", nil
		}
		return "inactive", errors.New("exit status 3")
	case "restart":
		f.restarts++
		if f.restarts <= f.failRestart {
			return "Job for tidywipe-agent.service failed.", errors.New("exit status 1")
		}
		f.unhealthy = f.restarts <= f.failHealth
		f.active = true
	}
	return "", nil
}

func (f *fakeSystemd) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

type server struct {
	root string
	sd   *fakeSystemd
	env  Env
}

func newServer(t *testing.T, cfg string, helper bool) *server {
	t.Helper()
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, install.ConfigDir), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, install.UnitDir), 0o755))
	must(t, os.WriteFile(filepath.Join(root, config.DefaultPath), []byte(cfg), 0o640))
	if helper {
		c, err := config.Parse([]byte(cfg))
		must(t, err)
		hs, hp := install.HelperUnits(c)
		must(t, os.WriteFile(filepath.Join(root, install.UnitDir, install.HelperService), []byte(hs), 0o644))
		must(t, os.WriteFile(filepath.Join(root, install.UnitDir, install.HelperPath), []byte(hp), 0o644))
	}
	sd := &fakeSystemd{active: true}
	clock := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	return &server{root: root, sd: sd, env: Env{Root: root, Systemctl: sd.run, Euid: func() int { return 0 },
		Now: func() time.Time { clock = clock.Add(time.Second); return clock }, Sleep: func(time.Duration) {},
		SkipOwnerChecks: true, HealthTimeout: 10 * time.Second}}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (s *server) config(t *testing.T) string {
	b, err := os.ReadFile(filepath.Join(s.root, config.DefaultPath))
	must(t, err)
	return string(b)
}

func (s *server) files(t *testing.T) []string {
	entries, err := os.ReadDir(filepath.Join(s.root, install.ConfigDir))
	must(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func shaOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return fmt.Sprintf("not a confedit error: %v", err)
}

func TestSetBacksUpWritesAtomicallyRestartsAndChecksHealth(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, false)
	res, err := Set(s.env, shaOf(install.ConfigTemplate), []Edit{{"remote_cleanup.allow_manual_selection", true}}, false)
	must(t, err)
	if !res.OK || !res.Restarted || res.Service != "active" || res.RolledBack {
		t.Fatalf("result %+v", res)
	}
	if !strings.Contains(s.config(t), "allow_manual_selection: true") {
		t.Fatal("not written")
	}
	if res.SHA256 != shaOf(s.config(t)) || res.Snapshot == nil || res.Snapshot.Values["remote_cleanup.allow_manual_selection"] != true {
		t.Fatalf("snapshot/sha: %+v", res)
	}
	b, err := os.ReadFile(filepath.Join(s.root, install.ConfigDir, res.Backup))
	must(t, err)
	if string(b) != install.ConfigTemplate || !strings.HasPrefix(res.Backup, "config.yaml.bak-20261225T12") {
		t.Fatalf("backup %s wrong", res.Backup)
	}
	for _, p := range []string{config.DefaultPath, install.ConfigDir + "/" + res.Backup} {
		fi, _ := os.Stat(filepath.Join(s.root, p))
		if fi.Mode().Perm() != 0o640 {
			t.Errorf("%s mode %v", p, fi.Mode().Perm())
		}
	}
	for _, n := range s.files(t) {
		if strings.Contains(n, ".tmp-") {
			t.Errorf("temporary file left: %s", n)
		}
	}
	if s.sd.count("restart") != 1 || s.sd.count("daemon-reload") != 0 {
		t.Fatalf("systemctl calls %v", s.sd.calls)
	}
}

func TestHelperSandboxIsRegeneratedWhenItsScopesChange(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, true)
	res, err := Set(s.env, "", []Edit{{"remote_cleanup.enabled", true}, {"remote_cleanup.allowed_categories", []string{"logs"}}}, false)
	must(t, err)
	if len(res.UnitsUpdated) != 1 || res.UnitsUpdated[0] != install.HelperService || s.sd.count("daemon-reload") != 1 {
		t.Fatalf("units %v calls %v", res.UnitsUpdated, s.sd.calls)
	}
	unit, _ := os.ReadFile(filepath.Join(s.root, install.UnitDir, install.HelperService))
	if !strings.Contains(string(unit), " -/var/log") {
		t.Fatalf("logs scope not writable:\n%s", unit)
	}
	if !res.Snapshot.HelperSandboxCurrent {
		t.Fatal("snapshot says the sandbox is stale")
	}
	// A setting the sandbox doesn't depend on leaves the units alone.
	res, err = Set(s.env, "", []Edit{{"remote_cleanup.allow_manual_selection", true}}, false)
	must(t, err)
	if len(res.UnitsUpdated) != 0 {
		t.Fatalf("units rewritten for manual selection: %v", res.UnitsUpdated)
	}
}

func TestRefusalsChangeNothing(t *testing.T) {
	cases := map[string]struct {
		prep  func(s *server)
		sha   string
		edits []Edit
		code  string
	}{
		"not root":                             {func(s *server) { s.env.Euid = func() int { return 1000 } }, "", []Edit{{"agent.log_level", "debug"}}, "not_root"},
		"changed since read (concurrent edit)": {nil, shaOf("something else"), []Edit{{"agent.log_level", "debug"}}, "conflict"},
		"invalid result":                       {nil, "", []Edit{{"disk.warning_percent", 95}}, "invalid_result"},
		"automatic without categories":         {nil, "", []Edit{{"cleanup.automatic", true}}, "invalid_result"},
		"category not enabled":                 {nil, "", []Edit{{"remote_cleanup.allowed_categories", []string{"application_caches"}}}, "invalid_result"},
		"unsafe scope":                         {nil, "", []Edit{{"cleanup.temporary_files.directories", []string{"/etc"}}}, "invalid_result"},
		"malformed current file": {func(s *server) {
			os.WriteFile(filepath.Join(s.root, config.DefaultPath), []byte("agent:\n  enabled: [true\n"), 0o640)
		}, "", []Edit{{"agent.log_level", "debug"}}, "invalid_current"},
		"unknown key in current file": {func(s *server) {
			os.WriteFile(filepath.Join(s.root, config.DefaultPath), []byte("agent:\n  colour: blue\n"), 0o640)
		}, "", []Edit{{"agent.log_level", "debug"}}, "invalid_current"},
		"symlinked configuration": {func(s *server) {
			p := filepath.Join(s.root, config.DefaultPath)
			os.Rename(p, p+".real")
			os.Symlink(p+".real", p)
		}, "", []Edit{{"agent.log_level", "debug"}}, "unsafe"},
		"symlinked directory": {func(s *server) {
			d := filepath.Join(s.root, install.ConfigDir)
			os.Rename(d, d+"-real")
			os.Symlink(d+"-real", d)
		}, "", []Edit{{"agent.log_level", "debug"}}, "unsafe"},
		"not installed": {func(s *server) { os.RemoveAll(filepath.Join(s.root, install.ConfigDir)) }, "", []Edit{{"agent.log_level", "debug"}}, "no_config"},
		"another change in progress": {func(s *server) {
			l, err := safefs.TryLock(filepath.Join(s.root, install.ConfigDir, ".config-edit.lock"))
			if err != nil {
				panic(err)
			}
			_ = l // held until the test process ends
		}, "", []Edit{{"agent.log_level", "debug"}}, "busy"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newServer(t, install.ConfigTemplate, false)
			if c.prep != nil {
				c.prep(s)
			}
			before := snapshotFiles(t, s.root)
			_, err := Set(s.env, c.sha, c.edits, false)
			if code(err) != c.code {
				t.Fatalf("code %q (%v), want %q", code(err), err, c.code)
			}
			if after := snapshotFiles(t, s.root); before != after {
				t.Fatalf("files changed:\n%s\n---\n%s", before, after)
			}
			if s.sd.count("restart") != 0 {
				t.Fatal("restarted")
			}
		})
	}
}

// snapshotFiles describes every file under root except the lock file (name, size, content hash).
func snapshotFiles(t *testing.T, root string) string {
	var b strings.Builder
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || strings.HasSuffix(p, ".config-edit.lock") {
			return nil
		}
		data, _ := os.ReadFile(p)
		fmt.Fprintf(&b, "%s %d %s\n", strings.TrimPrefix(p, root), len(data), shaOf(string(data))[:12])
		return nil
	})
	return b.String()
}

func TestFailedRestartRestoresThePreviousConfigurationAndUnits(t *testing.T) {
	for _, mode := range []string{"restart fails", "agent doesn't stay up"} {
		t.Run(mode, func(t *testing.T) {
			s := newServer(t, install.ConfigTemplate, true)
			if mode == "restart fails" {
				s.sd.failRestart = 1
			} else {
				s.sd.failHealth = 1
			}
			unitBefore, _ := os.ReadFile(filepath.Join(s.root, install.UnitDir, install.HelperService))
			_, err := Set(s.env, "", []Edit{{"remote_cleanup.enabled", true}, {"remote_cleanup.allowed_categories", []string{"logs"}}}, false)
			var e *Error
			if !errors.As(err, &e) || e.Code != "restart_failed" || e.Result == nil || !e.Result.RolledBack {
				t.Fatalf("err %v", err)
			}
			if s.config(t) != install.ConfigTemplate {
				t.Fatal("configuration not restored")
			}
			unitAfter, _ := os.ReadFile(filepath.Join(s.root, install.UnitDir, install.HelperService))
			if string(unitAfter) != string(unitBefore) {
				t.Fatal("helper unit not restored")
			}
			if s.sd.count("restart") != 2 || s.sd.count("daemon-reload") != 2 {
				t.Fatalf("calls %v", s.sd.calls)
			}
			if e.Result.Snapshot == nil || e.Result.Snapshot.SHA256 != shaOf(install.ConfigTemplate) {
				t.Fatal("snapshot after rollback should show the restored file")
			}
		})
	}
}

func TestRollbackFailureSaysHowToRecover(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, false)
	s.sd.failRestart = 2 // the restart with the new settings and the one after the rollback
	_, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false)
	var e *Error
	if !errors.As(err, &e) || e.Code != "rollback_failed" || !strings.Contains(e.Message, "tidywipe config restore --backup config.yaml.bak-") {
		t.Fatalf("err %v", err)
	}
	if s.config(t) != install.ConfigTemplate {
		t.Fatal("the previous file should still be back in place")
	}
}

func TestStoppedAgentIsNotStarted(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, false)
	s.sd.active = false
	res, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false)
	must(t, err)
	if res.Restarted || s.sd.count("restart") != 0 || res.Service != "inactive" {
		t.Fatalf("%+v %v", res, s.sd.calls)
	}
}

func TestDryRunAndNoOpWriteNothing(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, false)
	before := snapshotFiles(t, s.root)
	res, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, true)
	must(t, err)
	if len(res.Changed) != 1 || before != snapshotFiles(t, s.root) {
		t.Fatal("dry run wrote")
	}
	res, err = Set(s.env, "", []Edit{{"agent.log_level", "info"}}, false)
	must(t, err)
	if len(res.Changed) != 0 || res.Backup != "" || before != snapshotFiles(t, s.root) || s.sd.count("restart") != 0 {
		t.Fatalf("no-op changed something: %+v", res)
	}
}

func TestConcurrentChangesOneWinsTheOtherIsRefused(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, false)
	sha := shaOf(install.ConfigTemplate)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			env := s.env
			env.Now = func() time.Time { return time.Date(2026, 12, 25, 12, 0, i, 0, time.UTC) }
			_, errs[i] = Set(env, sha, []Edit{{"agent.monitoring_interval_seconds", 100 + i}}, false)
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case code(err) == "busy" || code(err) == "conflict":
		default:
			t.Errorf("unexpected: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d changes succeeded from the same starting point: %v", ok, errs)
	}
}

func TestRestoreBackup(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, false)
	res, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false)
	must(t, err)
	first := res.Backup
	edited := s.config(t)
	res, err = Restore(s.env, shaOf(edited), first)
	must(t, err)
	if s.config(t) != install.ConfigTemplate || !res.OK || res.Backup == "" || res.Backup == first {
		t.Fatalf("%+v", res)
	}
	if len(res.Changed) != 1 || res.Changed[0] != "agent.log_level" {
		t.Fatalf("changed %v", res.Changed)
	}
	b, _ := os.ReadFile(filepath.Join(s.root, install.ConfigDir, res.Backup))
	if string(b) != edited {
		t.Fatal("the replaced file wasn't backed up")
	}
	for _, name := range []string{"../config.yaml", "config.yaml", "/etc/shadow", "config.yaml.bak-x", "config.yaml.bak-20261225T120000Z/../../x"} {
		if _, err := Restore(s.env, "", name); code(err) != "bad_backup" {
			t.Errorf("%q: %v", name, err)
		}
	}
	bad := "config.yaml.bak-20200101T000000Z"
	must(t, os.WriteFile(filepath.Join(s.root, install.ConfigDir, bad), []byte("disk:\n  warning_percent: 99\n  critical_percent: 90\n"), 0o640))
	if _, err := Restore(s.env, "", bad); code(err) != "bad_backup" {
		t.Errorf("invalid backup restored: %v", err)
	}
	link := "config.yaml.bak-20200101T000001Z"
	must(t, os.Symlink("/etc/passwd", filepath.Join(s.root, install.ConfigDir, link)))
	if _, err := Restore(s.env, "", link); code(err) != "bad_backup" {
		t.Errorf("symlinked backup used: %v", err)
	}
}

func TestReadReportsValuesPresenceAndState(t *testing.T) {
	cfg := "agent:\n  log_level: warn\nremote_cleanup:\n  enabled: true\n"
	s := newServer(t, cfg, true)
	snap, err := Read(s.env)
	must(t, err)
	if !snap.Valid || snap.SHA256 != shaOf(cfg) || snap.Values["agent.log_level"] != "warn" || snap.Values["disk.warning_percent"] != 80 {
		t.Fatalf("%+v", snap)
	}
	if strings.Join(snap.Present, ",") != "agent.log_level,remote_cleanup.enabled" {
		t.Fatalf("present %v", snap.Present)
	}
	if !snap.HelperInstalled || !snap.HelperSandboxCurrent || snap.AutoCleanupTimerInstalled || snap.Service != "active" {
		t.Fatalf("state %+v", snap)
	}
	if snap.Kinds["remote_cleanup.allowed_categories"] != List || snap.Kinds["local_api.listen"] != String {
		t.Fatal("kinds")
	}
	// Invalid but readable: reported, not refused.
	os.WriteFile(filepath.Join(s.root, config.DefaultPath), []byte("disk:\n  warning_percent: 99\n  critical_percent: 90\n"), 0o640)
	snap, err = Read(s.env)
	must(t, err)
	if snap.Valid || len(snap.Problems) == 0 || snap.Values == nil {
		t.Fatalf("%+v", snap)
	}
	os.WriteFile(filepath.Join(s.root, config.DefaultPath), []byte("agent: [\n"), 0o640)
	snap, err = Read(s.env)
	must(t, err)
	if snap.Valid || snap.Error == "" || snap.Values != nil {
		t.Fatalf("%+v", snap)
	}
}

// As root (the CI container), the ownership rules are enforced too.
func TestOwnershipRulesAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	s := newServer(t, install.ConfigTemplate, false)
	s.env.SkipOwnerChecks = false
	p := filepath.Join(s.root, config.DefaultPath)
	must(t, os.Chown(p, 1000, 1000))
	if _, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false); code(err) != "unsafe" {
		t.Fatalf("a configuration owned by another user was edited: %v", err)
	}
	must(t, os.Chown(p, 0, 0))
	must(t, os.Chmod(p, 0o666))
	if _, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false); code(err) != "unsafe" {
		t.Fatalf("a world-writable configuration was edited: %v", err)
	}
	must(t, os.Chmod(p, 0o640))
	must(t, os.Link(p, p+".hard"))
	if _, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false); code(err) != "unsafe" {
		t.Fatalf("a hard-linked configuration was edited: %v", err)
	}
	must(t, os.Remove(p+".hard"))
	if _, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false); err != nil {
		t.Fatal(err)
	}
}
