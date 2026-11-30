package cleanup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
)

func scanPlan(t *testing.T, e *env) *Plan {
	t.Helper()
	res, err := e.scanner().Scan(context.Background())
	must(t, err)
	p := PlanFrom(res, "scan1", time.Now())
	// The plan is stored as JSON by the helper; execute the round-tripped copy like production does.
	b, err := json.Marshal(p)
	must(t, err)
	var q Plan
	must(t, json.Unmarshal(b, &q))
	return &q
}

func execPlan(t *testing.T, e *env, p *Plan, cats ...string) *RunResult {
	t.Helper()
	run, err := ExecutePlan(context.Background(), e.scanner(), e.audit, e.lock, p, PlanOptions{Categories: cats})
	must(t, err)
	return run
}

func TestPlanDeletesOnlyPreviewedSafeItemsOfSelectedCategories(t *testing.T) {
	e := newEnv(t)
	safeLog := e.file(filepath.Join(e.logs, "app.log.2.gz"), 1000, 90)
	active := e.file(filepath.Join(e.logs, "app.log"), 1000, 90)
	auth := e.file(filepath.Join(e.logs, "auth.log.1"), 100, 90)
	key := e.file(filepath.Join(e.logs, "tls.key.1"), 100, 90)
	tmpOld := e.file(filepath.Join(e.tmp, "old.bin"), 100, 30)
	p := scanPlan(t, e)
	for _, it := range p.Items {
		if it.Resource == active || it.Resource == auth || it.Resource == key {
			t.Fatalf("non-safe item planned: %s", it.Resource)
		}
	}
	late := e.file(filepath.Join(e.logs, "new.log.1"), 100, 90) // appeared after the scan: not in the preview
	run := execPlan(t, e, p, "logs")
	if exists(safeLog) || run.Deleted != 1 || run.Trigger != "remote" {
		t.Fatalf("safe log: exists=%v run=%+v", exists(safeLog), run)
	}
	for _, f := range []string{active, auth, key, tmpOld, late} {
		if !exists(f) {
			t.Fatalf("%s deleted", f)
		}
	}
	items, runs := 0, 0
	for _, r := range e.audit.records {
		switch r.(type) {
		case ItemRecord:
			items++
		case *RunResult:
			runs++
		}
	}
	if items != 1 || runs != 1 {
		t.Fatalf("audit: %d items, %d runs", items, runs)
	}
}

func TestPlanRefusesChangedOpenedAndSwappedFiles(t *testing.T) {
	e := newEnv(t)
	changed := e.file(filepath.Join(e.logs, "changed.log.1"), 100, 90)
	opened := e.file(filepath.Join(e.logs, "opened.log.1"), 100, 90)
	e.file(filepath.Join(e.logs, "sub", "x.log.1"), 100, 90) // its directory is swapped for a symlink below
	replaced := e.file(filepath.Join(e.logs, "replaced.log.1"), 100, 90)
	p := scanPlan(t, e)

	must(t, os.WriteFile(changed, []byte("grown since the scan"), 0o644))
	e.openByFakeProcess(opened)
	outside := filepath.Join(e.root, "outside")
	victim := e.file(filepath.Join(outside, "x.log.1"), 100, 90)
	must(t, os.Rename(filepath.Join(e.logs, "sub"), filepath.Join(e.root, "moved")))
	must(t, os.Symlink(outside, filepath.Join(e.logs, "sub")))
	must(t, os.Remove(replaced)) // same name, different file
	e.file(replaced, 100, 90)

	run := execPlan(t, e, p, "logs")
	if run.Deleted != 0 || run.Skipped != 4 {
		t.Fatalf("run: %+v", run)
	}
	for _, f := range []string{changed, opened, victim, replaced} {
		if !exists(f) {
			t.Fatalf("%s deleted", f)
		}
	}
}

func TestPlanRefusesTamperedItems(t *testing.T) {
	e := newEnv(t)
	f := e.file(filepath.Join(e.logs, "a.log.1"), 100, 90)
	outsideFile := e.file(filepath.Join(e.root, "etc-like", "passwd.1"), 100, 90)
	p := scanPlan(t, e)
	if len(p.Items) != 1 {
		t.Fatalf("plan: %+v", p.Items)
	}
	good := p.Items[0]
	st, _ := safefs.Lstat(outsideFile)
	bad := []PlanItem{}
	// Points outside its scope.
	b1 := good
	b1.Rel, b1.Resource = "../etc-like/passwd.1", outsideFile
	b1.Dev, b1.Ino, b1.SizeBytes, b1.MtimeNsec = uint64(st.Dev), st.Ino, st.Size, st.Mtim.Nano()
	bad = append(bad, b1)
	// A scope that is not configured.
	b2 := good
	b2.Scope = filepath.Join(e.root, "etc-like")
	b2.Rel, b2.Resource = "passwd.1", outsideFile
	bad = append(bad, b2)
	// Resource and rel disagree.
	b3 := good
	b3.Resource = outsideFile
	bad = append(bad, b3)
	// Not a file method.
	b4 := good
	b4.Method = "rm -rf"
	bad = append(bad, b4)
	run := execPlan(t, e, &Plan{ScanID: "x", Items: bad}, "logs")
	if run.Deleted != 0 || run.Skipped != len(bad) {
		t.Fatalf("tampered items: %+v", run)
	}
	if !exists(outsideFile) || !exists(f) {
		t.Fatal("tampered plan deleted something")
	}
}

func TestPlanRefusesScopeRemovedFromConfig(t *testing.T) {
	e := newEnv(t)
	f := e.file(filepath.Join(e.logs, "a.log.1"), 100, 90)
	p := scanPlan(t, e)
	e.cfg.Cleanup.Logs.Directories = []string{filepath.Join(e.root, "elsewhere")}
	run := execPlan(t, e, p, "logs")
	if !exists(f) || run.Skipped != 1 {
		t.Fatalf("run: %+v", run)
	}
}

func TestPlanGatesCancellationAndLock(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 5; i++ {
		e.file(filepath.Join(e.logs, "f"+string(rune('a'+i))+".log.1"), 100, 90)
	}
	p := scanPlan(t, e)
	for _, cats := range [][]string{{"docker_logs"}, {"journal"}, {"bogus"}, nil} {
		if _, err := ExecutePlan(context.Background(), e.scanner(), e.audit, e.lock, p, PlanOptions{Categories: cats}); !errors.Is(err, ErrPlanCategory) {
			t.Fatalf("categories %v: %v", cats, err)
		}
	}
	e.cfg.Cleanup.Enabled = false
	if _, err := ExecutePlan(context.Background(), e.scanner(), e.audit, e.lock, p, PlanOptions{Categories: []string{"logs"}}); !errors.Is(err, ErrCleanupDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	e.cfg.Cleanup.Enabled = true

	l, err := safefs.TryLock(e.lock)
	must(t, err)
	if _, err := ExecutePlan(context.Background(), e.scanner(), e.audit, e.lock, p, PlanOptions{Categories: []string{"logs"}}); !errors.Is(err, safefs.ErrLocked) {
		t.Fatalf("lock: %v", err)
	}
	l.Release()

	n := 0
	run, err := ExecutePlan(context.Background(), e.scanner(), e.audit, e.lock, p, PlanOptions{Categories: []string{"logs"},
		ShouldStop: func() bool { n++; return n > 2 }})
	must(t, err)
	if run.Deleted != 2 || run.Aborted != "cancelled" {
		t.Fatalf("cancel: %+v", run)
	}
}

func TestPlanWithIncompleteOpenIndexSkipsHeldFiles(t *testing.T) {
	e := newEnv(t)
	free := e.file(filepath.Join(e.logs, "a.log.1"), 100, 90)
	held := e.file(filepath.Join(e.logs, "b.log.1"), 100, 90)
	p := scanPlan(t, e)
	holdOpen(t, held) // opened after the scan, by a process the index can't inspect
	if os.Geteuid() != 0 {
		// An unreadable process directory makes the open-file index incomplete.
		fd := filepath.Join(e.proc, "77", "fd")
		must(t, os.MkdirAll(fd, 0o755))
		must(t, os.Chmod(fd, 0o000))
		t.Cleanup(func() { _ = os.Chmod(fd, 0o755) })
	}
	run := execPlan(t, e, p, "logs")
	if exists(free) || !exists(held) || run.Deleted != 1 || run.Skipped != 1 {
		t.Fatalf("free deleted=%v held kept=%v run=%+v", !exists(free), exists(held), run)
	}
}
