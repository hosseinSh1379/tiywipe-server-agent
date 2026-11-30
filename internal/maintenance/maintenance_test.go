package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/monitor"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
)

func TestHealthThresholds(t *testing.T) {
	cfg := config.Defaults()
	s := &monitor.Snapshot{
		CPU:    monitor.CPU{Cores: 2, Load5: 2.5},
		Memory: monitor.Memory{TotalBytes: 100, UsedBytes: 95, UsedPercent: 95},
		Filesystems: []monitor.Filesystem{
			{Mount: "/", UsedPercent: 92, TotalBytes: 100, InodesTotal: 10, InodesUsedPercent: 10},
			{Mount: "/data", UsedPercent: 50, TotalBytes: 100},
			{Mount: "/ro", UsedPercent: 100, TotalBytes: 100, ReadOnly: true},
		},
		Services: monitor.Services{Systemd: true, FailedCount: 1, FailedUnits: []string{"x.service"},
			Watched: []monitor.UnitState{{Name: "nginx.service", Active: "failed"}}},
	}
	f := Health(cfg, s, nil)
	got := map[string]Severity{}
	for _, x := range f {
		got[x.Check] = x.Severity
	}
	want := map[string]Severity{"disk:/": Critical, "disk:/data": OK, "memory": Warning, "load": Warning,
		"services:failed": Warning, "service:nginx.service": Critical}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
	if _, ok := got["disk:/ro"]; ok {
		t.Error("read-only filesystem evaluated")
	}
	if Worst(f) != Critical {
		t.Error("worst")
	}
}

func TestDaysUntilFull(t *testing.T) {
	var h []state.Sample
	start := time.Unix(1_700_000_000, 0)
	for i := 0; i < 25; i++ { // 1 GiB per hour, 24 h, 100 GiB disk starting at 10 GiB
		h = append(h, state.Sample{At: start.Add(time.Duration(i) * time.Hour), DiskUsedBytes: int64(10+i) << 30, DiskTotalBytes: 100 << 30})
	}
	d, ok := DaysUntilFull(h)
	if !ok || d < 2.7 || d > 2.8 { // 66 GiB free / 24 GiB per day
		t.Fatalf("days %v %v", d, ok)
	}
	if g := GrowthPerDay(h); g != 24<<30 {
		t.Fatalf("growth %d", g)
	}
	for i := range h {
		h[i].DiskUsedBytes = 10 << 30
	}
	if _, ok := DaysUntilFull(h); ok {
		t.Fatal("flat usage predicted full")
	}
}

func TestAnalyzeDirBoundedAndNoSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "big"), make([]byte, 1<<20), 0o644)
	os.Symlink(outside, filepath.Join(root, "link"))
	os.MkdirAll(filepath.Join(root, "a", "b"), 0o755)
	os.WriteFile(filepath.Join(root, "a", "b", "f1"), []byte(strings.Repeat("x", 9000)), 0o644)
	os.WriteFile(filepath.Join(root, "top"), []byte("x"), 0o644)
	a, err := AnalyzeDir(context.Background(), root, 1000, 8, 5)
	if err != nil {
		t.Fatal(err)
	}
	if a.Files != 2 || a.Directories[0].Path != filepath.Join(root, "a") || a.LargestFiles[0].Bytes != 9000 {
		t.Fatalf("analysis: %+v", a)
	}
	for _, f := range a.LargestFiles {
		if strings.HasPrefix(f.Path, filepath.Join(root, "link")) {
			t.Fatal("followed a symlink")
		}
	}
	for i := 0; i < 50; i++ {
		os.WriteFile(filepath.Join(root, "a", "n"+string(rune('A'+i))), nil, 0o644)
	}
	if a, _ := AnalyzeDir(context.Background(), root, 10, 8, 5); !a.Truncated {
		t.Fatal("budget not enforced")
	}
}

func TestUpdatesParsingNeverInstalls(t *testing.T) {
	apt := "Listing...\nopenssl/noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\ncurl/noble-updates 8.5.0-2ubuntu10.5 amd64 [upgradable from: 8.5.0-2ubuntu10.4]\n"
	p, sec := ParseAptUpgradable(apt)
	if len(p) != 2 || sec != 1 {
		t.Fatalf("apt: %v %d", p, sec)
	}
	dnf := "\nkernel.x86_64   6.8.9-300.fc40   updates\nopenssl.x86_64  1:3.2.2-3.fc40   updates\nObsoleting Packages\n"
	if d := ParseDnfCheckUpdate(dnf); len(d) != 2 {
		t.Fatalf("dnf: %v", d)
	}
	var calls []string
	run := func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return apt, nil
	}
	look := func(n string) (string, error) {
		if n == "apt" {
			return "/usr/bin/apt", nil
		}
		return "", errors.New("no")
	}
	reboot := filepath.Join(t.TempDir(), "reboot-required")
	os.WriteFile(reboot, nil, 0o644)
	u := CheckUpdates(context.Background(), run, look, reboot)
	if !u.Checked || u.Available != 2 || u.Security != 1 || !u.RebootRequired {
		t.Fatalf("updates: %+v", u)
	}
	for _, c := range calls {
		if strings.Contains(c, "install") || strings.Contains(c, "upgrade ") || strings.Contains(c, "update") {
			t.Fatalf("mutating command: %s", c)
		}
	}
}

func TestAnalyzeLogs(t *testing.T) {
	root := t.TempDir()
	cfg := config.Defaults()
	cfg.Cleanup.Logs.Directories = []string{root}
	cfg.Analysis.LargeFileMB = 1
	os.WriteFile(filepath.Join(root, "big.log"), make([]byte, 2<<20), 0o644)
	os.WriteFile(filepath.Join(root, "big.log.1"), make([]byte, 1000), 0o644)
	os.WriteFile(filepath.Join(root, "big.log.2.gz"), make([]byte, 100), 0o644)
	la, err := AnalyzeLogs(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if la.RotatedBytes != 1100 || la.UncompressedRotate != 1000 || len(la.Findings) != 1 {
		t.Fatalf("logs: %+v", la)
	}
}
