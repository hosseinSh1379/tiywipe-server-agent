package monitor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParsers(t *testing.T) {
	data, _ := os.ReadFile("testdata/mountinfo")
	m := ParseMountinfo(string(data))
	if len(m) != 7 || m[4].Point != "/mnt/my data" || !m[4].ReadOnly || m[0].Type != "ext4" {
		t.Fatalf("mountinfo: %+v", m)
	}
	mem, err := ParseMeminfo(strings.NewReader("MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 250 kB\nSwapTotal: 400 kB\nSwapFree: 100 kB\n"))
	if err != nil || mem.TotalBytes != 1024000 || mem.UsedBytes != 750*1024 || mem.UsedPercent != 75 || mem.SwapUsedBytes != 300*1024 {
		t.Fatalf("meminfo: %+v %v", mem, err)
	}
	if _, err := ParseMeminfo(strings.NewReader("garbage")); err == nil {
		t.Fatal("garbage meminfo accepted")
	}
	n := ParseNetDev("Inter-|   Receive\n face |bytes\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 100 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n  wg0: 5 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n")
	if n.RxBytes != 105 || n.TxBytes != 207 || len(n.Interfaces) != 2 {
		t.Fatalf("netdev: %+v", n)
	}
	a, _ := parseCPULine("cpu  100 0 100 700 100 0 0 0 0 0")
	b, _ := parseCPULine("cpu  200 0 200 1300 200 0 0 0 0 0")
	if p := CPUPercent(a, b); p != 22.2 {
		t.Fatalf("cpu percent %v", p)
	}
	if p := CPUPercent(b, a); p != 0 {
		t.Fatalf("counter reset gave %v", p)
	}
	units, count := ParseFailedUnits("● nginx.service loaded failed failed A web server\nfoo.service loaded failed failed Foo\n\n", 1)
	if count != 2 || len(units) != 1 || units[0] != "nginx.service" {
		t.Fatalf("failed units: %v %d", units, count)
	}
	show := ParseShow("Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\nId=x.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n")
	if len(show) != 2 || show[0].Active != "active" || show[1].Load != "not-found" {
		t.Fatalf("show: %+v", show)
	}
	os := filepath.Join(t.TempDir(), "os-release")
	writeFile(t, os, "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n")
	if p, id := ParseOSRelease(os); p != "Ubuntu 24.04.1 LTS" || id != "ubuntu" {
		t.Fatalf("os-release: %s %s", p, id)
	}
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollectFromFixtureProc(t *testing.T) {
	proc := t.TempDir()
	os.MkdirAll(filepath.Join(proc, "self"), 0o755)
	os.MkdirAll(filepath.Join(proc, "net"), 0o755)
	mi, _ := os.ReadFile("testdata/mountinfo")
	writeFile(t, filepath.Join(proc, "self", "mountinfo"), string(mi))
	writeFile(t, filepath.Join(proc, "stat"), "cpu  100 0 100 700 100 0 0 0 0 0\n")
	writeFile(t, filepath.Join(proc, "loadavg"), "0.50 0.40 0.30 1/200 999\n")
	writeFile(t, filepath.Join(proc, "meminfo"), "MemTotal: 2048 kB\nMemAvailable: 1024 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	writeFile(t, filepath.Join(proc, "net", "dev"), "h\nh\n eth0: 10 0 0 0 0 0 0 0 20 0 0 0 0 0 0 0\n")
	writeFile(t, filepath.Join(proc, "uptime"), "12345.67 100.00\n")
	c := NewCollector([]string{"nginx.service"})
	c.ProcRoot = proc
	c.SystemdProbe = proc // exists: pretend systemd
	c.Statfs = func(path string, st *unix.Statfs_t) error {
		*st = unix.Statfs_t{Bsize: 4096, Blocks: 1000, Bfree: 300, Bavail: 250, Files: 100, Ffree: 25}
		return nil
	}
	var calls [][]string
	c.Systemctl = func(_ context.Context, args ...string) (string, error) {
		calls = append(calls, args)
		if args[0] == "list-units" {
			return "bad.service loaded failed failed Bad\n", nil
		}
		return "Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\n", nil
	}
	s, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.CPU.Load1 != 0.5 || s.Memory.UsedPercent != 50 || s.Host.UptimeSeconds != 12345 || s.Network.TxBytes != 20 {
		t.Fatalf("snapshot: %+v", s)
	}
	// ext4 (deduplicated bind mount), vfat, tmpfs /tmp, xfs; no proc, no squashfs snap.
	var mounts []string
	for _, f := range s.Filesystems {
		mounts = append(mounts, f.Mount)
	}
	if strings.Join(mounts, ",") != "/,/boot,/mnt/my data,/tmp" {
		t.Fatalf("filesystems: %v", mounts)
	}
	f := s.Filesystems[0]
	if f.UsedBytes != 700*4096 || f.FreeBytes != 250*4096 || f.UsedPercent != 73.7 || f.InodesUsedPercent != 75 {
		t.Fatalf("statfs math: %+v", f)
	}
	if s.Services.FailedCount != 1 || len(s.Services.Watched) != 1 || s.Services.Watched[0].Sub != "running" {
		t.Fatalf("services: %+v", s.Services)
	}
	if calls[1][len(calls[1])-2] != "--" { // unit names can never be parsed as options
		t.Fatalf("systemctl show args: %v", calls[1])
	}
	if r := Root(s.Filesystems, "/tmp/x"); r == nil || r.Mount != "/tmp" {
		t.Fatalf("root: %+v", r)
	}
}

func TestCollectRealSystemReadOnly(t *testing.T) {
	// Reads this machine's /proc (read-only) to make sure parsing works on a real kernel.
	c := NewCollector(nil)
	c.Systemctl = func(context.Context, ...string) (string, error) { return "", nil }
	s, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Memory.TotalBytes <= 0 || s.CPU.Cores <= 0 || len(s.Filesystems) == 0 || s.Host.Kernel == "" {
		t.Fatalf("real snapshot incomplete: %+v", s)
	}
}
