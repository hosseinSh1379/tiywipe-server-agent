// Package monitor collects Linux metrics from /proc, /sys, statfs and systemctl. It never walks the filesystem and
// never reads file contents other than kernel interfaces and /etc/os-release.
package monitor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/sysexec"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type Snapshot struct {
	At          time.Time    `json:"at"`
	Host        Host         `json:"host"`
	CPU         CPU          `json:"cpu"`
	Memory      Memory       `json:"memory"`
	Filesystems []Filesystem `json:"filesystems"`
	Network     Network      `json:"network"`
	Services    Services     `json:"services"`
}

type Host struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	OSID          string `json:"os_id"`
	Kernel        string `json:"kernel"`
	Arch          string `json:"arch"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

type CPU struct {
	Percent float64 `json:"percent"`
	Cores   int     `json:"cores"`
	Load1   float64 `json:"load1"`
	Load5   float64 `json:"load5"`
	Load15  float64 `json:"load15"`
}

type Memory struct {
	TotalBytes     int64   `json:"total_bytes"`
	AvailableBytes int64   `json:"available_bytes"`
	UsedBytes      int64   `json:"used_bytes"`
	UsedPercent    float64 `json:"used_percent"`
	SwapTotalBytes int64   `json:"swap_total_bytes"`
	SwapUsedBytes  int64   `json:"swap_used_bytes"`
}

type Filesystem struct {
	Mount             string  `json:"mount"`
	Device            string  `json:"device"`
	Type              string  `json:"type"`
	TotalBytes        int64   `json:"total_bytes"`
	FreeBytes         int64   `json:"free_bytes"` // available to unprivileged users
	UsedBytes         int64   `json:"used_bytes"`
	UsedPercent       float64 `json:"used_percent"`
	InodesTotal       int64   `json:"inodes_total"`
	InodesFree        int64   `json:"inodes_free"`
	InodesUsedPercent float64 `json:"inodes_used_percent"`
	ReadOnly          bool    `json:"read_only"`
}

type Network struct {
	RxBytes    int64              `json:"rx_bytes"`
	TxBytes    int64              `json:"tx_bytes"`
	Interfaces []NetworkInterface `json:"interfaces"`
}

type NetworkInterface struct {
	Name    string `json:"name"`
	RxBytes int64  `json:"rx_bytes"`
	TxBytes int64  `json:"tx_bytes"`
}

type Services struct {
	Systemd     bool        `json:"systemd"`
	FailedCount int         `json:"failed_count"`
	FailedUnits []string    `json:"failed_units"`
	Watched     []UnitState `json:"watched"`
	Error       string      `json:"error,omitempty"`
}

type UnitState struct {
	Name   string `json:"name"`
	Load   string `json:"load"`
	Active string `json:"active"`
	Sub    string `json:"sub"`
}

// Collector holds the previous CPU reading so consecutive samples measure CPU over the interval between them.
type Collector struct {
	ProcRoot     string // "/proc"
	OSRelease    string // "/etc/os-release"
	SystemdProbe string // "/run/systemd/system"
	Watch        []string
	// Statfs is replaceable in tests.
	Statfs func(path string, st *unix.Statfs_t) error
	// Systemctl runs systemctl with arguments (no shell). Replaceable in tests.
	Systemctl func(ctx context.Context, args ...string) (string, error)

	mu      sync.Mutex
	prevCPU *cpuTimes
}

func NewCollector(watch []string) *Collector {
	return &Collector{ProcRoot: "/proc", OSRelease: "/etc/os-release", SystemdProbe: "/run/systemd/system", Watch: watch,
		Statfs: unix.Statfs, Systemctl: runSystemctl}
}

// Collect takes a snapshot. Without a previous CPU reading it measures CPU over a short window (250 ms).
func (c *Collector) Collect(ctx context.Context) (*Snapshot, error) {
	s := &Snapshot{At: time.Now().UTC()}
	var errs []error
	s.Host = c.host()
	cpu, err := c.cpu(ctx)
	if err != nil {
		errs = append(errs, err)
	}
	s.CPU = cpu
	if s.Memory, err = c.memory(); err != nil {
		errs = append(errs, err)
	}
	if s.Filesystems, err = c.filesystems(); err != nil {
		errs = append(errs, err)
	}
	if s.Network, err = c.network(); err != nil {
		errs = append(errs, err)
	}
	s.Services = c.services(ctx)
	if len(errs) == 3 { // nothing usable
		return s, errors.Join(errs...)
	}
	return s, nil
}

func (c *Collector) proc(name string) string { return filepath.Join(c.ProcRoot, name) }

func (c *Collector) host() Host {
	h := Host{Arch: runtime.GOARCH}
	h.Hostname, _ = os.Hostname()
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		h.Kernel = unix.ByteSliceToString(u.Release[:])
		if m := unix.ByteSliceToString(u.Machine[:]); m != "" {
			h.Arch = m
		}
	}
	if data, err := os.ReadFile(c.proc("uptime")); err == nil {
		if f := strings.Fields(string(data)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				h.UptimeSeconds = int64(v)
			}
		}
	}
	h.OS, h.OSID = ParseOSRelease(c.OSRelease)
	return h
}

// ParseOSRelease returns PRETTY_NAME and ID from an os-release file.
func ParseOSRelease(path string) (pretty, id string) {
	f, err := os.Open(path)
	if err != nil {
		return "Linux", "linux"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "PRETTY_NAME":
			pretty = v
		case "ID":
			id = v
		}
	}
	if pretty == "" {
		pretty = "Linux"
	}
	return pretty, id
}

type cpuTimes struct{ idle, total uint64 }

func (c *Collector) readCPU() (*cpuTimes, error) {
	f, err := os.Open(c.proc("stat"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return nil, errors.New("empty /proc/stat")
	}
	return parseCPULine(sc.Text())
}

func parseCPULine(line string) (*cpuTimes, error) {
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return nil, fmt.Errorf("unexpected /proc/stat line %q", line)
	}
	var t cpuTimes
	for i, v := range f[1:] {
		if i >= 8 { // guest and guest_nice are already counted in user and nice
			break
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil, err
		}
		t.total += n
		if i == 3 || i == 4 { // idle, iowait
			t.idle += n
		}
	}
	return &t, nil
}

func (c *Collector) cpu(ctx context.Context) (CPU, error) {
	out := CPU{Cores: runtime.NumCPU()}
	if data, err := os.ReadFile(c.proc("loadavg")); err == nil {
		if f := strings.Fields(string(data)); len(f) >= 3 {
			out.Load1, _ = strconv.ParseFloat(f[0], 64)
			out.Load5, _ = strconv.ParseFloat(f[1], 64)
			out.Load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, err := c.readCPU()
	if err != nil {
		return out, fmt.Errorf("cpu: %w", err)
	}
	prev := c.prevCPU
	if prev == nil {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		prev = cur
		if cur, err = c.readCPU(); err != nil {
			return out, fmt.Errorf("cpu: %w", err)
		}
	}
	c.prevCPU = cur
	out.Percent = CPUPercent(prev, cur)
	return out, nil
}

// CPUPercent is the busy share between two readings, 0–100.
func CPUPercent(prev, cur *cpuTimes) float64 {
	if cur.total <= prev.total {
		return 0
	}
	dt := float64(cur.total - prev.total)
	di := float64(cur.idle) - float64(prev.idle)
	if di < 0 {
		di = 0
	}
	return round1(clamp((dt-di)/dt*100, 0, 100))
}

func (c *Collector) memory() (Memory, error) {
	f, err := os.Open(c.proc("meminfo"))
	if err != nil {
		return Memory{}, fmt.Errorf("memory: %w", err)
	}
	defer f.Close()
	return ParseMeminfo(f)
}

// ParseMeminfo reads MemTotal, MemAvailable (or an estimate), SwapTotal and SwapFree.
func ParseMeminfo(r interface{ Read([]byte) (int, error) }) (Memory, error) {
	vals := map[string]int64{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		vals[k] = n
	}
	m := Memory{TotalBytes: vals["MemTotal"], SwapTotalBytes: vals["SwapTotal"]}
	if m.TotalBytes <= 0 {
		return m, errors.New("memory: MemTotal missing")
	}
	if a, ok := vals["MemAvailable"]; ok {
		m.AvailableBytes = a
	} else { // kernels before 3.14
		m.AvailableBytes = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	m.AvailableBytes = min(m.AvailableBytes, m.TotalBytes)
	m.UsedBytes = m.TotalBytes - m.AvailableBytes
	m.UsedPercent = round1(float64(m.UsedBytes) / float64(m.TotalBytes) * 100)
	m.SwapUsedBytes = max(0, m.SwapTotalBytes-vals["SwapFree"])
	return m, nil
}

// realFS are filesystem types that hold data. Pseudo filesystems, overlays and snaps are skipped.
var realFS = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true, "jfs": true,
	"reiserfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "fuseblk": true, "nfs": true, "nfs4": true,
	"cifs": true, "smb3": true, "bcachefs": true,
}

// Mount is one line of /proc/self/mountinfo.
type Mount struct {
	ID       string
	Device   string // major:minor
	Point    string
	Type     string
	Source   string
	ReadOnly bool
}

// ParseMountinfo parses /proc/<pid>/mountinfo (octal escapes in paths are decoded).
func ParseMountinfo(data string) []Mount {
	var out []Mount
	for _, line := range strings.Split(data, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		lf, rf := strings.Fields(left), strings.Fields(right)
		if len(lf) < 6 || len(rf) < 2 {
			continue
		}
		opts := "," + lf[5] + ","
		out = append(out, Mount{ID: lf[0], Device: lf[2], Point: unescape(lf[4]), Type: rf[0], Source: unescape(rf[1]),
			ReadOnly: strings.Contains(opts, ",ro,")})
	}
	return out
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Mounts returns the mount table of this process.
func (c *Collector) Mounts() ([]Mount, error) {
	data, err := os.ReadFile(c.proc("self/mountinfo"))
	if err != nil {
		return nil, err
	}
	return ParseMountinfo(string(data)), nil
}

func (c *Collector) filesystems() ([]Filesystem, error) {
	mounts, err := c.Mounts()
	if err != nil {
		return nil, fmt.Errorf("filesystems: %w", err)
	}
	seen := map[string]bool{}
	var out []Filesystem
	for _, m := range mounts {
		keep := realFS[m.Type] || (m.Type == "tmpfs" && (m.Point == "/tmp" || m.Point == "/var/tmp"))
		if !keep || seen[m.Device] || strings.HasPrefix(m.Point, "/snap/") {
			continue
		}
		seen[m.Device] = true
		var st unix.Statfs_t
		if c.Statfs(m.Point, &st) != nil {
			continue
		}
		fs := FromStatfs(m, &st)
		if fs.TotalBytes == 0 {
			continue
		}
		out = append(out, fs)
		if len(out) >= 50 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out, nil
}

// FromStatfs converts statfs numbers. "Used" follows df: total minus free-for-root; free is what users can use.
func FromStatfs(m Mount, st *unix.Statfs_t) Filesystem {
	bs := int64(st.Bsize)
	if st.Frsize > 0 {
		bs = int64(st.Frsize)
	}
	total, freeRoot, avail := int64(st.Blocks)*bs, int64(st.Bfree)*bs, int64(st.Bavail)*bs
	fs := Filesystem{Mount: m.Point, Device: m.Source, Type: m.Type, TotalBytes: total, FreeBytes: avail,
		UsedBytes: total - freeRoot, InodesTotal: int64(st.Files), InodesFree: int64(st.Ffree), ReadOnly: m.ReadOnly}
	if denom := fs.UsedBytes + avail; denom > 0 {
		fs.UsedPercent = round1(float64(fs.UsedBytes) / float64(denom) * 100)
	}
	if fs.InodesTotal > 0 {
		fs.InodesUsedPercent = round1(float64(fs.InodesTotal-fs.InodesFree) / float64(fs.InodesTotal) * 100)
	}
	return fs
}

func (c *Collector) network() (Network, error) {
	data, err := os.ReadFile(c.proc("net/dev"))
	if err != nil {
		return Network{}, fmt.Errorf("network: %w", err)
	}
	return ParseNetDev(string(data)), nil
}

// ParseNetDev sums receive/transmit byte counters of all interfaces except loopback.
func ParseNetDev(data string) Network {
	var n Network
	for _, line := range strings.Split(data, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if len(f) < 9 || name == "lo" {
			continue
		}
		rx, err1 := strconv.ParseInt(f[0], 10, 64)
		tx, err2 := strconv.ParseInt(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		n.RxBytes += rx
		n.TxBytes += tx
		if len(n.Interfaces) < 32 {
			n.Interfaces = append(n.Interfaces, NetworkInterface{Name: name, RxBytes: rx, TxBytes: tx})
		}
	}
	return n
}

func (c *Collector) services(ctx context.Context) Services {
	s := Services{}
	if _, err := os.Stat(c.SystemdProbe); err != nil {
		return s
	}
	s.Systemd = true
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := c.Systemctl(ctx, "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager")
	if err != nil {
		s.Error = "systemctl list-units failed: " + err.Error()
	} else {
		s.FailedUnits, s.FailedCount = ParseFailedUnits(out, 20)
	}
	if len(c.Watch) > 0 {
		args := append([]string{"show", "--no-pager", "-p", "Id,LoadState,ActiveState,SubState", "--"}, c.Watch...)
		if out, err := c.Systemctl(ctx, args...); err == nil {
			s.Watched = ParseShow(out)
		} else if s.Error == "" {
			s.Error = "systemctl show failed: " + err.Error()
		}
	}
	return s
}

// ParseFailedUnits returns up to limit unit names and the total count.
func ParseFailedUnits(out string, limit int) ([]string, int) {
	var units []string
	count := 0
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "● "))
		if len(f) == 0 {
			continue
		}
		count++
		if len(units) < limit {
			units = append(units, f[0])
		}
	}
	return units, count
}

// ParseShow parses `systemctl show -p Id,LoadState,ActiveState,SubState a b` (blank-line separated blocks).
func ParseShow(out string) []UnitState {
	var res []UnitState
	for _, block := range strings.Split(strings.TrimSpace(out), "\n\n") {
		u := UnitState{}
		for _, line := range strings.Split(block, "\n") {
			k, v, _ := strings.Cut(line, "=")
			switch k {
			case "Id":
				u.Name = v
			case "LoadState":
				u.Load = v
			case "ActiveState":
				u.Active = v
			case "SubState":
				u.Sub = v
			}
		}
		if u.Name != "" {
			res = append(res, u)
		}
	}
	return res
}

func runSystemctl(ctx context.Context, args ...string) (string, error) {
	cmd, err := sysexec.CommandContext(ctx, "systemctl", args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	if len(out) > 1<<20 {
		out = out[:1<<20]
	}
	return string(out), err
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

func clamp(v, lo, hi float64) float64 { return max(lo, min(hi, v)) }

// Root returns the filesystem holding path (the longest matching mount point).
func Root(fss []Filesystem, path string) *Filesystem {
	var best *Filesystem
	for i := range fss {
		m := fss[i].Mount
		if path == m || m == "/" || strings.HasPrefix(path, strings.TrimSuffix(m, "/")+"/") {
			if best == nil || len(m) > len(best.Mount) {
				best = &fss[i]
			}
		}
	}
	return best
}
