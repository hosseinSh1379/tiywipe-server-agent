// Package maintenance turns monitoring data into findings and recommendations. It reports; it never changes the
// system (no updates are installed, no services restarted, nothing rebooted).
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/monitor"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
)

type Severity string

const (
	OK       Severity = "ok"
	Warning  Severity = "warning"
	Critical Severity = "critical"
)

func rank(s Severity) int {
	switch s {
	case Critical:
		return 2
	case Warning:
		return 1
	}
	return 0
}

// Worst returns the most severe of the findings (OK when there are none).
func Worst(fs []Finding) Severity {
	w := OK
	for _, f := range fs {
		if rank(f.Severity) > rank(w) {
			w = f.Severity
		}
	}
	return w
}

type Finding struct {
	Check          string   `json:"check"`
	Severity       Severity `json:"severity"`
	Message        string   `json:"message"`
	Recommendation string   `json:"recommendation,omitempty"`
}

// Health evaluates a snapshot against the configured thresholds.
func Health(cfg *config.Config, s *monitor.Snapshot, history []state.Sample) []Finding {
	var out []Finding
	add := func(check string, sev Severity, msg, rec string) {
		out = append(out, Finding{Check: check, Severity: sev, Message: msg, Recommendation: rec})
	}
	level := func(v float64, warn, crit int) Severity {
		switch {
		case v >= float64(crit):
			return Critical
		case v >= float64(warn):
			return Warning
		}
		return OK
	}
	for _, f := range s.Filesystems {
		if f.ReadOnly {
			continue
		}
		sev := level(f.UsedPercent, cfg.Disk.WarningPercent, cfg.Disk.CriticalPercent)
		msg := fmt.Sprintf("%s is %.1f%% full (%s free of %s)", f.Mount, f.UsedPercent, cleanup.HumanBytes(f.FreeBytes), cleanup.HumanBytes(f.TotalBytes))
		rec := ""
		if sev != OK {
			rec = "run `tidywipe scan` to see what can be reclaimed safely and `tidywipe disk analyze` for the largest directories"
		}
		add("disk:"+f.Mount, sev, msg, rec)
		if f.InodesTotal > 0 {
			isev := level(f.InodesUsedPercent, cfg.Disk.InodeWarningPercent, cfg.Disk.InodeCriticalPercent)
			if isev != OK {
				add("inodes:"+f.Mount, isev, fmt.Sprintf("%s has used %.1f%% of its inodes", f.Mount, f.InodesUsedPercent),
					"many small files (sessions, caches, mail queues) usually cause this; `tidywipe disk analyze --path <dir>` helps locate them")
			}
		}
	}
	if days, ok := DaysUntilFull(history); ok && days < 14 {
		sev := Warning
		if days < 3 {
			sev = Critical
		}
		add("disk:growth", sev, fmt.Sprintf("at the recent growth rate the root filesystem is full in about %.1f days", days),
			"find what is growing with `tidywipe disk analyze` and `tidywipe logs analyze`")
	}
	if s.Memory.TotalBytes > 0 {
		sev := level(s.Memory.UsedPercent, cfg.Memory.WarningPercent, cfg.Memory.CriticalPercent)
		rec := ""
		if sev != OK {
			rec = "check the largest processes (ps aux --sort=-rss | head); consider more memory or a memory limit for the service"
		}
		add("memory", sev, fmt.Sprintf("memory %.1f%% used (%s of %s)", s.Memory.UsedPercent,
			cleanup.HumanBytes(s.Memory.UsedBytes), cleanup.HumanBytes(s.Memory.TotalBytes)), rec)
	}
	if s.Memory.SwapTotalBytes > 0 {
		pct := float64(s.Memory.SwapUsedBytes) / float64(s.Memory.SwapTotalBytes) * 100
		if pct >= 80 {
			add("swap", Warning, fmt.Sprintf("swap %.0f%% used", pct), "sustained swap use slows the server; check memory usage")
		}
	}
	if c := s.CPU.Cores; c > 0 {
		perCore := s.CPU.Load5 / float64(c)
		switch {
		case perCore >= 2:
			add("load", Critical, fmt.Sprintf("5-minute load %.2f on %d cores", s.CPU.Load5, c), "the server is overloaded; look at top/htop")
		case perCore >= 1:
			add("load", Warning, fmt.Sprintf("5-minute load %.2f on %d cores", s.CPU.Load5, c), "the CPU is saturated")
		default:
			add("load", OK, fmt.Sprintf("5-minute load %.2f on %d cores", s.CPU.Load5, c), "")
		}
	}
	if s.Services.Systemd {
		if s.Services.FailedCount > 0 {
			add("services:failed", Warning, fmt.Sprintf("%d failed systemd unit(s): %s", s.Services.FailedCount, strings.Join(s.Services.FailedUnits, ", ")),
				"inspect with `systemctl status <unit>` and `journalctl -u <unit>`; TidyWipe never restarts services")
		} else if s.Services.Error == "" {
			add("services:failed", OK, "no failed systemd units", "")
		}
		for _, u := range s.Services.Watched {
			if u.Active != "active" {
				add("service:"+u.Name, Critical, fmt.Sprintf("watched unit %s is %s (%s, load: %s)", u.Name, u.Active, u.Sub, u.Load),
					"inspect with `systemctl status "+u.Name+"`")
			}
		}
	}
	return out
}

// DaysUntilFull estimates when the root filesystem fills up from a linear fit of the samples (needs ≥ 6 h of data
// and a positive trend).
func DaysUntilFull(h []state.Sample) (float64, bool) {
	if len(h) < 10 {
		return 0, false
	}
	first, last := h[0], h[len(h)-1]
	span := last.At.Sub(first.At)
	if span < 6*time.Hour || last.DiskTotalBytes <= 0 {
		return 0, false
	}
	// Least squares over (seconds, used bytes).
	var sx, sy, sxx, sxy float64
	n := float64(len(h))
	for _, s := range h {
		x := s.At.Sub(first.At).Seconds()
		y := float64(s.DiskUsedBytes)
		sx, sy, sxx, sxy = sx+x, sy+y, sxx+x*x, sxy+x*y
	}
	den := n*sxx - sx*sx
	if den == 0 {
		return 0, false
	}
	slope := (n*sxy - sx*sy) / den // bytes per second
	if slope <= 0 {
		return 0, false
	}
	free := float64(last.DiskTotalBytes - last.DiskUsedBytes)
	return free / slope / 86400, true
}

// GrowthPerDay is the root filesystem's change in used bytes per day over the history (0 when unknown).
func GrowthPerDay(h []state.Sample) int64 {
	if len(h) < 2 {
		return 0
	}
	span := h[len(h)-1].At.Sub(h[0].At)
	if span < time.Hour {
		return 0
	}
	return int64(float64(h[len(h)-1].DiskUsedBytes-h[0].DiskUsedBytes) / span.Hours() * 24)
}

// ---- disk analysis --------------------------------------------------------------------------------------------

type DirUsage struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
	Files int    `json:"files"`
}

type FileUsage struct {
	Path       string    `json:"path"`
	Bytes      int64     `json:"bytes"`
	ModifiedAt time.Time `json:"modified_at"`
}

type DiskAnalysis struct {
	Path         string      `json:"path"`
	TotalBytes   int64       `json:"total_bytes"`
	Files        int         `json:"files"`
	Directories  []DirUsage  `json:"directories"`
	LargestFiles []FileUsage `json:"largest_files"`
	Truncated    bool        `json:"truncated"`
	Denied       int         `json:"permission_denied"`
	Elapsed      string      `json:"elapsed"`
}

// AnalyzeDir measures the immediate subdirectories of root and the largest files below it. Bounded by maxEntries
// and maxDepth; never follows symlinks and never leaves root's filesystem. Reads metadata only.
func AnalyzeDir(ctx context.Context, root string, maxEntries, maxDepth, top int) (*DiskAnalysis, error) {
	start := time.Now()
	fi, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	rootDev := devOf(fi)
	a := &DiskAnalysis{Path: root}
	dirs := map[string]*DirUsage{}
	budget := maxEntries
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				a.Denied++
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == root {
			return nil
		}
		if budget--; budget < 0 {
			a.Truncated = true
			return fs.SkipAll
		}
		rel := strings.TrimPrefix(path, strings.TrimSuffix(root, "/")+"/")
		if d.IsDir() {
			info, err := d.Info()
			if err != nil || devOf(info) != rootDev || strings.Count(rel, "/")+1 >= maxDepth {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		size := allocated(info)
		a.TotalBytes += size
		a.Files++
		top1, _, _ := strings.Cut(rel, "/")
		key := filepath.Join(root, top1)
		if !strings.Contains(rel, "/") {
			key = root + " (files)"
		}
		du := dirs[key]
		if du == nil {
			du = &DirUsage{Path: key}
			dirs[key] = du
		}
		du.Bytes += size
		du.Files++
		a.LargestFiles = insertTop(a.LargestFiles, FileUsage{Path: path, Bytes: size, ModifiedAt: info.ModTime().UTC()}, top)
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return a, err
	}
	for _, d := range dirs {
		a.Directories = append(a.Directories, *d)
	}
	sort.Slice(a.Directories, func(i, j int) bool { return a.Directories[i].Bytes > a.Directories[j].Bytes })
	if len(a.Directories) > top {
		a.Directories = a.Directories[:top]
	}
	a.Elapsed = time.Since(start).Round(time.Millisecond).String()
	return a, nil
}

func insertTop(list []FileUsage, f FileUsage, top int) []FileUsage {
	if len(list) >= top && f.Bytes <= list[len(list)-1].Bytes {
		return list
	}
	i := sort.Search(len(list), func(i int) bool { return list[i].Bytes < f.Bytes })
	list = append(list, FileUsage{})
	copy(list[i+1:], list[i:])
	list[i] = f
	if len(list) > top {
		list = list[:top]
	}
	return list
}

// ---- log analysis ---------------------------------------------------------------------------------------------

type LogAnalysis struct {
	Root               string      `json:"root"`
	TotalBytes         int64       `json:"total_bytes"`
	Directories        []DirUsage  `json:"directories"`
	LargestFiles       []FileUsage `json:"largest_files"`
	RotatedBytes       int64       `json:"rotated_bytes"`
	UncompressedRotate int64       `json:"uncompressed_rotated_bytes"`
	JournalBytes       int64       `json:"journal_bytes"`
	JournalKnown       bool        `json:"journal_known"`
	Findings           []Finding   `json:"findings"`
	Denied             int         `json:"permission_denied"`
}

var (
	rotatedRe  = regexp.MustCompile(`(\.[0-9]{1,3}|-[0-9]{8}([0-9]{2})?|\.old)(\.(gz|xz|bz2|zst|lz4))?$`)
	compressRe = regexp.MustCompile(`\.(gz|xz|bz2|zst|lz4)$`)
)

// AnalyzeLogs reports log volume without reading any log contents.
func AnalyzeLogs(ctx context.Context, cfg *config.Config, run cleanup.Runner) (*LogAnalysis, error) {
	root := "/var/log"
	if len(cfg.Cleanup.Logs.Directories) > 0 {
		root = cfg.Cleanup.Logs.Directories[0]
	}
	da, err := AnalyzeDir(ctx, root, cfg.Analysis.MaxScanEntries, cfg.Analysis.MaxDepth, 15)
	if err != nil {
		return nil, err
	}
	la := &LogAnalysis{Root: root, TotalBytes: da.TotalBytes, Directories: da.Directories, LargestFiles: da.LargestFiles, Denied: da.Denied}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if strings.Count(strings.TrimPrefix(path, root), "/") >= cfg.Analysis.MaxDepth {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !rotatedRe.MatchString(d.Name()) {
			return nil
		}
		if info, err := d.Info(); err == nil {
			la.RotatedBytes += info.Size()
			if !compressRe.MatchString(d.Name()) {
				la.UncompressedRotate += info.Size()
			}
		}
		return nil
	})
	if run != nil {
		if out, err := run(ctx, 20*time.Second, "journalctl", "--disk-usage"); err == nil {
			la.JournalBytes, la.JournalKnown = cleanup.ParseJournalUsage(out)
		}
	}
	large := int64(cfg.Analysis.LargeFileMB) << 20
	for _, f := range la.LargestFiles {
		if f.Bytes >= large && !rotatedRe.MatchString(f.Path) {
			la.Findings = append(la.Findings, Finding{Check: "log:" + f.Path, Severity: Warning,
				Message:        fmt.Sprintf("%s is %s and not rotated", f.Path, cleanup.HumanBytes(f.Bytes)),
				Recommendation: "add a logrotate rule with size/rotate/compress (or fix the application's log level)"})
		}
	}
	if la.UncompressedRotate >= 100<<20 {
		la.Findings = append(la.Findings, Finding{Check: "log:compression", Severity: Warning,
			Message:        fmt.Sprintf("%s of rotated logs are uncompressed", cleanup.HumanBytes(la.UncompressedRotate)),
			Recommendation: "enable `compress` (and `delaycompress`) in /etc/logrotate.conf"})
	}
	if la.JournalKnown && la.JournalBytes > int64(cfg.Cleanup.Journal.MaxSizeMB)<<20 {
		la.Findings = append(la.Findings, Finding{Check: "log:journal", Severity: Warning,
			Message:        fmt.Sprintf("the systemd journal uses %s (configured limit %d MB)", cleanup.HumanBytes(la.JournalBytes), cfg.Cleanup.Journal.MaxSizeMB),
			Recommendation: "set SystemMaxUse= in /etc/systemd/journald.conf, or run `sudo tidywipe cleanup --safe --category journal`"})
	}
	return la, nil
}

// ---- updates --------------------------------------------------------------------------------------------------

type Updates struct {
	Manager        string   `json:"manager"`
	Checked        bool     `json:"checked"`
	Available      int      `json:"available"`
	Security       int      `json:"security"`
	Packages       []string `json:"packages,omitempty"`
	RebootRequired bool     `json:"reboot_required"`
	Note           string   `json:"note,omitempty"`
}

// CheckUpdates reads the package manager's existing metadata. It does not refresh repositories (no network, no root
// needed) and never installs anything.
func CheckUpdates(ctx context.Context, run cleanup.Runner, look func(string) (string, error), rebootFile string) *Updates {
	u := &Updates{}
	if _, err := os.Stat(rebootFile); err == nil {
		u.RebootRequired = true
	}
	switch {
	case has(look, "apt"):
		u.Manager = "apt"
		out, err := run(ctx, 60*time.Second, "apt", "list", "--upgradable")
		if err != nil {
			u.Note = "apt list --upgradable failed: " + err.Error()
			return u
		}
		u.Checked = true
		u.Packages, u.Security = ParseAptUpgradable(out)
		u.Available = len(u.Packages)
		u.Note = "based on the last `apt update`; TidyWipe does not refresh package lists or install updates"
	case has(look, "dnf"):
		u.Manager = "dnf"
		out, err := run(ctx, 90*time.Second, "dnf", "-C", "-q", "check-update")
		// dnf check-update exits 100 when updates are available.
		var ee interface{ ExitCode() int }
		if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 100) {
			u.Note = "dnf check-update failed (the metadata cache may be empty): " + err.Error()
			return u
		}
		u.Checked = true
		u.Packages = ParseDnfCheckUpdate(out)
		u.Available = len(u.Packages)
		u.Note = "based on cached metadata; TidyWipe does not install updates"
	default:
		u.Note = "no supported package manager (apt, dnf) found"
	}
	if len(u.Packages) > 100 {
		u.Packages = u.Packages[:100]
	}
	return u
}

func has(look func(string) (string, error), name string) bool {
	_, err := look(name)
	return err == nil
}

// ParseAptUpgradable parses `apt list --upgradable` (e.g. "openssl/noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: …]").
func ParseAptUpgradable(out string) (pkgs []string, security int) {
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "[upgradable") {
			continue
		}
		name, rest, ok := strings.Cut(line, "/")
		if !ok {
			continue
		}
		pkgs = append(pkgs, name)
		if suite, _, _ := strings.Cut(rest, " "); strings.Contains(suite, "security") {
			security++
		}
	}
	return pkgs, security
}

// ParseDnfCheckUpdate parses `dnf check-update` output lines "name.arch  version  repo".
func ParseDnfCheckUpdate(out string) []string {
	var pkgs []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasPrefix(line, " ") || strings.EqualFold(f[0], "Obsoleting") {
			continue
		}
		if _, err := strconv.Atoi(f[1][:1]); err != nil && !strings.Contains(f[1], ":") {
			continue
		}
		pkgs = append(pkgs, f[0])
	}
	return pkgs
}
