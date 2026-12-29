package cleanup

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

	"golang.org/x/sys/unix"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/sysexec"
)

// Runner runs a fixed system command (no shell) with a timeout and returns its standard output.
type Runner func(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error)

// Scanner discovers and classifies candidates. All dependencies are replaceable for tests.
type Scanner struct {
	Cfg      *config.Config
	ProcRoot string
	Now      func() time.Time
	Run      Runner
	LookPath func(string) (string, error)
	// ProbeInUse checks a deletable candidate for open descriptors (safefs.ProbeInUse); nil skips the check.
	ProbeInUse func(path string, st *unix.Stat_t) error
	Euid       int
	// Package-cache locations (replaceable in tests).
	AptArchives string
	DnfCache    string
	YumCache    string

	idx     *safefs.OpenIndex
	budget  int
	res     *ScanResult
	pkgBusy *bool
	// MaxKept bounds how many candidates are retained in the result (0 = all). Totals and per-category
	// summaries always count every candidate. The agent's periodic scan sets it to keep memory bounded.
	MaxKept int
	// Keep, if set, selects which candidates are retained (e.g. only SAFE_TO_CLEAN ones of the selected categories
	// during a cleanup run). Totals still count every candidate.
	Keep func(c *Candidate) bool
	// IncludeRecent also lists files that are still inside their retention period or minimum age, as
	// REVIEW_REQUIRED (never deleted automatically or by --safe). The helper sets it when
	// remote_cleanup.allow_manual_selection is on, so a desktop user can select them one by one.
	IncludeRecent bool

	byCat map[string]*CategorySummary
	// afterScan is a test hook run when Scan finishes.
	afterScan func()
}

// add counts a candidate in the totals and retains it when allowed.
func (s *Scanner) add(c Candidate) {
	sum := s.byCat[c.Category]
	sum.Candidates++
	sum.SizeBytes += c.SizeBytes
	sum.RecoverableBytes += c.RecoverableBytes
	sum.ByClass[c.Classification]++
	s.res.Totals[c.Classification]++
	switch c.Classification {
	case Safe:
		s.res.RecoverableBytes += c.RecoverableBytes
	case Review:
		s.res.ReviewBytes += c.SizeBytes
	}
	if s.Keep != nil && !s.Keep(&c) {
		s.res.Omitted++
		return
	}
	if s.MaxKept > 0 && len(s.res.Candidates) >= s.MaxKept {
		s.res.Omitted++
		return
	}
	s.res.Candidates = append(s.res.Candidates, c)
}

func NewScanner(cfg *config.Config) *Scanner {
	return &Scanner{Cfg: cfg, ProcRoot: "/proc", Now: time.Now, Run: RunCommand, LookPath: sysexec.LookPath, Euid: os.Geteuid(), ProbeInUse: safefs.ProbeInUse,
		AptArchives: "/var/cache/apt/archives", DnfCache: "/var/cache/dnf", YumCache: "/var/cache/yum"}
}

// CategoryOrder is the order categories are scanned and shown.
var CategoryOrder = []string{"logs", "temporary_files", "diagnostics", "application_caches", "journal", "package_cache", "docker_logs"}

// Scan discovers candidates in every enabled category. It reads metadata only and never modifies anything.
func (s *Scanner) Scan(ctx context.Context) (*ScanResult, error) {
	s.res = &ScanResult{StartedAt: s.Now().UTC(), Totals: map[Classification]int{}, Root: s.Euid == 0}
	s.byCat = map[string]*CategorySummary{}
	for _, cat := range CategoryOrder {
		s.byCat[cat] = &CategorySummary{Category: cat, Enabled: s.Cfg.CategoryEnabled(cat), ByClass: map[Classification]int{}}
	}
	s.budget = s.Cfg.Analysis.MaxScanEntries
	s.idx = safefs.ScanOpenFiles(s.ProcRoot, 2_000_000)
	s.res.OpenIndexComplete = s.idx.Complete
	if !s.idx.Complete {
		s.res.Warnings = append(s.res.Warnings, "not every process could be inspected for open files: "+
			"each file is checked again right before deletion and skipped if any process has it open")
	}
	cl := s.Cfg.Cleanup
	for _, cat := range CategoryOrder {
		if ctx.Err() != nil {
			return s.res, ctx.Err()
		}
		if !s.Cfg.CategoryEnabled(cat) {
			continue
		}
		switch cat {
		case "logs":
			s.scanDirs(ctx, cat, cl.Logs.Directories, cl.Logs.AgeDays(), s.logRule)
		case "temporary_files":
			s.scanDirs(ctx, cat, cl.TemporaryFiles.Directories, cl.TemporaryFiles.AgeDays(), s.tempRule)
		case "diagnostics":
			s.scanDirs(ctx, cat, cl.Diagnostics.Directories, cl.Diagnostics.AgeDays(), s.diagnosticRule)
		case "application_caches":
			s.scanDirs(ctx, cat, cl.ApplicationCaches.Directories, cl.ApplicationCaches.AgeDays(), s.tempRule)
		case "journal":
			s.scanJournal(ctx)
		case "package_cache":
			s.scanPackageCache(ctx)
		case "docker_logs":
			s.scanDockerLogs()
		}
	}
	s.summarize()
	s.res.FinishedAt = s.Now().UTC()
	if s.afterScan != nil {
		s.afterScan()
	}
	return s.res, nil
}

// rule decides whether a regular file in a scope is a candidate at all, and its base classification.
// It returns ok=false for files that are simply not of this category (never listed).
type rule func(rel, name string, st *unix.Stat_t, ageDays int, minAge int) (c *Candidate, ok bool)

var (
	rotatedRe   = regexp.MustCompile(`(\.[0-9]{1,3}(\.(gz|xz|bz2|zst|lz4|z|Z))?|\.(gz|xz|bz2|zst|lz4)|-[0-9]{8}([0-9]{2})?(\.(gz|xz|bz2|zst|lz4))?|\.old)$`)
	securityRe  = regexp.MustCompile(`^(wtmp|btmp|utmp|lastlog|faillog|tallylog)([.-]|$)`)
	authLogRe   = regexp.MustCompile(`^(auth\.log|secure|audit\.log|sudo\.log)([.-]|$)`)
	crashRe     = regexp.MustCompile(`(\.crash|\.upload|\.uploaded)$|^core[.-]`)
	protectedRe = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\.(pem|key|crt|cer|p12|pfx|jks|keystore|kdbx|gpg|asc|ovpn)$`),
		regexp.MustCompile(`(?i)(^|[._-])env([._-]|$)|^\.env`),
		regexp.MustCompile(`(?i)\.(sql|dump|bak|backup|db|sqlite|sqlite3|mdb|ibd|frm|myd|myi|wal|rdb|aof|tar|tgz|zip|7z)(\.(gz|xz|bz2|zst|lz4))?$`),
		regexp.MustCompile(`(?i)backup|snapshot|id_(rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts|shadow|passwd|htpasswd|secret|credential|token|wallet`),
	}
	// Temporary-directory entries owned by the system or other sessions: never touched.
	tempSkipRe = regexp.MustCompile(`^(systemd-private-.*|snap-private-tmp|\.X[0-9]*-lock|\.(X11|ICE|XIM|font|Test)-unix|tmux-.*|ssh-.*|pulse-.*|\.s\.PGSQL.*|mysql.*\.sock.*|\.(lock|pid))$`)
)

// ProtectedName reports whether a file name looks like a secret, a database, a backup or an archive.
func ProtectedName(name string) bool {
	base := rotatedRe.ReplaceAllString(name, "") // "server.key.1" is still a key
	for _, re := range protectedRe {
		if re.MatchString(name) || (base != "" && re.MatchString(base)) {
			return true
		}
	}
	return false
}

func (s *Scanner) logRule(rel, name string, st *unix.Stat_t, ageDays, minAge int) (*Candidate, bool) {
	if strings.HasSuffix(name, ".journal") || strings.HasSuffix(name, ".journal~") {
		return nil, false // journald's own files: the journal category handles them with journalctl
	}
	stripped := strings.TrimSuffix(name, filepathExtCompressed(name))
	switch {
	case securityRe.MatchString(name):
		c := &Candidate{Classification: Protected, Reason: "login and security records (wtmp/btmp/lastlog) are kept", Method: MethodNone}
		c.flag(FlagSecurityLog)
		return c, rotatedRe.MatchString(name) && ageDays >= minAge
	case !rotatedRe.MatchString(name):
		// An active log. Never deleted or truncated; very large ones are a recommendation to fix rotation.
		if st.Size >= int64(s.Cfg.Analysis.LargeFileMB)<<20 {
			c := &Candidate{Classification: Review, Method: MethodNone,
				Reason: fmt.Sprintf("active log of %s; configure logrotate (size/rotate/compress) for it — active logs are never deleted or truncated", HumanBytes(st.Size))}
			c.flag(FlagActiveLog)
			return c, true
		}
		return nil, false
	case ageDays < minAge && authLogRe.MatchString(stripped):
		if !s.IncludeRecent {
			return nil, false
		}
		c := &Candidate{Classification: Review, Method: MethodUnlink,
			Reason: fmt.Sprintf("rotated authentication/audit log, %d days old (retention %d days); keep it as long as your security retention policy requires", ageDays, minAge)}
		c.flag(FlagSecurityLog)
		c.flag(FlagRecent)
		return c, true
	case ageDays < minAge:
		if !s.IncludeRecent {
			return nil, false // rotated, but within the retention period
		}
		c := &Candidate{Classification: Review, Method: MethodUnlink,
			Reason: fmt.Sprintf("rotated log, %d days old, still within the %d-day retention; delete it only if you don't need it", ageDays, minAge)}
		c.flag(FlagRecent)
		return c, true
	case authLogRe.MatchString(stripped):
		c := &Candidate{Classification: Review, Method: MethodUnlink,
			Reason: fmt.Sprintf("rotated authentication/audit log older than %d days; keep it as long as your security retention policy requires", minAge)}
		c.flag(FlagSecurityLog)
		return c, true
	}
	return &Candidate{Classification: Safe, Method: MethodUnlink,
		Reason: fmt.Sprintf("rotated log older than the %d-day retention", minAge)}, true
}

func filepathExtCompressed(name string) string {
	for _, ext := range []string{".gz", ".xz", ".bz2", ".zst", ".lz4", ".z", ".Z"} {
		if strings.HasSuffix(name, ext) {
			return ext
		}
	}
	return ""
}

func (s *Scanner) tempRule(rel, name string, st *unix.Stat_t, ageDays, minAge int) (*Candidate, bool) {
	if ageDays < minAge && s.IncludeRecent && minAge > 0 {
		c := &Candidate{Classification: Review, Method: MethodUnlink,
			Reason: fmt.Sprintf("changed %d days ago, younger than the %d-day minimum in an approved directory; a program may still need it", ageDays, minAge)}
		c.flag(FlagRecent)
		return c, true
	}
	if ageDays < minAge {
		return nil, false
	}
	return &Candidate{Classification: Safe, Method: MethodUnlink,
		Reason: fmt.Sprintf("not modified or changed for %d days (minimum %d) in an approved directory", ageDays, minAge)}, true
}

func (s *Scanner) diagnosticRule(rel, name string, st *unix.Stat_t, ageDays, minAge int) (*Candidate, bool) {
	if !crashRe.MatchString(name) {
		return nil, false
	}
	if ageDays < minAge && s.IncludeRecent && minAge > 0 {
		c := &Candidate{Classification: Review, Method: MethodUnlink,
			Reason: fmt.Sprintf("crash report or core dump, %d days old (minimum %d); it may still be needed to investigate a crash", ageDays, minAge)}
		c.flag(FlagRecent)
		return c, true
	}
	if ageDays < minAge {
		return nil, false
	}
	return &Candidate{Classification: Safe, Method: MethodUnlink,
		Reason: fmt.Sprintf("crash report or core dump older than %d days", minAge)}, true
}

// scanDirs walks each approved scope (bounded depth and entries, no symlinks, no other filesystems).
func (s *Scanner) scanDirs(ctx context.Context, cat string, dirs []string, minAge int, r rule) {
	for _, scope := range dirs {
		if ctx.Err() != nil {
			return
		}
		s.scanScope(ctx, cat, scope, minAge, r)
	}
}

func (s *Scanner) warn(format string, a ...any) {
	if len(s.res.Warnings) < 50 {
		s.res.Warnings = append(s.res.Warnings, fmt.Sprintf(format, a...))
	}
}

// CanonicalScope checks that a scope is a real directory whose path contains no symlinks, and returns its identity.
func CanonicalScope(scope string) (safefs.FileID, error) {
	st, err := safefs.Lstat(scope)
	if err != nil {
		return safefs.FileID{}, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return safefs.FileID{}, errors.New("is a symlink")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return safefs.FileID{}, errors.New("is not a directory")
	}
	if real, err := filepath.EvalSymlinks(scope); err != nil || real != scope {
		return safefs.FileID{}, fmt.Errorf("resolves to %q through a symlink", real)
	}
	return safefs.FileID{Dev: uint64(st.Dev), Ino: st.Ino}, nil
}

func (s *Scanner) scanScope(ctx context.Context, cat, scope string, minAge int, r rule) {
	if err := config.ValidateScope(scope); err != nil {
		s.warn("%s: %v", cat, err)
		return
	}
	if p, bad := config.UnderProtected(scope, s.Cfg.Cleanup.ProtectedPaths); bad {
		s.warn("%s: scope %s is inside protected path %s; skipped", cat, scope, p)
		return
	}
	scopeID, err := CanonicalScope(scope)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.warn("%s: scope %s %v; skipped", cat, scope, err)
		}
		return
	}
	now := s.Now()
	maxDepth := s.Cfg.Analysis.MaxDepth
	denied, boundaries := 0, 0
	_ = filepath.WalkDir(scope, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied++
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == scope {
			return nil
		}
		if s.budget <= 0 {
			s.res.Truncated = true
			return fs.SkipAll
		}
		s.budget--
		rel := strings.TrimPrefix(path, scope+"/")
		depth := strings.Count(rel, "/") + 1
		name := d.Name()
		if cat == "temporary_files" || cat == "application_caches" {
			if depth == 1 && tempSkipRe.MatchString(name) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			if depth >= maxDepth {
				return fs.SkipDir
			}
			if _, bad := config.UnderProtected(path, s.Cfg.Cleanup.ProtectedPaths); bad {
				return fs.SkipDir
			}
			if st, err := safefs.Lstat(path); err != nil || uint64(st.Dev) != scopeID.Dev {
				boundaries++
				return fs.SkipDir // another filesystem (mount boundary): never crossed
			}
			return nil
		}
		st, err := safefs.Lstat(path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				// Listed but not inspectable (e.g. a directory readable without search permission): it can't be
				// judged, so it is reported as UNKNOWN and never deleted.
				s.add(Candidate{ID: candidateID(cat, path), Category: cat, Resource: path, Scope: scope,
					Classification: Unknown, Method: MethodNone, Reason: "metadata could not be read (" + err.Error() + ")"})
			}
			return nil
		}
		typ := st.Mode & unix.S_IFMT
		if typ != unix.S_IFREG && typ != unix.S_IFLNK {
			return nil // sockets, FIFOs, devices: never candidates
		}
		age := ageDaysOf(now, st, cat == "temporary_files" || cat == "application_caches")
		ruleMinAge := minAge
		if typ == unix.S_IFLNK {
			ruleMinAge = 0 // a symlink's own age is irrelevant: it is always listed (as PROTECTED) when its name matches
		}
		c, ok := r(rel, name, st, age, ruleMinAge)
		if !ok {
			return nil
		}
		s.finishFile(c, cat, scope, scopeID, rel, path, st, age)
		return nil
	})
	if denied > 0 {
		s.warn("%s: %d director(ies) under %s could not be read (permission denied); run as root for a complete scan", cat, denied, scope)
	}
	if boundaries > 0 {
		s.warn("%s: %d mount point(s) under %s were not entered", cat, boundaries, scope)
	}
}

func ageDaysOf(now time.Time, st *unix.Stat_t, useCtime bool) int {
	t := time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
	if useCtime {
		if c := time.Unix(st.Ctim.Sec, st.Ctim.Nsec); c.After(t) {
			t = c
		}
	}
	d := now.Sub(t)
	if d < 0 {
		return 0
	}
	return int(d / (24 * time.Hour))
}

// finishFile applies the checks shared by every file candidate. Each check can only lower the classification.
func (s *Scanner) finishFile(c *Candidate, cat, scope string, scopeID safefs.FileID, rel, path string, st *unix.Stat_t, age int) {
	c.Category, c.Resource, c.Scope = cat, path, scope
	c.ID = candidateID(cat, path)
	c.SizeBytes = st.Size
	c.AgeDays = age
	mt := time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC()
	c.ModifiedAt = &mt
	id := safefs.FileID{Dev: uint64(st.Dev), Ino: st.Ino}
	demote := func(to Classification, flag, reason string) {
		c.flag(flag)
		if rank(to) > rank(c.Classification) {
			c.Classification = to
			c.Reason = reason
			if to == Protected || to == InUse {
				c.Method = MethodNone
			}
		}
	}
	switch {
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		demote(Protected, FlagSymlink, "symbolic link: never followed or removed")
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		demote(Protected, FlagNotRegular, "not a regular file")
	}
	if p, bad := config.UnderProtected(path, s.Cfg.Cleanup.ProtectedPaths); bad {
		demote(Protected, FlagProtectedPath, "inside protected location "+p)
	}
	if ProtectedName(filepath.Base(path)) {
		demote(Protected, FlagProtectedName, "name looks like a key, secret, database, backup or archive")
	}
	if uint64(st.Dev) != scopeID.Dev {
		demote(Protected, FlagMountBoundary, "on a different filesystem than its scope")
	}
	if st.Nlink > 1 {
		demote(Review, FlagHardLink, fmt.Sprintf("has %d hard links: deleting this name frees nothing and the data stays reachable elsewhere", st.Nlink))
	}
	switch {
	case s.idx.IsOpen(id):
		demote(InUse, FlagOpen, "open by a running process")
	case (c.Classification == Safe || c.Classification == Review) && st.Mode&unix.S_IFMT == unix.S_IFREG && s.ProbeInUse != nil:
		// The /proc index can't see processes more privileged than a sandboxed helper (staging, 2026-11-18: held
		// files previewed as SAFE_TO_CLEAN). A write lease sees every open descriptor.
		switch err := s.ProbeInUse(path, st); {
		case err == nil:
		case errors.Is(err, safefs.ErrInUse):
			demote(InUse, FlagOpen, "open by a running process")
		default:
			c.flag(FlagOpenUnverified)
		}
	case !s.idx.Complete:
		c.flag(FlagOpenUnverified)
	}
	if unix.Access(filepath.Dir(path), unix.W_OK) != nil {
		c.flag(FlagNeedsRoot)
	}
	recoverable := st.Blocks * 512
	if recoverable > c.SizeBytes && c.SizeBytes > 0 {
		recoverable = c.SizeBytes
	}
	manual := c.Classification == Review && c.Method == MethodUnlink && !c.HasFlag(FlagHardLink)
	if c.Classification == Safe || manual {
		if c.Classification == Safe {
			c.RecoverableBytes = recoverable // REVIEW items are never counted as recoverable
		}
		c.file = &fileRef{scopeRoot: scope, scopeID: scopeID, rel: rel, recoverable: recoverable,
			expect: safefs.Expect{ID: id, Size: st.Size, MtimeNsec: st.Mtim.Nano()}}
	}
	s.add(*c)
}

func rank(c Classification) int {
	switch c {
	case Safe:
		return 0
	case Review:
		return 1
	case Unknown:
		return 2
	case InUse:
		return 3
	case Protected:
		return 4
	}
	return 2
}

// ---- journal --------------------------------------------------------------------------------------------------

var journalUsageRe = regexp.MustCompile(`take up ([0-9.]+)\s*([KMGTPE]?)i?B?\b`)

// ParseJournalUsage parses `journalctl --disk-usage` output.
func ParseJournalUsage(out string) (int64, bool) {
	m := journalUsageRe.FindStringSubmatch(out)
	if m == nil {
		return 0, false
	}
	return parseSize(m[1], m[2])
}

func parseSize(num, unit string) (int64, bool) {
	v, err := strconv.ParseFloat(num, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	mult := map[string]float64{"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40, "P": 1 << 50, "E": 1 << 60}[unit]
	return int64(v * mult), true
}

func (s *Scanner) journalctl() bool {
	_, err := s.LookPath("journalctl")
	return err == nil
}

func (s *Scanner) scanJournal(ctx context.Context) {
	if !s.journalctl() {
		return
	}
	out, err := s.Run(ctx, 20*time.Second, "journalctl", "--disk-usage")
	usage, ok := ParseJournalUsage(out)
	if err != nil || !ok {
		s.warn("journal: could not read journal size (needs root or the systemd-journal/adm group)")
		return
	}
	j := s.Cfg.Cleanup.Journal
	limit := int64(j.MaxSizeMB) << 20
	c := Candidate{ID: candidateID("journal", "systemd-journal"), Category: "journal", Resource: "systemd-journal", SizeBytes: usage,
		Method: fmt.Sprintf("journalctl --vacuum-time=%dd --vacuum-size=%dM", j.RetentionDays, j.MaxSizeMB)}
	c.flag(FlagManaged)
	if usage <= limit {
		c.Classification = Review
		c.Reason = fmt.Sprintf("journal uses %s, within the %d MB limit; archived entries older than %d days may still be vacuumed", HumanBytes(usage), j.MaxSizeMB, j.RetentionDays)
		c.Method = MethodNone
		c.flag(FlagRecent)
	} else {
		c.Classification = Safe
		c.RecoverableBytes = usage - limit
		c.Reason = fmt.Sprintf("journal uses %s, above the %d MB limit; journald removes archived files itself through journalctl --vacuum", HumanBytes(usage), j.MaxSizeMB)
	}
	if s.Euid != 0 {
		c.flag(FlagNeedsRoot)
	}
	s.add(c)
}

// ---- package caches -------------------------------------------------------------------------------------------

var packageManagers = map[string]bool{"apt": true, "apt-get": true, "aptitude": true, "dpkg": true, "unattended-upgr": true,
	"dnf": true, "yum": true, "rpm": true, "zypper": true, "dnf-automatic": true}

// PackageManagerRunning reports whether a package manager process is running (its cache must not be touched then).
func PackageManagerRunning(procRoot string) bool {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if n := e.Name(); n == "" || n[0] < '0' || n[0] > '9' {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm"))
		if err == nil && packageManagers[strings.TrimSpace(string(comm))] {
			return true
		}
	}
	return false
}

// CacheSize sums regular files with the given suffix, non-recursively in dir and its "partial" subdirectory, or
// recursively up to depth for dnf/yum layouts. Symlinks are not followed.
func CacheSize(dir, suffix string, depth int) int64 {
	var total int64
	base := strings.Count(dir, "/")
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if strings.Count(path, "/")-base >= depth {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && strings.HasSuffix(d.Name(), suffix) {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total
}

func (s *Scanner) scanPackageCache(ctx context.Context) {
	type pm struct {
		tool, dir, suffix, method string
		depth                     int
	}
	var found []pm
	if _, err := s.LookPath("apt-get"); err == nil && isDir(s.AptArchives) {
		found = append(found, pm{"apt-get", s.AptArchives, ".deb", MethodAptClean, 2})
	}
	if _, err := s.LookPath("dnf"); err == nil && isDir(s.DnfCache) {
		found = append(found, pm{"dnf", s.DnfCache, ".rpm", MethodDnfClean, 5})
	} else if _, err := s.LookPath("yum"); err == nil && isDir(s.YumCache) {
		found = append(found, pm{"yum", s.YumCache, ".rpm", MethodYumClean, 5})
	}
	for _, p := range found {
		size := CacheSize(p.dir, p.suffix, p.depth)
		if size == 0 {
			continue
		}
		c := Candidate{ID: candidateID("package_cache", p.dir), Category: "package_cache", Resource: p.dir, SizeBytes: size,
			Classification: Safe, Method: p.method, RecoverableBytes: size,
			Reason: "downloaded package files; the package manager downloads them again when needed"}
		c.flag(FlagManaged)
		if s.packageManagerBusy() {
			c.Classification, c.RecoverableBytes, c.Method = InUse, 0, MethodNone
			c.Reason = "a package manager is running; its cache is left alone"
			c.flag(FlagPackageManager)
		}
		if s.Euid != 0 {
			c.flag(FlagNeedsRoot)
		}
		s.add(c)
	}
}

func (s *Scanner) packageManagerBusy() bool {
	if s.pkgBusy == nil {
		b := PackageManagerRunning(s.ProcRoot)
		s.pkgBusy = &b
	}
	return *s.pkgBusy
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// ---- Docker logs (analysis only) ------------------------------------------------------------------------------

func (s *Scanner) scanDockerLogs() {
	root := s.Cfg.Cleanup.DockerLogs.Root
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.warn("docker_logs: %s is not readable (run as root to analyse container logs)", root)
		}
		return
	}
	warn := int64(s.Cfg.Cleanup.DockerLogs.WarnSizeMB) << 20
	for i, e := range entries {
		if i >= 500 || !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, f := range files {
			if !f.Type().IsRegular() || !strings.Contains(f.Name(), "-json.log") {
				continue
			}
			fi, err := f.Info()
			if err != nil || fi.Size() < warn {
				continue
			}
			short := e.Name()
			if len(short) > 12 {
				short = short[:12]
			}
			c := Candidate{ID: candidateID("docker_logs", filepath.Join(dir, f.Name())), Category: "docker_logs",
				Resource: filepath.Join(dir, f.Name()), SizeBytes: fi.Size(), Classification: Review, Method: MethodNone,
				Reason: fmt.Sprintf("container %s log is %s; set log-opts max-size/max-file (daemon.json or compose) and recreate the container — TidyWipe never truncates or deletes container logs", short, HumanBytes(fi.Size()))}
			mt := fi.ModTime().UTC()
			c.ModifiedAt = &mt
			c.flag(FlagActiveLog)
			c.flag(FlagManaged)
			s.add(c)
		}
	}
}

// ---- summary --------------------------------------------------------------------------------------------------

func (s *Scanner) summarize() {
	for _, cat := range CategoryOrder {
		s.res.Categories = append(s.res.Categories, *s.byCat[cat])
	}
	sort.SliceStable(s.res.Candidates, func(i, j int) bool {
		a, b := s.res.Candidates[i], s.res.Candidates[j]
		if a.Category != b.Category {
			return catIndex(a.Category) < catIndex(b.Category)
		}
		return a.SizeBytes > b.SizeBytes
	})
}

func catIndex(cat string) int {
	for i, c := range CategoryOrder {
		if c == cat {
			return i
		}
	}
	return len(CategoryOrder)
}

// HumanBytes formats a size with binary units.
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 5; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// RunCommand runs a fixed command without a shell, with a sanitised environment and a timeout.
func RunCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd, err := sysexec.CommandContext(ctx, name, args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	if len(out) > 1<<20 {
		out = out[:1<<20]
	}
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("%s timed out after %s", name, timeout)
	}
	return string(out), err
}
