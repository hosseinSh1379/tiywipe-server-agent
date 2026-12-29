package cleanup

// "Safely rotate and clean logs": space held by logs that a running service keeps open.
//
// An open log is never deleted or truncated: deleting it frees nothing until the service closes it (and loses what it
// writes meanwhile), truncating it races with the writer. Instead each supported service is asked to switch files
// with its own mechanism, without stopping, suspending or restarting it:
//
//	journald    journalctl --rotate (journald archives its active files itself), then journalctl --vacuum-time/--vacuum-size
//	            with cleanup.journal's limits: journald removes archived files only, never the active ones.
//	nginx       the active log is renamed in place (same directory, RENAME_NOREPLACE), the master process is sent
//	            SIGUSR1 (nginx's documented "reopen log files" signal, the one its logrotate script sends) through a
//	            pidfd, so a reused pid can't receive it. nginx creates a new file under the old name and closes the
//	            renamed one. Only when a write lease proves nobody has it open any more is it compressed (gzip, the
//	            copy verified by reading it back) and the uncompressed copy removed. If nginx doesn't reopen in time,
//	            the file is renamed back and nothing else changes.
//	postgresql  only with its logging collector (current_logfiles names the active files). PostgreSQL rotates itself
//	            (log_rotation_age/size); the helper can't run pg_rotate_logfile() (it would need to log in as the
//	            database superuser), so it only cleans INACTIVE collector files: older than the retention → deleted,
//	            younger → compressed. Active files, the data directory, WAL and anything else are never touched.
//
// The preview is read-only. Execution re-plans from scratch and performs only actions present in both the confirmed
// preview and the fresh plan, with the same identity. Every step is in the agent's audit history.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
)

// Services and action kinds.
const (
	ServiceJournald   = "journald"
	ServiceNginx      = "nginx"
	ServicePostgreSQL = "postgresql"

	KindJournalRotateVacuum = "journal_rotate_vacuum"
	KindNginxRotate         = "nginx_rotate_compress"
	KindPgCompress          = "postgresql_compress_inactive"
	KindPgDelete            = "postgresql_delete_inactive"

	ActionRotated    = "rotated"
	ActionCompressed = "compressed"
	ActionVacuumed   = "vacuumed"
	ActionRestored   = "restored"
)

// RotationAction is one proposed step. Identity fields let execution refuse a file that changed since the preview.
type RotationAction struct {
	ID            string `json:"id"`
	Service       string `json:"service"`
	Kind          string `json:"kind"`
	Resource      string `json:"resource"`
	SizeBytes     int64  `json:"size_bytes"`
	EstimateBytes int64  `json:"estimate_bytes"`
	Detail        string `json:"detail"`
	AgeDays       int    `json:"age_days,omitempty"`

	Scope     string `json:"scope,omitempty"`
	ScopeDev  uint64 `json:"scope_dev,omitempty"`
	ScopeIno  uint64 `json:"scope_ino,omitempty"`
	Dev       uint64 `json:"dev,omitempty"`
	Ino       uint64 `json:"ino,omitempty"`
	MtimeNsec int64  `json:"mtime_nsec,omitempty"`
	Pid       int    `json:"pid,omitempty"`
	PidStart  uint64 `json:"pid_start,omitempty"`
}

// ServiceStatus explains, per service, what was found and why it can or can't be rotated.
type ServiceStatus struct {
	Service   string   `json:"service"`
	Detected  bool     `json:"detected"`
	Supported bool     `json:"supported"`
	Reason    string   `json:"reason"`
	Risks     []string `json:"risks,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

// FsUsage is a filesystem's space (statfs) at one moment.
type FsUsage struct {
	Path       string `json:"path"`
	TotalBytes int64  `json:"total_bytes"`
	FreeBytes  int64  `json:"free_bytes"` // available to unprivileged users, as df shows
}

// RotationPlan is the read-only preview.
type RotationPlan struct {
	PreviewID     string           `json:"preview_id"`
	CreatedAt     time.Time        `json:"created_at"`
	Services      []ServiceStatus  `json:"services"`
	Actions       []RotationAction `json:"actions"`
	EstimateBytes int64            `json:"estimate_bytes"`
	Filesystems   []FsUsage        `json:"filesystems"`
}

// RotationResult is one execution, also recorded in the history (type "run", mode "log-rotation").
type RotationResult struct {
	RunID          string          `json:"run_id"`
	StartedAt      time.Time       `json:"started_at"`
	FinishedAt     time.Time       `json:"finished_at"`
	Outcomes       []Outcome       `json:"outcomes"`
	ReclaimedBytes int64           `json:"reclaimed_bytes"`
	Before         []FsUsage       `json:"before"`
	After          []FsUsage       `json:"after"`
	ServicesAfter  []ServiceStatus `json:"services_after"`
	Aborted        string          `json:"aborted,omitempty"`
}

// RotationEnv holds everything rotation touches outside its own logic, replaceable in tests.
type RotationEnv struct {
	Cfg      *config.Config
	ProcRoot string
	Now      func() time.Time
	Run      Runner
	LookPath func(string) (string, error)
	Euid     int
	// JournalAllowed: the journal category is enabled and in remote_cleanup.allowed_categories.
	JournalAllowed bool
	JournalSocket  string
	NginxPidFiles  []string
	// Signal delivers sig to pid only if it is still the process that started at start (a pidfd pins it).
	Signal func(pid int, start uint64, sig unix.Signal) error
	// ReopenTimeout bounds the wait for nginx to switch to its new log file.
	ReopenTimeout time.Duration
	Statfs        func(path string) (FsUsage, error)
	// MaxActions bounds the actions of one preview (cleanup.max_deletions_per_run applies too).
	MaxActions int
}

// NewRotationEnv returns the real environment.
func NewRotationEnv(cfg *config.Config, journalAllowed bool) *RotationEnv {
	return &RotationEnv{Cfg: cfg, ProcRoot: "/proc", Now: time.Now, Run: RunCommand, LookPath: NewScanner(cfg).LookPath, Euid: os.Geteuid(),
		JournalAllowed: journalAllowed, JournalSocket: "/run/systemd/journal/socket",
		NginxPidFiles: []string{"/run/nginx.pid", "/var/run/nginx.pid"}, Signal: PidfdSignal,
		ReopenTimeout: 15 * time.Second, Statfs: StatfsUsage, MaxActions: 500}
}

// PidfdSignal sends sig through a pidfd after checking that pid is still the process that started at start.
func PidfdSignal(pid int, start uint64, sig unix.Signal) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("the process can't be pinned (pidfd_open needs Linux 5.3 or later): %w", err)
	}
	defer unix.Close(fd)
	if got, err := procStart("/proc", pid); err != nil || got != start {
		return errors.New("the process exited or its pid was reused")
	}
	return unix.PidfdSendSignal(fd, sig, nil, 0)
}

// StatfsUsage reads a filesystem's size and available space.
func StatfsUsage(path string) (FsUsage, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return FsUsage{}, err
	}
	return FsUsage{Path: path, TotalBytes: int64(st.Blocks) * st.Bsize, FreeBytes: int64(st.Bavail) * st.Bsize}, nil
}

func actionID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:6])
}

// PlanRotation inspects the supported services. It reads metadata and process information only.
func PlanRotation(ctx context.Context, env *RotationEnv, previewID string) *RotationPlan {
	p := &RotationPlan{PreviewID: previewID, CreatedAt: env.Now().UTC()}
	p.Services = append(p.Services, env.planJournal(ctx, p))
	p.Services = append(p.Services, env.planNginx(p))
	p.Services = append(p.Services, env.planPostgres(p)...)
	limit := env.MaxActions
	if m := env.Cfg.Cleanup.MaxDeletionsPerRun; m > 0 && (limit == 0 || m < limit) {
		limit = m
	}
	if limit > 0 && len(p.Actions) > limit {
		p.Actions = p.Actions[:limit]
		p.Services = append(p.Services, ServiceStatus{Service: "limits", Reason: fmt.Sprintf("only the first %d actions are offered (cleanup limits); run it again for the rest", limit)})
	}
	seen := map[string]bool{}
	for _, a := range p.Actions {
		p.EstimateBytes += a.EstimateBytes
		dir := a.Scope
		if dir == "" {
			dir = a.Resource
		}
		if u, err := env.Statfs(dir); err == nil && !seen[fsKey(dir)] {
			seen[fsKey(dir)] = true
			p.Filesystems = append(p.Filesystems, u)
		}
	}
	return p
}

func fsKey(path string) string {
	var st unix.Stat_t
	if unix.Stat(path, &st) == nil {
		return strconv.FormatUint(uint64(st.Dev), 10)
	}
	return path
}

// ---- journald -------------------------------------------------------------------------------------------------

func (env *RotationEnv) journalCommands() (rotate, vacuum []string) {
	j := env.Cfg.Cleanup.Journal
	return []string{"--rotate"}, []string{fmt.Sprintf("--vacuum-time=%dd", j.RetentionDays), fmt.Sprintf("--vacuum-size=%dM", j.MaxSizeMB)}
}

func (env *RotationEnv) journaldRunning() bool {
	if _, err := env.LookPath("journalctl"); err != nil {
		return false
	}
	st, err := os.Stat(env.JournalSocket)
	return err == nil && st.Mode()&os.ModeSocket != 0
}

func (env *RotationEnv) planJournal(ctx context.Context, p *RotationPlan) ServiceStatus {
	s := ServiceStatus{Service: ServiceJournald}
	if !env.journaldRunning() {
		s.Reason = "systemd-journald isn't running on this server (no journal socket)"
		return s
	}
	s.Detected = true
	if !env.JournalAllowed {
		s.Reason = "the journal category isn't allowed for remote cleanup (cleanup.journal.enabled and remote_cleanup.allowed_categories)"
		return s
	}
	out, err := env.Run(ctx, 20*time.Second, "journalctl", "--disk-usage")
	usage, ok := ParseJournalUsage(out)
	if err != nil || !ok {
		s.Reason = "the journal's size couldn't be read"
		return s
	}
	j := env.Cfg.Cleanup.Journal
	limit := int64(j.MaxSizeMB) << 20
	est := int64(0)
	if usage > limit {
		est = usage - limit
	}
	s.Supported = true
	s.Reason = fmt.Sprintf("journald archives its active files itself (journalctl --rotate) and keeps running; vacuum then removes archived files only, until the journal is under %d MB and holds nothing older than %d days", j.MaxSizeMB, j.RetentionDays)
	s.Risks = []string{fmt.Sprintf("when the journal is above %d MB, entries newer than %d days may be removed to get under the limit (the configured cleanup.journal limits)", j.MaxSizeMB, j.RetentionDays)}
	rot, vac := env.journalCommands()
	p.Actions = append(p.Actions, RotationAction{ID: actionID(KindJournalRotateVacuum, "systemd-journal"), Service: ServiceJournald, Kind: KindJournalRotateVacuum,
		Resource: "/var/log/journal", SizeBytes: usage, EstimateBytes: est,
		Detail: "journalctl " + strings.Join(rot, " ") + ", then journalctl " + strings.Join(vac, " ") + fmt.Sprintf(" (journal now %s)", HumanBytes(usage))})
	return s
}

// ---- nginx ----------------------------------------------------------------------------------------------------

var nginxMasterRe = regexp.MustCompile(`^nginx: master process`)

// nginxMaster finds the running master process from its pid file and checks its command line.
func (env *RotationEnv) nginxMaster() (pid int, start uint64, why string) {
	for _, f := range env.NginxPidFiles {
		b, err := readSmall(f, 64)
		if err != nil {
			continue
		}
		pid, err = strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 1 {
			return 0, 0, f + " doesn't contain a valid pid"
		}
		cmd, err := readSmall(filepath.Join(env.ProcRoot, strconv.Itoa(pid), "cmdline"), 4096)
		if err != nil {
			return 0, 0, "the pid in " + f + " isn't running (stale pid file)"
		}
		if !nginxMasterRe.Match(bytes.ReplaceAll(cmd, []byte{0}, []byte{' '})) {
			return 0, 0, "the pid in " + f + " isn't an nginx master process"
		}
		start, err = procStart(env.ProcRoot, pid)
		if err != nil {
			return 0, 0, "the nginx master process couldn't be inspected"
		}
		return pid, start, ""
	}
	return 0, 0, "nginx isn't running (no pid file in " + strings.Join(env.NginxPidFiles, " or ") + ")"
}

func (env *RotationEnv) planNginx(p *RotationPlan) ServiceStatus {
	s := ServiceStatus{Service: ServiceNginx}
	sl := env.Cfg.Cleanup.ServiceLogs
	pid, start, why := env.nginxMaster()
	if why != "" {
		s.Reason = why
		return s
	}
	s.Detected = true
	if !sl.Enabled {
		s.Reason = "cleanup.service_logs is disabled in the agent configuration"
		return s
	}
	if len(sl.NginxDirectories) == 0 {
		s.Reason = "no nginx log directory is approved (cleanup.service_logs.nginx_directories)"
		return s
	}
	min := int64(sl.MinRotateMB) << 20
	var notes []string
	found := 0
	for _, dir := range sl.NginxDirectories {
		scopeID, err := env.scope(dir)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: %v", dir, err))
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s isn't readable: %v", dir, err))
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".log") || rotatedRe.MatchString(name) {
				continue
			}
			path := filepath.Join(dir, name)
			st, err := safefs.Lstat(path)
			if err != nil || st.Size < min {
				continue
			}
			if why := env.fileRefusal(path, st, scopeID); why != "" {
				notes = append(notes, fmt.Sprintf("%s (%s) is left alone: %s", path, HumanBytes(st.Size), why))
				continue
			}
			switch err := safefs.ProbeInUse(path, st); {
			case errors.Is(err, safefs.ErrInUse):
			case err == nil:
				notes = append(notes, fmt.Sprintf("%s (%s) isn't open by any process, so it isn't an active log: the logs category handles it", path, HumanBytes(st.Size)))
				continue
			default:
				notes = append(notes, fmt.Sprintf("%s: whether it is open couldn't be checked (%v)", path, err))
				continue
			}
			ratio := compressRatio(path)
			est := st.Blocks*512 - int64(float64(st.Size)*ratio)
			if est < 0 {
				est = 0
			}
			free, _ := env.Statfs(dir)
			need := int64(float64(st.Size)*ratio) + 64<<20
			if free.FreeBytes > 0 && free.FreeBytes < need {
				notes = append(notes, fmt.Sprintf("%s: not enough free space for the compressed copy (needs about %s, %s free)", path, HumanBytes(need), HumanBytes(free.FreeBytes)))
				continue
			}
			found++
			p.Actions = append(p.Actions, RotationAction{ID: actionID(KindNginxRotate, path, u64(uint64(st.Dev)), u64(st.Ino)), Service: ServiceNginx,
				Kind: KindNginxRotate, Resource: path, SizeBytes: st.Size, EstimateBytes: est, Scope: dir, ScopeDev: scopeID.Dev, ScopeIno: scopeID.Ino,
				Dev: uint64(st.Dev), Ino: st.Ino, Pid: pid, PidStart: start,
				Detail: fmt.Sprintf("rename %s to %s-<time>, send SIGUSR1 to the nginx master (pid %d) so it reopens its logs, then gzip the renamed file once nginx has closed it (about %.0f%% smaller)",
					name, name, pid, (1-ratio)*100)})
		}
	}
	s.Notes = notes
	if found == 0 {
		s.Reason = fmt.Sprintf("no active nginx log of %d MB or more in the approved directories", sl.MinRotateMB)
		return s
	}
	s.Supported = true
	s.Reason = "nginx reopens its log files on SIGUSR1 without restarting or dropping connections; the renamed file is compressed only after nginx has closed it"
	s.Risks = []string{
		"log lines are kept: the renamed file is compressed, not deleted; tools that read the log by name continue with the new, empty file",
		"if nginx doesn't reopen its logs within " + env.ReopenTimeout.String() + ", the file is renamed back and nothing else changes",
	}
	return s
}

// ---- PostgreSQL -----------------------------------------------------------------------------------------------

var pgLogNameRe = regexp.MustCompile(`\.(log|csv|json)(\.gz)?$`)

type postmaster struct {
	pid     int
	dataDir string
}

// postmasters lists top-level postgres processes with a -D data directory on their command line.
func (env *RotationEnv) postmasters() (list []postmaster, unknownDir bool) {
	entries, _ := os.ReadDir(env.ProcRoot)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := readSmall(filepath.Join(env.ProcRoot, e.Name(), "cmdline"), 8192)
		if err != nil || len(raw) == 0 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		base := filepath.Base(args[0])
		if base != "postgres" && base != "postmaster" {
			continue // children rename themselves ("postgres: logger"), so only the postmaster keeps its argv0
		}
		dir := ""
		for i, a := range args {
			if a == "-D" && i+1 < len(args) {
				dir = args[i+1]
			} else if strings.HasPrefix(a, "-D") && len(a) > 2 {
				dir = a[2:]
			}
		}
		if dir == "" || !filepath.IsAbs(dir) {
			unknownDir = true
			continue
		}
		list = append(list, postmaster{pid: pid, dataDir: filepath.Clean(dir)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].dataDir < list[j].dataDir })
	return list, unknownDir
}

func (env *RotationEnv) planPostgres(p *RotationPlan) []ServiceStatus {
	pms, unknownDir := env.postmasters()
	if len(pms) == 0 {
		s := ServiceStatus{Service: ServicePostgreSQL, Reason: "PostgreSQL isn't running"}
		if unknownDir {
			s.Detected = true
			s.Reason = "PostgreSQL is running, but its data directory isn't on its command line (-D), so its logs can't be located safely"
		}
		return []ServiceStatus{s}
	}
	var out []ServiceStatus
	for _, pm := range pms {
		out = append(out, env.planCluster(p, pm))
	}
	return out
}

func (env *RotationEnv) planCluster(p *RotationPlan, pm postmaster) ServiceStatus {
	s := ServiceStatus{Service: ServicePostgreSQL, Detected: true}
	sl := env.Cfg.Cleanup.ServiceLogs
	rotateNote := "PostgreSQL rotates its active log itself (log_rotation_age, log_rotation_size). To rotate now, run as the database superuser: SELECT pg_rotate_logfile(); TidyWipe never signals or logs in to PostgreSQL"
	raw, err := readNoFollow(filepath.Join(pm.dataDir, "current_logfiles"), 4096)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.Reason = fmt.Sprintf("cluster %s: its current_logfiles couldn't be read (%v), so its active log can't be identified and nothing is touched", pm.dataDir, err)
		return s
	}
	if err != nil {
		s.Reason = fmt.Sprintf("cluster %s: the logging collector is off (no current_logfiles), so PostgreSQL writes its log through stderr. Such a log can only be rotated by truncating it while it is written (copytruncate) or by restarting PostgreSQL, and TidyWipe does neither. Rotated copies (.1, .gz) are handled by the logs category", pm.dataDir)
		return s
	}
	active := map[string]bool{}
	logDir := ""
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.SplitN(strings.TrimSpace(line), " ", 2)
		if len(f) != 2 {
			continue
		}
		path := f[1]
		if !filepath.IsAbs(path) {
			path = filepath.Join(pm.dataDir, path)
		}
		path = filepath.Clean(path)
		active[path] = true
		if logDir == "" {
			logDir = filepath.Dir(path)
		}
	}
	if logDir == "" {
		s.Reason = fmt.Sprintf("cluster %s: current_logfiles names no log file", pm.dataDir)
		return s
	}
	s.Notes = []string{rotateNote}
	if !sl.Enabled {
		s.Reason = "cleanup.service_logs is disabled in the agent configuration"
		return s
	}
	approved := false
	for _, d := range sl.PostgresqlDirectories {
		approved = approved || d == logDir
	}
	if prefix, bad := config.UnderProtected(logDir, env.Cfg.Cleanup.ProtectedPaths); bad {
		s.Reason = fmt.Sprintf("cluster %s logs to %s, inside the protected location %s, which TidyWipe never modifies", pm.dataDir, logDir, prefix)
		return s
	}
	if !approved {
		s.Reason = fmt.Sprintf("cluster %s logs to %s, which isn't an approved directory (cleanup.service_logs.postgresql_directories)", pm.dataDir, logDir)
		return s
	}
	if logDir == pm.dataDir {
		s.Reason = "the log directory is the data directory itself; TidyWipe doesn't clean inside a data directory's top level"
		return s
	}
	scopeID, err := env.scope(logDir)
	if err != nil {
		s.Reason = fmt.Sprintf("%s: %v", logDir, err)
		return s
	}
	entries, err := os.ReadDir(logDir)
	if err != nil {
		s.Reason = fmt.Sprintf("%s isn't readable: %v", logDir, err)
		return s
	}
	retention := sl.RetentionDays
	now := env.Now()
	found := 0
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(logDir, name)
		if !pgLogNameRe.MatchString(name) || active[path] {
			continue
		}
		st, err := safefs.Lstat(path)
		if err != nil {
			continue
		}
		if why := env.fileRefusal(path, st, scopeID); why != "" {
			s.Notes = append(s.Notes, fmt.Sprintf("%s is left alone: %s", path, why))
			continue
		}
		if st.Size == 0 {
			continue
		}
		if err := safefs.ProbeInUse(path, st); err != nil {
			if errors.Is(err, safefs.ErrInUse) {
				s.Notes = append(s.Notes, path+" is open by a process, so it is left alone")
			} else {
				s.Notes = append(s.Notes, fmt.Sprintf("%s: whether it is open couldn't be checked (%v), so it is left alone", path, err))
			}
			continue
		}
		age := ageDaysOf(now, st, false)
		gz := strings.HasSuffix(name, ".gz")
		a := RotationAction{Service: ServicePostgreSQL, Resource: path, SizeBytes: st.Size, AgeDays: age, Scope: logDir, ScopeDev: scopeID.Dev, ScopeIno: scopeID.Ino,
			Dev: uint64(st.Dev), Ino: st.Ino, MtimeNsec: st.Mtim.Nano()}
		switch {
		case age >= retention:
			a.Kind, a.EstimateBytes = KindPgDelete, st.Blocks*512
			a.Detail = fmt.Sprintf("delete inactive log %s (%d days old, retention %d days)", name, age, retention)
		case age >= 1 && !gz:
			ratio := compressRatio(path)
			a.Kind = KindPgCompress
			a.EstimateBytes = st.Blocks*512 - int64(float64(st.Size)*ratio)
			a.Detail = fmt.Sprintf("gzip inactive log %s (%d days old, kept until the %d-day retention)", name, age, retention)
		default:
			continue
		}
		if a.EstimateBytes < 0 {
			a.EstimateBytes = 0
		}
		a.ID = actionID(a.Kind, path, u64(a.Dev), u64(a.Ino), strconv.FormatInt(a.MtimeNsec, 10), strconv.FormatInt(st.Size, 10))
		p.Actions = append(p.Actions, a)
		found++
	}
	if found == 0 {
		s.Reason = fmt.Sprintf("cluster %s: no inactive log in %s is old enough to compress (1 day) or delete (%d days)", pm.dataDir, logDir, retention)
		return s
	}
	s.Supported = true
	s.Reason = fmt.Sprintf("cluster %s: inactive logging-collector files in %s are cleaned; the active file (current_logfiles), the data directory and WAL are never touched", pm.dataDir, logDir)
	s.Risks = []string{fmt.Sprintf("inactive logs older than %d days are deleted; younger ones are compressed and kept", retention),
		"PostgreSQL may reuse a file name later (log_truncate_on_rotation); it then simply creates the file again"}
	return s
}

// ---- shared checks --------------------------------------------------------------------------------------------

func (env *RotationEnv) scope(dir string) (safefs.FileID, error) {
	if err := config.ValidateScope(dir); err != nil {
		return safefs.FileID{}, err
	}
	if prefix, bad := config.UnderProtected(dir, env.Cfg.Cleanup.ProtectedPaths); bad {
		return safefs.FileID{}, fmt.Errorf("inside the protected location %s", prefix)
	}
	return CanonicalScope(dir)
}

// fileRefusal returns why a file may not be touched, or "".
func (env *RotationEnv) fileRefusal(path string, st *unix.Stat_t, scope safefs.FileID) string {
	switch {
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return "symbolic link"
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return "not a regular file"
	case st.Nlink != 1:
		return "has more than one hard link"
	case uint64(st.Dev) != scope.Dev:
		return "on another filesystem than its directory"
	case ProtectedName(strings.TrimSuffix(filepath.Base(path), ".gz")) && !pgLogNameRe.MatchString(filepath.Base(path)):
		return "its name looks like a key, secret, database, backup or archive"
	}
	if prefix, bad := config.UnderProtected(path, env.Cfg.Cleanup.ProtectedPaths); bad {
		return "inside protected location " + prefix
	}
	return ""
}

// compressRatio estimates gzip's output/input ratio from the first MiB (bounded work, nothing written).
func compressRatio(path string) float64 {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 1
	}
	defer f.Close()
	var cw countWriter
	zw, _ := gzip.NewWriterLevel(&cw, gzip.DefaultCompression)
	n, _ := io.Copy(zw, io.LimitReader(f, 1<<20))
	_ = zw.Close()
	if n == 0 {
		return 1
	}
	r := float64(cw.n) / float64(n)
	if r > 1 {
		r = 1
	}
	return r
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

func u64(v uint64) string { return strconv.FormatUint(v, 10) }

func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

func readNoFollow(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// procStart is field 22 of /proc/<pid>/stat (start time in clock ticks): with the pid it identifies a process.
func procStart(procRoot string, pid int) (uint64, error) {
	b, err := readSmall(filepath.Join(procRoot, strconv.Itoa(pid), "stat"), 4096)
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, errors.New("unexpected stat format")
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return 0, errors.New("unexpected stat format")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

// ---- execution ------------------------------------------------------------------------------------------------

// ExecuteRotation performs the confirmed preview's actions that a fresh plan still offers unchanged.
func ExecuteRotation(ctx context.Context, env *RotationEnv, audit Auditor, lockPath string, confirmed *RotationPlan, runID string) (*RotationResult, error) {
	lock, err := safefs.TryLock(lockPath)
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(env.Cfg.Cleanup.MaxDurationSeconds)*time.Second)
	defer cancel()
	res := &RotationResult{RunID: runID, StartedAt: env.Now().UTC()}
	fresh := PlanRotation(ctx, env, runID)
	current := map[string]RotationAction{}
	for _, a := range fresh.Actions {
		current[a.ID] = a
	}
	res.Before = fresh.Filesystems
	if len(res.Before) == 0 {
		res.Before = confirmed.Filesystems
	}
	record := func(a RotationAction, action string, bytes int64, detail string) {
		o := Outcome{CandidateID: a.ID, Category: "service_logs:" + a.Service, Resource: a.Resource, Action: action, Bytes: bytes, Detail: detail}
		res.Outcomes = append(res.Outcomes, o)
		if bytes > 0 {
			res.ReclaimedBytes += bytes
		}
		if audit != nil {
			_ = audit.AppendHistory(ItemRecord{Type: "item", RunID: runID, At: env.Now().UTC(), Outcome: o})
		}
	}
	var nginx []RotationAction
	for _, a := range confirmed.Actions {
		if ctx.Err() != nil {
			res.Aborted = "time limit reached"
			record(a, ActionSkipped, 0, "not started: the cleanup time limit was reached")
			continue
		}
		cur, ok := current[a.ID]
		if !ok {
			record(a, ActionSkipped, 0, "no longer offered by a fresh check (the file or service changed since the preview)")
			continue
		}
		switch cur.Kind {
		case KindJournalRotateVacuum:
			env.execJournal(ctx, cur, record)
		case KindNginxRotate:
			nginx = append(nginx, cur)
		case KindPgCompress, KindPgDelete:
			env.execPgFile(cur, record)
		default:
			record(a, ActionSkipped, 0, "unknown action")
		}
	}
	if len(nginx) > 0 {
		env.execNginx(ctx, nginx, record)
	}
	for _, b := range res.Before {
		if u, err := env.Statfs(b.Path); err == nil {
			res.After = append(res.After, u)
		}
	}
	res.ServicesAfter = env.availability(ctx, confirmed)
	res.FinishedAt = env.Now().UTC()
	run := RunResult{Type: "run", ID: runID, StartedAt: res.StartedAt, FinishedAt: res.FinishedAt, Mode: "log-rotation", Trigger: "remote",
		Categories: []string{"service_logs"}, Outcomes: res.Outcomes, ReclaimedBytes: res.ReclaimedBytes, Aborted: res.Aborted, User: "root"}
	for _, o := range res.Outcomes {
		switch o.Action {
		case ActionFailed, ActionRestored:
			run.Failed++
		case ActionSkipped:
			run.Skipped++
		default:
			run.Deleted++
		}
	}
	if h, err := os.Hostname(); err == nil {
		run.Host = h
	}
	if audit != nil {
		if err := audit.AppendHistory(run); err != nil {
			return res, fmt.Errorf("recording the run: %w", err)
		}
	}
	return res, nil
}

// availability reports, after the run, whether each service the preview touched is still running.
func (env *RotationEnv) availability(ctx context.Context, p *RotationPlan) []ServiceStatus {
	var out []ServiceStatus
	touched := map[string]bool{}
	for _, a := range p.Actions {
		touched[a.Service] = true
	}
	if touched[ServiceJournald] {
		out = append(out, ServiceStatus{Service: ServiceJournald, Detected: env.journaldRunning(), Reason: running(env.journaldRunning())})
	}
	if touched[ServiceNginx] {
		_, _, why := env.nginxMaster()
		out = append(out, ServiceStatus{Service: ServiceNginx, Detected: why == "", Reason: running(why == "")})
	}
	if touched[ServicePostgreSQL] {
		pms, _ := env.postmasters()
		out = append(out, ServiceStatus{Service: ServicePostgreSQL, Detected: len(pms) > 0, Reason: running(len(pms) > 0)})
	}
	return out
}

func running(ok bool) string {
	if ok {
		return "running"
	}
	return "not running"
}

func (env *RotationEnv) execJournal(ctx context.Context, a RotationAction, record func(RotationAction, string, int64, string)) {
	usage := func() int64 {
		out, err := env.Run(ctx, 20*time.Second, "journalctl", "--disk-usage")
		if n, ok := ParseJournalUsage(out); err == nil && ok {
			return n
		}
		return -1
	}
	before := usage()
	rot, vac := env.journalCommands()
	if _, err := env.Run(ctx, 60*time.Second, "journalctl", rot...); err != nil {
		record(a, ActionFailed, 0, "journalctl --rotate failed: "+err.Error())
		return
	}
	if _, err := env.Run(ctx, 5*time.Minute, "journalctl", vac...); err != nil {
		record(a, ActionFailed, 0, "journal rotated, but the vacuum failed: "+err.Error())
		return
	}
	after := usage()
	freed := int64(0)
	if before >= 0 && after >= 0 && before > after {
		freed = before - after
	}
	record(a, ActionVacuumed, freed, fmt.Sprintf("journal rotated and vacuumed: %s → %s", HumanBytes(max(before, 0)), HumanBytes(max(after, 0))))
}

// openScope opens a verified scope directory.
func openScope(a RotationAction) (int, error) {
	fd, err := unix.Open(a.Scope, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || uint64(st.Dev) != a.ScopeDev || st.Ino != a.ScopeIno {
		unix.Close(fd)
		return -1, safefs.ErrScopeChanged
	}
	return fd, nil
}

func statAt(dir int, name string) (*unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	return &st, nil
}

type renamed struct {
	a       RotationAction
	dir     int
	name    string
	newName string
	id      safefs.FileID
}

func (env *RotationEnv) execNginx(ctx context.Context, actions []RotationAction, record func(RotationAction, string, int64, string)) {
	stamp := env.Now().UTC().Format("20060102-150405")
	var done []renamed
	defer func() {
		for _, r := range done {
			unix.Close(r.dir)
		}
	}()
	pid, start := actions[0].Pid, actions[0].PidStart
	for _, a := range actions {
		if a.Pid != pid || a.PidStart != start {
			record(a, ActionSkipped, 0, "belongs to another nginx master process than the first file")
			continue
		}
		dir, err := openScope(a)
		if err != nil {
			record(a, ActionSkipped, 0, "directory check: "+err.Error())
			continue
		}
		name := filepath.Base(a.Resource)
		st, err := statAt(dir, name)
		if err != nil || uint64(st.Dev) != a.Dev || st.Ino != a.Ino || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG {
			unix.Close(dir)
			record(a, ActionSkipped, 0, "the file changed since the preview")
			continue
		}
		newName := name + "-" + stamp
		if err := unix.Renameat2(dir, name, dir, newName, unix.RENAME_NOREPLACE); err != nil {
			unix.Close(dir)
			record(a, ActionFailed, 0, "rename: "+err.Error())
			continue
		}
		done = append(done, renamed{a: a, dir: dir, name: name, newName: newName, id: safefs.FileID{Dev: a.Dev, Ino: a.Ino}})
	}
	if len(done) == 0 {
		return
	}
	restore := func(r renamed, why string) {
		if err := unix.Renameat2(r.dir, r.newName, r.dir, r.name, unix.RENAME_NOREPLACE); err != nil {
			record(r.a, ActionFailed, 0, why+"; renaming it back failed ("+err.Error()+"): it is now "+r.newName)
			return
		}
		record(r.a, ActionRestored, 0, why+"; the file was renamed back, nothing else changed")
	}
	if err := env.Signal(pid, start, unix.SIGUSR1); err != nil {
		for _, r := range done {
			restore(r, "nginx couldn't be signalled: "+err.Error())
		}
		return
	}
	pending := map[int]bool{}
	for i := range done {
		pending[i] = true
	}
	deadline := time.Now().Add(env.ReopenTimeout)
	for len(pending) > 0 && time.Now().Before(deadline) && ctx.Err() == nil {
		for i := range pending {
			r := done[i]
			if _, err := statAt(r.dir, r.name); err != nil {
				continue // nginx hasn't created the new file yet
			}
			st, err := statAt(r.dir, r.newName)
			if err != nil || uint64(st.Dev) != r.id.Dev || st.Ino != r.id.Ino {
				continue
			}
			if safefs.ProbeInUse(filepath.Join(r.a.Scope, r.newName), st) == nil {
				delete(pending, i)
			}
		}
		if len(pending) > 0 {
			time.Sleep(200 * time.Millisecond)
		}
	}
	for i, r := range done {
		if pending[i] {
			if _, err := statAt(r.dir, r.name); err != nil {
				restore(r, "nginx didn't reopen its log within "+env.ReopenTimeout.String())
			} else {
				record(r.a, ActionRotated, 0, "rotated to "+r.newName+", but it is still open after "+env.ReopenTimeout.String()+", so it wasn't compressed")
			}
			continue
		}
		freed, err := compressAndRemove(r.dir, r.a.Scope, safefs.FileID{Dev: r.a.ScopeDev, Ino: r.a.ScopeIno}, r.newName, r.id)
		if err != nil {
			record(r.a, ActionRotated, 0, "rotated to "+r.newName+" and closed by nginx; compression skipped: "+err.Error())
			continue
		}
		record(r.a, ActionCompressed, freed, "rotated to "+r.newName+", nginx reopened its log, compressed to "+r.newName+".gz")
	}
}

func (env *RotationEnv) execPgFile(a RotationAction, record func(RotationAction, string, int64, string)) {
	dir, err := openScope(a)
	if err != nil {
		record(a, ActionSkipped, 0, "directory check: "+err.Error())
		return
	}
	defer unix.Close(dir)
	name := filepath.Base(a.Resource)
	st, err := statAt(dir, name)
	exp := safefs.Expect{ID: safefs.FileID{Dev: a.Dev, Ino: a.Ino}, Size: a.SizeBytes, MtimeNsec: a.MtimeNsec}
	if err != nil || safefs.Verify(st, exp) != nil {
		record(a, ActionSkipped, 0, "the file changed since the preview")
		return
	}
	// Move it out of PostgreSQL's way first: if PostgreSQL opens this name for a new log meanwhile, it creates a new
	// file instead of writing into the one being removed. Then prove nobody has it open.
	tmp := name + ".tidywipe-" + a.ID
	if err := unix.Renameat2(dir, name, dir, tmp, unix.RENAME_NOREPLACE); err != nil {
		record(a, ActionFailed, 0, "rename: "+err.Error())
		return
	}
	back := func(why string) {
		if err := unix.Renameat2(dir, tmp, dir, name, unix.RENAME_NOREPLACE); err != nil {
			record(a, ActionFailed, 0, why+"; it stays as "+tmp+" ("+err.Error()+")")
			return
		}
		record(a, ActionSkipped, 0, why+"; left unchanged")
	}
	if err := safefs.ProbeInUse(filepath.Join(a.Scope, tmp), st); err != nil {
		back("open check: " + err.Error())
		return
	}
	scopeID := safefs.FileID{Dev: a.ScopeDev, Ino: a.ScopeIno}
	switch a.Kind {
	case KindPgDelete:
		if err := safefs.Remove(a.Scope, scopeID, tmp, exp); err != nil {
			back("delete: " + err.Error())
			return
		}
		record(a, ActionDeleted, st.Blocks*512, a.Detail)
	case KindPgCompress:
		freed, err := compressAndRemove(dir, a.Scope, scopeID, tmp, exp.ID)
		if err != nil {
			back("compress: " + err.Error())
			return
		}
		// The compressed copy carries the original name.
		if err := unix.Renameat2(dir, tmp+".gz", dir, name+".gz", unix.RENAME_NOREPLACE); err != nil {
			record(a, ActionCompressed, freed, "compressed to "+tmp+".gz ("+name+".gz already exists)")
			return
		}
		record(a, ActionCompressed, freed, "compressed to "+name+".gz")
	}
}

// compressAndRemove writes name.gz next to name (owner and mode copied, fsynced, read back and checked), then removes
// name only if it is still the same, unchanged and unopened file. It returns the bytes freed.
func compressAndRemove(dir int, scope string, scopeID safefs.FileID, name string, id safefs.FileID) (int64, error) {
	src, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	in := os.NewFile(uintptr(src), name)
	defer in.Close() // closed earlier on success: the write lease before removal must see no descriptor, ours included
	var st unix.Stat_t
	if err := unix.Fstat(src, &st); err != nil || uint64(st.Dev) != id.Dev || st.Ino != id.Ino || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, safefs.ErrChanged
	}
	gzName := name + ".gz"
	dst, err := unix.Openat(dir, gzName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("creating %s: %w", gzName, err)
	}
	out := os.NewFile(uintptr(dst), gzName)
	fail := func(err error) (int64, error) {
		out.Close()
		_ = unix.Unlinkat(dir, gzName, 0)
		return 0, err
	}
	bw := bufio.NewWriterSize(out, 1<<20)
	zw := gzip.NewWriter(bw)
	zw.Name = name
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(zw, h), in)
	if err == nil {
		err = zw.Close()
	}
	if err == nil {
		err = bw.Flush()
	}
	if err == nil && n != st.Size {
		err = safefs.ErrChanged
	}
	if err == nil {
		err = unix.Fchown(dst, int(st.Uid), int(st.Gid))
	}
	if err == nil {
		err = unix.Fchmod(dst, st.Mode&0o777)
	}
	if err == nil {
		err = out.Sync()
	}
	if err != nil {
		return fail(err)
	}
	// Read the copy back: gzip checks its CRC at the end, and the content must hash the same.
	ro, err := unix.Openat(dir, gzName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	rf := os.NewFile(uintptr(ro), gzName)
	zr, err := gzip.NewReader(bufio.NewReader(rf))
	h2 := sha256.New()
	var m int64
	if err == nil {
		m, err = io.Copy(h2, zr)
	}
	rf.Close()
	if err != nil || m != n || !bytes.Equal(h.Sum(nil), h2.Sum(nil)) {
		return fail(fmt.Errorf("the compressed copy didn't verify: %v", err))
	}
	var gst unix.Stat_t
	_ = unix.Fstat(dst, &gst)
	out.Close()
	if err := unix.Fsync(dir); err != nil {
		return fail(err)
	}
	in.Close()
	exp := safefs.Expect{ID: id, Size: st.Size, MtimeNsec: st.Mtim.Nano()}
	if err := safefs.Remove(scope, scopeID, name, exp); err != nil {
		_ = unix.Unlinkat(dir, gzName, 0)
		return 0, fmt.Errorf("the original changed or is open again, so both were kept as they were: %w", err)
	}
	freed := st.Blocks*512 - gst.Blocks*512
	if freed < 0 {
		freed = 0
	}
	return freed, nil
}
