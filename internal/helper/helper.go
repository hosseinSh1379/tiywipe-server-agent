// Package helper is the privileged side of cleanup requested through the local API ("remote cleanup").
//
// The monitoring service runs as the unprivileged user tidywipe-agent and must stay that way. Scanning with a complete
// open-file check and deleting system logs need root, so a separate helper does exactly two predefined operations:
//
//	scan     run the read-only scan, store its SAFE_TO_CLEAN items as a plan (root-only), report the results
//	cleanup  execute a stored, fresh plan for selected categories (cleanup.ExecutePlan), report the outcome
//	rotate_preview  read-only: which service logs can be rotated (cleanup.PlanRotation), stored like a scan
//	rotate          execute a stored, fresh rotation preview (cleanup.ExecuteRotation), with remote_cleanup.allow_log_rotation
//
// Privilege boundary:
//   - The agent (serving the local API to a paired desktop) communicates only by creating small JSON request files in a root-owned spool directory
//     (/var/lib/tidywipe-helper/requests, mode 0730 root:tidywipe-agent: the agent can create files but not list,
//     read or replace other entries). Requests are parsed strictly (unknown fields rejected, size-capped) and contain
//     only an operation name, a job id, category names and a scan id. There is no field for a path, a command, a
//     pattern or a script.
//   - The helper reads its own configuration (/etc/tidywipe-agent/config.yaml, root-owned). Categories must be in
//     remote_cleanup.allowed_categories; remote cleanup must be enabled there.
//   - A cleanup can only execute a plan the helper stored itself (private directory, root-only) from a scan no older
//     than remote_cleanup.max_scan_age_minutes. A plan is used at most once. Job ids are recorded in a ledger, so a
//     replayed request is ignored.
//   - Results and progress go to a root-owned output directory the agent can read but not write.
//   - The systemd unit runs the helper without network access (PrivateNetwork=yes), with ProtectSystem=strict and
//     write access only to the approved cleanup scopes, its own directory and the agent's state directory.
package helper

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

// DefaultBase is the helper's root-owned directory.
const DefaultBase = "/var/lib/tidywipe-helper"

const (
	OpScan    = "scan"
	OpCleanup = "cleanup"
	// OpRotatePreview and OpRotate: "Safely rotate and clean logs" (remote_cleanup.allow_log_rotation).
	OpRotatePreview = "rotate_preview"
	OpRotate        = "rotate"

	StateCompleted = "completed"
	StateFailed    = "failed"
	StateCancelled = "cancelled"

	maxRequestBytes   = 16 << 10
	maxRequestsPerRun = 50
	// MaxCandidateViews bounds the candidates listed in a scan report (all are counted in the totals).
	MaxCandidateViews = 500
	// MaxSelectedItems bounds an advanced manual selection (it also keeps the request inside the local API's 4 KiB
	// body limit: 200 ids of 12 hex characters).
	MaxSelectedItems = 200
	maxOutcomeViews  = 500
	outRetention     = 24 * time.Hour
)

var (
	jobIDRe   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	itemIDRe  = regexp.MustCompile(`^[0-9a-f]{12}$`)
	reqNameRe = regexp.MustCompile(`^req-[0-9]{1,20}-([0-9a-f]{32})\.json$`)
	cancelRe  = regexp.MustCompile(`^cancel-([0-9a-f]{32})$`)
)

// Dirs are the helper's directories below Base.
type Dirs struct{ Base string }

func (d Dirs) Requests() string { return filepath.Join(d.Base, "requests") }
func (d Dirs) Out() string      { return filepath.Join(d.Base, "out") }
func (d Dirs) Private() string  { return filepath.Join(d.Base, "private") }

// Request is the only input the helper accepts.
type Request struct {
	Version    int      `json:"version"`
	JobID      string   `json:"job_id"`
	Op         string   `json:"op"`
	Categories []string `json:"categories,omitempty"`
	ScanID     string   `json:"scan_id,omitempty"`
	// Items: candidate ids of the stored scan selected one by one (advanced manual cleanup). Never paths.
	Items           []string `json:"items,omitempty"`
	ConfirmReview   bool     `json:"confirm_review,omitempty"`
	ConfirmHighRisk bool     `json:"confirm_high_risk,omitempty"`
	// ConfirmRotate: the user confirmed the rotation preview named by ScanID.
	ConfirmRotate bool `json:"confirm_rotate,omitempty"`
}

// Validate checks the request's shape (the processor checks it against the configuration).
func (r *Request) Validate() error {
	if r.Version != 1 {
		return errors.New("unsupported request version")
	}
	if !jobIDRe.MatchString(r.JobID) {
		return errors.New("invalid job id")
	}
	if r.ConfirmRotate && r.Op != OpRotate {
		return errors.New("only a rotation takes the rotation confirmation")
	}
	switch r.Op {
	case OpScan, OpRotatePreview:
		if len(r.Categories) != 0 || r.ScanID != "" || len(r.Items) != 0 || r.ConfirmReview || r.ConfirmHighRisk {
			return errors.New("a scan takes no categories, scan id, items or confirmations")
		}
	case OpRotate:
		if !jobIDRe.MatchString(r.ScanID) {
			return errors.New("invalid preview id")
		}
		if len(r.Categories) != 0 || len(r.Items) != 0 || r.ConfirmReview || r.ConfirmHighRisk {
			return errors.New("a rotation takes only a preview id and its confirmation")
		}
		if !r.ConfirmRotate {
			return errors.New("a rotation needs the rotation confirmation")
		}
	case OpCleanup:
		if !jobIDRe.MatchString(r.ScanID) {
			return errors.New("invalid scan id")
		}
		if len(r.Categories) == 0 || len(r.Categories) > len(config.CleanableCategories) {
			return errors.New("invalid category selection")
		}
		for _, c := range r.Categories {
			if !slices.Contains(config.CleanableCategories, c) {
				return fmt.Errorf("unknown category %q", c)
			}
		}
		if len(r.Items) > MaxSelectedItems {
			return fmt.Errorf("at most %d items can be selected", MaxSelectedItems)
		}
		seen := map[string]bool{}
		for _, id := range r.Items {
			if !itemIDRe.MatchString(id) || seen[id] {
				return errors.New("invalid item selection")
			}
			seen[id] = true
		}
		if (r.ConfirmReview || r.ConfirmHighRisk) && len(r.Items) == 0 {
			return errors.New("review confirmations need an item selection")
		}
		if r.ConfirmHighRisk && !r.ConfirmReview {
			return errors.New("the high-risk confirmation needs the review confirmation")
		}
	default:
		return fmt.Errorf("unknown operation %q", r.Op)
	}
	return nil
}

// Progress of a running job.
type Progress struct {
	JobID     string    `json:"job_id"`
	Phase     string    `json:"phase"`
	Done      int       `json:"done"`
	Total     int       `json:"total"`
	Message   string    `json:"message,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Response is the result of one job.
type Response struct {
	JobID      string      `json:"job_id"`
	Op         string      `json:"op"`
	State      string      `json:"state"`
	Error      string      `json:"error,omitempty"`
	StartedAt  time.Time   `json:"started_at"`
	FinishedAt time.Time   `json:"finished_at"`
	Scan       *ScanReport `json:"scan,omitempty"`
	Run        *RunReport  `json:"run,omitempty"`
	// Rotation is the preview of a rotate_preview job, RotationRun the outcome of a rotate job.
	Rotation    *cleanup.RotationPlan   `json:"rotation,omitempty"`
	RotationRun *cleanup.RotationResult `json:"rotation_run,omitempty"`
}

// ScanReport is what a remote scan shows.
type ScanReport struct {
	RecoverableBytes  int64                     `json:"recoverable_bytes"`
	ReviewBytes       int64                     `json:"review_bytes"`
	Totals            map[string]int            `json:"totals"`
	Categories        []cleanup.CategorySummary `json:"categories"`
	AllowedCategories []string                  `json:"allowed_categories"`
	Candidates        []CandidateView           `json:"candidates"`
	Omitted           int                       `json:"omitted_candidates"`
	SafeItems         int                       `json:"safe_items"`
	OpenIndexComplete bool                      `json:"open_file_check_complete"`
	Truncated         bool                      `json:"truncated"`
	Warnings          []string                  `json:"warnings,omitempty"`
}

// CandidateView is one listed candidate.
type CandidateView struct {
	ID               string   `json:"id"`
	Category         string   `json:"category"`
	Resource         string   `json:"resource,omitempty"`
	Classification   string   `json:"classification"`
	Reason           string   `json:"reason"`
	Method           string   `json:"method"`
	SizeBytes        int64    `json:"size_bytes"`
	RecoverableBytes int64    `json:"recoverable_bytes"`
	AgeDays          int      `json:"age_days"`
	Protection       []string `json:"protection,omitempty"`
	// ManuallySelectable marks REVIEW_REQUIRED files of the stored plan that the desktop may select one by one
	// (only when remote_cleanup.allow_manual_selection is on); Risk is "caution" or "high" for them.
	ManuallySelectable bool   `json:"manually_selectable,omitempty"`
	Risk               string `json:"risk,omitempty"`
}

// RunReport is the outcome of a remote cleanup.
type RunReport struct {
	RunID          string            `json:"run_id"`
	Categories     []string          `json:"categories"`
	Deleted        int               `json:"deleted"`
	Skipped        int               `json:"skipped"`
	Failed         int               `json:"failed"`
	ReclaimedBytes int64             `json:"reclaimed_bytes"`
	Aborted        string            `json:"aborted,omitempty"`
	Outcomes       []cleanup.Outcome `json:"outcomes"`
}

// Processor handles queued requests. It is run by `tidywipe helper run` (root, from the systemd path unit).
type Processor struct {
	Dirs       Dirs
	Cfg        *config.Config
	NewScanner func(*config.Config) *cleanup.Scanner
	// NewRotationEnv builds the log-rotation environment (nil: cleanup.NewRotationEnv).
	NewRotationEnv func(cfg *config.Config, journalAllowed bool) *cleanup.RotationEnv
	Audit          cleanup.Auditor // the agent's history (tidywipe history, cleanup reports)
	LockPath       string
	// RequestUID is the required owner of request files (the agent's uid); -1 accepts any owner (tests only).
	RequestUID int
	// OutGID is the group given to output files (the agent's group); -1 leaves it unchanged.
	OutGID int
	// Refuse, when set, answers every pending request with a failed result carrying this reason, without reading the
	// configuration (it may be insecure or unreadable). Each job is recorded in the ledger so it can never run later.
	// Without this, a refused helper left requests in the spool, the job hung until the agent's timeout and the
	// path unit hit systemd's start limit.
	Refuse string
	Now    func() time.Time
	Logf   func(format string, args ...any)
}

func (p *Processor) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Processor) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// Init creates the helper directories with their modes (root, at install time and before every run).
func Init(d Dirs, agentGID int) error {
	for _, x := range []struct {
		path string
		mode os.FileMode
		gid  int
	}{{d.Base, 0o711, -1}, {d.Requests(), 0o730, agentGID}, {d.Out(), 0o750, agentGID}, {d.Private(), 0o700, -1},
		{filepath.Join(d.Private(), "scans"), 0o700, -1}} {
		if err := os.Mkdir(x.path, x.mode); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		fi, err := os.Lstat(x.path)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", x.path)
		}
		if err := os.Chmod(x.path, x.mode); err != nil {
			return err
		}
		if x.gid >= 0 {
			if err := os.Lchown(x.path, 0, x.gid); err != nil {
				return err
			}
		}
	}
	return nil
}

// openDir opens a helper directory without following symlinks and checks that it is owned by us.
func openDir(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || int(st.Uid) != os.Geteuid() || st.Mode&0o002 != 0 {
		unix.Close(fd)
		return -1, fmt.Errorf("%s: not owned by the helper or world-writable", path)
	}
	return fd, nil
}

// ProcessAll handles every queued request (bounded per run) and returns how many were handled.
func (p *Processor) ProcessAll(ctx context.Context) (int, error) {
	if p.Refuse == "" {
		p.prune() // needs the configuration
	}
	handled := 0
	for handled < maxRequestsPerRun {
		names, err := p.pending()
		if err != nil {
			return handled, err
		}
		if len(names) == 0 {
			break
		}
		progressed := false
		for _, name := range names {
			if handled >= maxRequestsPerRun || ctx.Err() != nil {
				break
			}
			if cancelRe.MatchString(name) {
				// A cancel marker for a job that isn't running: nothing to stop.
				p.removeRequest(name)
				continue
			}
			progressed = true
			handled++
			p.handle(ctx, name)
		}
		if !progressed {
			break
		}
	}
	return handled, nil
}

// pending lists request files, oldest first (the name carries a nanosecond timestamp).
func (p *Processor) pending() ([]string, error) {
	fd, err := openDir(p.Dirs.Requests())
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p.Dirs.Requests())
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var reqs, cancels []string
	for _, n := range names {
		switch {
		case reqNameRe.MatchString(n):
			reqs = append(reqs, n)
		case cancelRe.MatchString(n):
			cancels = append(cancels, n)
		case strings.HasPrefix(n, ".w-"):
			// The agent is still writing this request (it renames it when complete). A stale one (the agent died
			// while writing) is removed, otherwise the path unit would keep triggering.
			var st unix.Stat_t
			if unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && p.now().Sub(time.Unix(st.Mtim.Unix())) > 2*time.Minute {
				p.removeRequest(n)
			}
		default:
			p.logf("removing unexpected entry %q from the request directory", n)
			p.removeRequest(n)
		}
	}
	sort.Slice(reqs, func(i, j int) bool { return reqTime(reqs[i]) < reqTime(reqs[j]) })
	return append(reqs, cancels...), nil
}

func reqTime(name string) string {
	parts := strings.SplitN(name, "-", 3)
	if len(parts) < 3 {
		return name
	}
	return fmt.Sprintf("%020s", parts[1])
}

// readRequest opens one request without following symlinks, checks owner, type, link count and size, and removes it.
func (p *Processor) readRequest(name string) ([]byte, error) {
	dfd, err := openDir(p.Dirs.Requests())
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	// Claim the request by renaming it: atomic against the agent withdrawing a request the helper took too long to
	// pick up (Client.Withdraw), so exactly one of them wins and a withdrawn job never runs.
	claimed := ".t-" + name
	if err := unix.Renameat(dfd, name, dfd, claimed); err != nil {
		return nil, fmt.Errorf("claim: %w", err)
	}
	fd, err := unix.Openat(dfd, claimed, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	defer unix.Unlinkat(dfd, claimed, 0) // a request is consumed whether or not it is valid
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, errors.New("not a regular file")
	case st.Nlink != 1:
		return nil, errors.New("hard-linked request file")
	case p.RequestUID >= 0 && int(st.Uid) != p.RequestUID:
		return nil, fmt.Errorf("request owned by uid %d, expected %d", st.Uid, p.RequestUID)
	case st.Size > maxRequestBytes:
		return nil, errors.New("request too large")
	}
	return io.ReadAll(io.LimitReader(f, maxRequestBytes+1))
}

func (p *Processor) removeRequest(name string) {
	if dfd, err := openDir(p.Dirs.Requests()); err == nil {
		_ = unix.Unlinkat(dfd, name, 0)
		unix.Close(dfd)
	}
}

func (p *Processor) handle(ctx context.Context, name string) {
	m := reqNameRe.FindStringSubmatch(name)
	nameJob := m[1]
	data, err := p.readRequest(name)
	resp := &Response{JobID: nameJob, StartedAt: p.now().UTC()}
	fail := func(msg string) {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, msg, p.now().UTC()
		p.logf("job %s refused: %s", resp.JobID, msg)
		p.writeResponse(resp)
	}
	if err != nil {
		fail("invalid request: " + err.Error())
		return
	}
	var req Request
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		fail("invalid request: malformed JSON")
		return
	}
	if err := req.Validate(); err != nil {
		fail("invalid request: " + err.Error())
		return
	}
	if req.JobID != nameJob {
		fail("invalid request: job id does not match the file name")
		return
	}
	resp.Op = req.Op
	seen, err := p.ledgerHas(req.JobID)
	if err != nil {
		fail("ledger: " + err.Error())
		return
	}
	if seen {
		// Replay or duplicate delivery: never execute twice and never overwrite the original result.
		p.logf("job %s was already processed; ignoring the duplicate request", req.JobID)
		return
	}
	if err := p.ledgerAdd(req.JobID); err != nil {
		fail("ledger: " + err.Error())
		return
	}
	if p.cancelRequested(req.JobID) {
		p.removeRequest("cancel-" + req.JobID)
		resp.State, resp.Error, resp.FinishedAt = StateCancelled, "cancelled before it started", p.now().UTC()
		p.writeResponse(resp)
		return
	}
	if p.Refuse != "" {
		fail("the cleanup helper refused to run: " + p.Refuse)
		return
	}
	rc := p.Cfg.RemoteCleanup
	if !rc.Enabled {
		fail("remote cleanup is disabled on this server (remote_cleanup.enabled)")
		return
	}
	switch req.Op {
	case OpScan:
		p.scan(ctx, &req, resp)
	case OpCleanup:
		if len(rc.AllowedCategories) == 0 {
			fail("this server allows remote scans only (remote_cleanup.allowed_categories is empty)")
			return
		}
		for _, c := range req.Categories {
			if !slices.Contains(rc.AllowedCategories, c) {
				fail(fmt.Sprintf("category %q is not allowed for remote cleanup on this server (remote_cleanup.allowed_categories)", c))
				return
			}
		}
		if (req.ConfirmReview || req.ConfirmHighRisk) && !rc.AllowManualSelection {
			fail("manual selection of review items is disabled on this server (remote_cleanup.allow_manual_selection)")
			return
		}
		p.cleanup(ctx, &req, resp)
	case OpRotatePreview, OpRotate:
		if !rc.AllowLogRotation {
			fail("log rotation is disabled on this server (remote_cleanup.allow_log_rotation)")
			return
		}
		if req.Op == OpRotatePreview {
			p.rotatePreview(ctx, &req, resp)
		} else {
			p.rotate(ctx, &req, resp)
		}
	}
}

func (p *Processor) rotationEnv() *cleanup.RotationEnv {
	journal := p.Cfg.CategoryEnabled("journal") && slices.Contains(p.Cfg.RemoteCleanup.AllowedCategories, "journal")
	if p.NewRotationEnv != nil {
		return p.NewRotationEnv(p.Cfg, journal)
	}
	return cleanup.NewRotationEnv(p.Cfg, journal)
}

func (p *Processor) rotatePreview(ctx context.Context, req *Request, resp *Response) {
	p.writeProgress(&Progress{JobID: req.JobID, Phase: "checking services", UpdatedAt: p.now().UTC()})
	plan := cleanup.PlanRotation(ctx, p.rotationEnv(), req.JobID)
	plan.CreatedAt = p.now().UTC()
	data, err := json.Marshal(plan)
	if err == nil {
		err = writeAtomic(filepath.Join(p.Dirs.Private(), "scans"), "rotation-"+req.JobID+".json", data, 0o600, -1)
	}
	if err != nil {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, "storing the preview: "+err.Error(), p.now().UTC()
		p.writeResponse(resp)
		return
	}
	resp.Rotation = plan
	resp.State, resp.FinishedAt = StateCompleted, p.now().UTC()
	p.writeResponse(resp)
}

// takeRotation loads a stored rotation preview, checks its age and deletes it (used at most once).
func (p *Processor) takeRotation(id string) (*cleanup.RotationPlan, error) {
	path := filepath.Join(p.Dirs.Private(), "scans", "rotation-"+id+".json")
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("the preview is unknown, expired or was already used; check the logs again")
		}
		return nil, err
	}
	defer f.Close()
	_ = os.Remove(path)
	var plan cleanup.RotationPlan
	if err := json.NewDecoder(io.LimitReader(f, 16<<20)).Decode(&plan); err != nil {
		return nil, fmt.Errorf("stored preview is unreadable: %w", err)
	}
	if plan.PreviewID != id {
		return nil, errors.New("stored preview does not match the request")
	}
	maxAge := time.Duration(p.Cfg.RemoteCleanup.MaxScanAgeMinutes) * time.Minute
	if age := p.now().Sub(plan.CreatedAt); age > maxAge || age < -time.Minute {
		return nil, fmt.Errorf("the preview is older than %d minutes; check the logs again", p.Cfg.RemoteCleanup.MaxScanAgeMinutes)
	}
	return &plan, nil
}

func (p *Processor) rotate(ctx context.Context, req *Request, resp *Response) {
	plan, err := p.takeRotation(req.ScanID)
	if err != nil {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, err.Error(), p.now().UTC()
		p.writeResponse(resp)
		return
	}
	p.writeProgress(&Progress{JobID: req.JobID, Phase: "rotating", Total: len(plan.Actions), UpdatedAt: p.now().UTC()})
	res, err := cleanup.ExecuteRotation(ctx, p.rotationEnv(), p.Audit, p.LockPath, plan, req.JobID)
	if err != nil && res == nil {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, err.Error(), p.now().UTC()
		p.writeResponse(resp)
		return
	}
	if err != nil {
		resp.Error = err.Error()
	}
	resp.RotationRun = res
	resp.State, resp.FinishedAt = StateCompleted, p.now().UTC()
	p.writeResponse(resp)
}

func (p *Processor) scan(ctx context.Context, req *Request, resp *Response) {
	p.writeProgress(&Progress{JobID: req.JobID, Phase: "scanning", UpdatedAt: p.now().UTC()})
	s := p.NewScanner(p.Cfg)
	s.IncludeRecent = p.Cfg.RemoteCleanup.AllowManualSelection
	others := 0
	s.Keep = func(c *cleanup.Candidate) bool {
		if c.Classification == cleanup.Safe {
			return true // bounded by cleanup.MaxPlanItems below
		}
		others++
		return others <= MaxCandidateViews
	}
	res, err := s.Scan(ctx)
	if err != nil {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, "scan: "+err.Error(), p.now().UTC()
		p.writeResponse(resp)
		return
	}
	plan := cleanup.PlanFrom(res, req.JobID, p.now())
	if err := p.savePlan(plan); err != nil {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, "storing the scan: "+err.Error(), p.now().UTC()
		p.writeResponse(resp)
		return
	}
	resp.Scan = p.report(res, plan)
	resp.State, resp.FinishedAt = StateCompleted, p.now().UTC()
	p.writeResponse(resp)
}

func (p *Processor) report(res *cleanup.ScanResult, plan *cleanup.Plan) *ScanReport {
	safeItems := 0
	manual := map[string]string{}
	for i := range plan.Items {
		if it := &plan.Items[i]; it.Manual() {
			manual[it.CandidateID] = it.Risk
		} else {
			safeItems++
		}
	}
	allowManual := p.Cfg.RemoteCleanup.AllowManualSelection
	r := &ScanReport{RecoverableBytes: res.RecoverableBytes, ReviewBytes: res.ReviewBytes, Totals: map[string]int{},
		Categories: res.Categories, AllowedCategories: p.Cfg.RemoteCleanup.AllowedCategories, SafeItems: safeItems,
		OpenIndexComplete: res.OpenIndexComplete, Truncated: res.Truncated, Warnings: res.Warnings}
	for k, v := range res.Totals {
		r.Totals[string(k)] = v
	}
	cands := slices.Clone(res.Candidates)
	rank := map[cleanup.Classification]int{cleanup.Safe: 0, cleanup.Review: 1, cleanup.InUse: 2, cleanup.Unknown: 3, cleanup.Protected: 4}
	sort.SliceStable(cands, func(i, j int) bool {
		if rank[cands[i].Classification] != rank[cands[j].Classification] {
			return rank[cands[i].Classification] < rank[cands[j].Classification]
		}
		return cands[i].SizeBytes > cands[j].SizeBytes
	})
	total := 0
	for _, n := range res.Totals {
		total += n
	}
	for i := range cands {
		if len(r.Candidates) >= MaxCandidateViews {
			break
		}
		c := &cands[i]
		v := CandidateView{ID: c.ID, Category: c.Category, Classification: string(c.Classification), Reason: c.Reason, Method: c.Method,
			SizeBytes: c.SizeBytes, RecoverableBytes: c.RecoverableBytes, AgeDays: c.AgeDays, Protection: c.Protection,
			Resource: c.Resource} // paths go only to the owner's paired desktop (local API), never to a third party
		if risk, ok := manual[c.ID]; ok && allowManual {
			v.ManuallySelectable, v.Risk = true, risk
		} else if c.Classification == cleanup.Safe {
			v.Risk = cleanup.RiskSafe
		}
		r.Candidates = append(r.Candidates, v)
	}
	r.Omitted = total - len(r.Candidates)
	return r
}

func (p *Processor) cleanup(ctx context.Context, req *Request, resp *Response) {
	plan, err := p.takePlan(req.ScanID)
	if err != nil {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, err.Error(), p.now().UTC()
		p.writeResponse(resp)
		return
	}
	p.writeProgress(&Progress{JobID: req.JobID, Phase: "cleaning", UpdatedAt: p.now().UTC()})
	s := p.NewScanner(p.Cfg)
	last := time.Time{}
	run, err := cleanup.ExecutePlan(ctx, s, p.Audit, p.LockPath, plan, cleanup.PlanOptions{
		Trigger: "remote", Categories: req.Categories, RunID: req.JobID,
		Items: req.Items, AllowManual: p.Cfg.RemoteCleanup.AllowManualSelection,
		ConfirmReview: req.ConfirmReview, ConfirmHighRisk: req.ConfirmHighRisk,
		ShouldStop: func() bool { return p.cancelRequested(req.JobID) },
		Progress: func(done, total int, o cleanup.Outcome) {
			if now := p.now(); now.Sub(last) >= time.Second || done == total {
				last = now
				p.writeProgress(&Progress{JobID: req.JobID, Phase: "cleaning", Done: done, Total: total, UpdatedAt: now.UTC()})
			}
		},
	})
	p.removeRequest("cancel-" + req.JobID)
	if err != nil {
		resp.State, resp.Error, resp.FinishedAt = StateFailed, err.Error(), p.now().UTC()
		p.writeResponse(resp)
		return
	}
	rr := &RunReport{RunID: run.ID, Categories: run.Categories, Deleted: run.Deleted, Skipped: run.Skipped, Failed: run.Failed,
		ReclaimedBytes: run.ReclaimedBytes, Aborted: run.Aborted}
	for _, o := range run.Outcomes {
		if len(rr.Outcomes) >= maxOutcomeViews {
			break
		}
		rr.Outcomes = append(rr.Outcomes, o)
	}
	resp.Run = rr
	resp.State = StateCompleted
	if run.Aborted == "cancelled" {
		resp.State = StateCancelled
	}
	resp.FinishedAt = p.now().UTC()
	p.writeResponse(resp)
}

func (p *Processor) cancelRequested(jobID string) bool {
	dfd, err := openDir(p.Dirs.Requests())
	if err != nil {
		return false
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	return unix.Fstatat(dfd, "cancel-"+jobID, &st, unix.AT_SYMLINK_NOFOLLOW) == nil
}

// ---- private storage (root-only) ---------------------------------------------------------------------------------

func (p *Processor) scanPath(id string) string {
	return filepath.Join(p.Dirs.Private(), "scans", id+".json")
}

func (p *Processor) savePlan(plan *cleanup.Plan) error {
	data, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(p.Dirs.Private(), "scans"), plan.ScanID+".json", data, 0o600, -1)
}

// takePlan loads a stored plan, checks its age and deletes it (a plan is used at most once).
func (p *Processor) takePlan(scanID string) (*cleanup.Plan, error) {
	path := p.scanPath(scanID)
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("the scan is unknown, expired or was already used; run a new scan")
		}
		return nil, err
	}
	defer f.Close()
	_ = os.Remove(path)
	var plan cleanup.Plan
	if err := json.NewDecoder(io.LimitReader(f, 256<<20)).Decode(&plan); err != nil {
		return nil, fmt.Errorf("stored scan is unreadable: %w", err)
	}
	if plan.ScanID != scanID {
		return nil, errors.New("stored scan does not match the request")
	}
	maxAge := time.Duration(p.Cfg.RemoteCleanup.MaxScanAgeMinutes) * time.Minute
	if age := p.now().Sub(plan.CreatedAt); age > maxAge || age < -time.Minute {
		return nil, fmt.Errorf("the scan is older than %d minutes; run a new scan", p.Cfg.RemoteCleanup.MaxScanAgeMinutes)
	}
	return &plan, nil
}

func (p *Processor) ledgerPath() string { return filepath.Join(p.Dirs.Private(), "ledger.jsonl") }

func (p *Processor) ledgerHas(jobID string) (bool, error) {
	data, err := os.ReadFile(p.ledgerPath())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, `{"job_id":"`+jobID+`"`) {
			return true, nil
		}
	}
	return false, nil
}

func (p *Processor) ledgerAdd(jobID string) error {
	f, err := os.OpenFile(p.ledgerPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > 4<<20 {
		// Bounded: keep the newest half. Job ids are random, so old entries matter only against replays within days.
		data, _ := os.ReadFile(p.ledgerPath())
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		keep := strings.Join(lines[len(lines)/2:], "\n") + "\n"
		if err := writeAtomic(p.Dirs.Private(), "ledger.jsonl", []byte(keep), 0o600, -1); err != nil {
			return err
		}
		f.Close()
		if f, err = os.OpenFile(p.ledgerPath(), os.O_WRONLY|os.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600); err != nil {
			return err
		}
		defer f.Close()
	}
	line, _ := json.Marshal(struct {
		JobID string    `json:"job_id"`
		At    time.Time `json:"at"`
	}{jobID, p.now().UTC()})
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// prune removes old outputs and stale plans.
func (p *Processor) prune() {
	cut := p.now().Add(-outRetention)
	for _, dir := range []string{p.Dirs.Out(), filepath.Join(p.Dirs.Private(), "scans")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		planCut := p.now().Add(-time.Duration(p.Cfg.RemoteCleanup.MaxScanAgeMinutes) * time.Minute * 2)
		for _, e := range entries {
			fi, err := e.Info()
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			limit := cut
			if strings.HasSuffix(dir, "scans") {
				limit = planCut
			}
			if fi.ModTime().Before(limit) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}

// ---- output (root-owned directory, readable by the agent group) ---------------------------------------------------

func (p *Processor) writeResponse(r *Response) {
	data, err := json.Marshal(r)
	if err == nil {
		err = writeAtomic(p.Dirs.Out(), r.JobID+".json", data, 0o640, p.OutGID)
	}
	if err != nil {
		p.logf("writing the result of job %s: %v", r.JobID, err)
	}
	_ = os.Remove(filepath.Join(p.Dirs.Out(), r.JobID+".progress.json"))
}

func (p *Processor) writeProgress(pr *Progress) {
	if data, err := json.Marshal(pr); err == nil {
		_ = writeAtomic(p.Dirs.Out(), pr.JobID+".progress.json", data, 0o640, p.OutGID)
	}
}

// writeAtomic writes dir/name through a directory descriptor: exclusive temp file, fsync, optional group, rename.
func writeAtomic(dir, name string, data []byte, mode uint32, gid int) error {
	dfd, err := openDir(dir)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	tmp := ".tmp-" + hex.EncodeToString(b)
	fd, err := unix.Openat(dfd, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if werr == nil && gid >= 0 {
		werr = f.Chown(-1, gid)
	}
	f.Close()
	if werr != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
		return werr
	}
	return unix.Renameat(dfd, tmp, dfd, name)
}
