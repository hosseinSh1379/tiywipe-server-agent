package cleanup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"slices"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
)

// Auditor records the audit trail (the state store implements it).
type Auditor interface {
	AppendHistory(v any) error
}

// Decision of an interactive confirmation.
type Decision int

const (
	Yes Decision = iota
	No
	Quit
)

type Mode string

const (
	ModeDryRun      Mode = "dry-run"
	ModeSafe        Mode = "safe"
	ModeInteractive Mode = "interactive"
)

type Options struct {
	Mode       Mode
	Automatic  bool     // triggered by the scheduler, not a person
	Categories []string // selection; empty means every enabled category (or automatic_categories when Automatic)
	// Confirm is required for ModeInteractive. It is called for each SAFE_TO_CLEAN candidate.
	Confirm func(c *Candidate) Decision
	// Progress, if set, receives each outcome as it happens.
	Progress func(o Outcome)
}

var (
	ErrCleanupDisabled   = errors.New("cleanup is disabled (set cleanup.enabled: true in the configuration)")
	ErrAutomaticDisabled = errors.New("automatic cleanup is disabled (cleanup.automatic is false)")
	ErrNoConfirm         = errors.New("interactive mode needs a terminal")
)

const maxRecordedOutcomes = 2000

// Run scans and then removes SAFE_TO_CLEAN candidates of the selected categories (dry-run only reports).
// Everything is re-verified at deletion time. Deletions, skips and failures are written to the audit trail.
func Run(ctx context.Context, s *Scanner, audit Auditor, lockPath string, opt Options) (*RunResult, error) {
	cfg := s.Cfg
	if opt.Mode != ModeDryRun && !cfg.Cleanup.Enabled {
		return nil, ErrCleanupDisabled
	}
	if opt.Automatic {
		if !cfg.Cleanup.Automatic || !cfg.Cleanup.Enabled {
			return nil, ErrAutomaticDisabled
		}
		if opt.Mode == ModeInteractive {
			return nil, errors.New("automatic cleanup cannot be interactive")
		}
	}
	if opt.Mode == ModeInteractive && opt.Confirm == nil {
		return nil, ErrNoConfirm
	}
	cats, err := selectCategories(s, opt)
	if err != nil {
		return nil, err
	}

	var lock *safefs.Lock
	if opt.Mode != ModeDryRun {
		if lock, err = safefs.TryLock(lockPath); err != nil {
			return nil, err
		}
		defer lock.Release()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Cleanup.MaxDurationSeconds)*time.Second)
	defer cancel()

	run := &RunResult{Type: "run", ID: newRunID(), StartedAt: s.Now().UTC(), Mode: string(opt.Mode), Trigger: "manual",
		Categories: cats, User: currentUser()}
	if opt.Automatic {
		run.Trigger = "automatic"
	}
	run.Host, _ = os.Hostname()

	// Only SAFE_TO_CLEAN candidates of the selected categories are acted on, so only those are kept in memory.
	s.Keep = func(c *Candidate) bool { return c.Classification == Safe && slices.Contains(cats, c.Category) }
	scan, err := s.Scan(ctx)
	if err != nil {
		run.Aborted = "scan: " + err.Error()
		return finish(s, audit, run), nil
	}
	// Refresh the open-file index right before deleting (a file may have been opened since the scan).
	fresh := s.idx
	if opt.Mode != ModeDryRun {
		fresh = safefs.ScanOpenFiles(s.ProcRoot, 2_000_000)
	}

	deletions := 0
	record := func(c *Candidate, action string, bytes int64, detail string) {
		o := Outcome{CandidateID: c.ID, Category: c.Category, Resource: c.Resource, Action: action, Bytes: bytes, Detail: detail}
		switch action {
		case ActionDeleted, ActionCleaned:
			run.Deleted++
			run.ReclaimedBytes += bytes
		case ActionWouldDelete:
			run.WouldReclaimBytes += bytes
		case ActionSkipped:
			run.Skipped++
		case ActionFailed:
			run.Failed++
		}
		if len(run.Outcomes) < maxRecordedOutcomes {
			run.Outcomes = append(run.Outcomes, o)
		}
		if opt.Mode != ModeDryRun && (action == ActionDeleted || action == ActionCleaned || action == ActionFailed) {
			_ = audit.AppendHistory(ItemRecord{Type: "item", RunID: run.ID, At: s.Now().UTC(), Outcome: o})
		}
		if opt.Progress != nil {
			opt.Progress(o)
		}
	}

	for i := range scan.Candidates {
		c := &scan.Candidates[i]
		if c.Classification != Safe || !slices.Contains(cats, c.Category) {
			continue
		}
		if ctx.Err() != nil {
			run.Aborted = "time limit reached (cleanup.max_duration_seconds)"
			break
		}
		if opt.Mode == ModeDryRun {
			record(c, ActionWouldDelete, c.RecoverableBytes, c.Method)
			continue
		}
		if deletions >= cfg.Cleanup.MaxDeletionsPerRun {
			run.Aborted = fmt.Sprintf("deletion limit reached (cleanup.max_deletions_per_run = %d)", cfg.Cleanup.MaxDeletionsPerRun)
			break
		}
		if opt.Mode == ModeInteractive {
			switch opt.Confirm(c) {
			case No:
				record(c, ActionSkipped, 0, "declined")
				continue
			case Quit:
				run.Aborted = "stopped by the user"
			}
			if run.Aborted != "" {
				break
			}
		}
		switch c.Category {
		case "journal":
			n, err := s.vacuumJournal(ctx)
			if err != nil {
				record(c, ActionFailed, 0, err.Error())
			} else {
				record(c, ActionCleaned, n, c.Method)
			}
			deletions++
		case "package_cache":
			if PackageManagerRunning(s.ProcRoot) {
				record(c, ActionSkipped, 0, "a package manager started running")
				continue
			}
			n, err := s.cleanPackageCache(ctx, c)
			if err != nil {
				record(c, ActionFailed, 0, err.Error())
			} else {
				record(c, ActionCleaned, n, c.Method)
			}
			deletions++
		default:
			if c.file == nil {
				record(c, ActionSkipped, 0, "no verified file reference")
				continue
			}
			// An incomplete /proc index doesn't stop the run: safefs.Remove proves with a write lease, per file and
			// right before unlinking, that nobody has the file open. A file the index does see as open is skipped.
			if fresh.IsOpen(c.file.expect.ID) {
				record(c, ActionSkipped, 0, "file is open by a running process")
				continue
			}
			if err := safefs.Remove(c.file.scopeRoot, c.file.scopeID, c.file.rel, c.file.expect); err != nil {
				if errors.Is(err, os.ErrPermission) {
					record(c, ActionSkipped, 0, "permission denied (run as root)")
				} else if isSafetyRefusal(err) {
					record(c, ActionSkipped, 0, "refused: "+err.Error())
				} else {
					record(c, ActionFailed, 0, err.Error())
				}
				continue
			}
			deletions++
			record(c, ActionDeleted, c.RecoverableBytes, MethodUnlink)
		}
	}
	return finish(s, audit, run), nil
}

func isSafetyRefusal(err error) bool {
	for _, e := range []error{safefs.ErrChanged, safefs.ErrSymlink, safefs.ErrMountBoundary, safefs.ErrHardLinked,
		safefs.ErrNotRegular, safefs.ErrScopeChanged, safefs.ErrUnsafePath, safefs.ErrInUse, safefs.ErrOpenUnverifiable, os.ErrNotExist} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func finish(s *Scanner, audit Auditor, run *RunResult) *RunResult {
	run.FinishedAt = s.Now().UTC()
	if err := audit.AppendHistory(run); err != nil && run.Aborted == "" {
		run.Aborted = "could not write the audit record: " + err.Error()
	}
	return run
}

func selectCategories(s *Scanner, opt Options) ([]string, error) {
	cfg := s.Cfg
	allowed := map[string]bool{}
	for _, c := range CategoryOrder {
		if c != "docker_logs" && cfg.CategoryEnabled(c) {
			allowed[c] = true
		}
	}
	if opt.Automatic {
		auto := map[string]bool{}
		for _, c := range cfg.Cleanup.AutomaticCategories {
			if allowed[c] {
				auto[c] = true
			}
		}
		allowed = auto
	}
	var out []string
	if len(opt.Categories) == 0 {
		for _, c := range CategoryOrder {
			if allowed[c] {
				out = append(out, c)
			}
		}
		return out, nil
	}
	for _, c := range opt.Categories {
		if c == "docker_logs" {
			return nil, errors.New("docker_logs is analysis only; TidyWipe never deletes container logs")
		}
		if !slices.Contains(CategoryOrder, c) {
			return nil, fmt.Errorf("unknown category %q", c)
		}
		if !allowed[c] {
			return nil, fmt.Errorf("category %q is not enabled in the configuration", c)
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Scanner) vacuumJournal(ctx context.Context) (int64, error) {
	if s.Euid != 0 {
		return 0, errors.New("journal vacuum needs root")
	}
	before, _ := s.journalUsage(ctx)
	j := s.Cfg.Cleanup.Journal
	if _, err := s.Run(ctx, 2*time.Minute, "journalctl", fmt.Sprintf("--vacuum-time=%dd", j.RetentionDays),
		fmt.Sprintf("--vacuum-size=%dM", j.MaxSizeMB)); err != nil {
		return 0, fmt.Errorf("journalctl --vacuum: %w", err)
	}
	after, _ := s.journalUsage(ctx)
	return max(0, before-after), nil
}

func (s *Scanner) journalUsage(ctx context.Context) (int64, bool) {
	out, err := s.Run(ctx, 20*time.Second, "journalctl", "--disk-usage")
	if err != nil {
		return 0, false
	}
	return ParseJournalUsage(out)
}

func (s *Scanner) cleanPackageCache(ctx context.Context, c *Candidate) (int64, error) {
	if s.Euid != 0 {
		return 0, errors.New("cleaning the package cache needs root")
	}
	var name string
	var args []string
	var suffix string
	depth := 5
	switch c.Method {
	case MethodAptClean:
		name, args, suffix, depth = "apt-get", []string{"clean"}, ".deb", 2
	case MethodDnfClean:
		name, args, suffix = "dnf", []string{"clean", "packages"}, ".rpm"
	case MethodYumClean:
		name, args, suffix = "yum", []string{"clean", "packages"}, ".rpm"
	default:
		return 0, fmt.Errorf("unsupported method %q", c.Method)
	}
	before := CacheSize(c.Resource, suffix, depth)
	if _, err := s.Run(ctx, 5*time.Minute, name, args...); err != nil {
		return 0, fmt.Errorf("%s %v: %w", name, args, err)
	}
	return max(0, before-CacheSize(c.Resource, suffix, depth)), nil
}

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return fmt.Sprint(os.Getuid())
}
