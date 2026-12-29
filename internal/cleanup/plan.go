package cleanup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
)

// Plan is the set of SAFE_TO_CLEAN candidates of one scan, with what each file looked like when it was scanned.
// A remote cleanup executes a plan: it never discovers new candidates, so nothing is deleted that the requester did
// not see in the preview, and every item is verified again (identity, size, mtime, links, open files, scope) at the
// moment of deletion.
type Plan struct {
	ScanID    string     `json:"scan_id"`
	CreatedAt time.Time  `json:"created_at"`
	Items     []PlanItem `json:"items"`
}

// PlanItem is one SAFE_TO_CLEAN candidate. File items carry the scope and the scanned identity of the file.
type PlanItem struct {
	CandidateID      string `json:"candidate_id"`
	Category         string `json:"category"`
	Resource         string `json:"resource"`
	Method           string `json:"method"`
	SizeBytes        int64  `json:"size_bytes"`
	RecoverableBytes int64  `json:"recoverable_bytes"`
	Scope            string `json:"scope,omitempty"`
	ScopeDev         uint64 `json:"scope_dev,omitempty"`
	ScopeIno         uint64 `json:"scope_ino,omitempty"`
	Rel              string `json:"rel,omitempty"`
	Dev              uint64 `json:"dev,omitempty"`
	Ino              uint64 `json:"ino,omitempty"`
	MtimeNsec        int64  `json:"mtime_nsec,omitempty"`
	// Risk is empty or RiskSafe for SAFE_TO_CLEAN items. RiskCaution and RiskHigh mark REVIEW_REQUIRED files that
	// are deleted only when a request names them one by one (PlanOptions.Items) with the matching confirmations.
	Risk string `json:"risk,omitempty"`
}

// Manual reports whether the item is a REVIEW_REQUIRED file that only an explicit selection may delete.
func (it *PlanItem) Manual() bool { return it.Risk == RiskCaution || it.Risk == RiskHigh }

// MaxPlanItems bounds a plan (and the memory of the scan that builds it).
const MaxPlanItems = 100_000

// PlanFrom builds the plan from a scan result: SAFE_TO_CLEAN candidates, plus REVIEW_REQUIRED file candidates with a
// verified file reference (marked with their Risk; deleted only when selected one by one).
func PlanFrom(res *ScanResult, scanID string, now time.Time) *Plan {
	p := &Plan{ScanID: scanID, CreatedAt: now.UTC()}
	for i := range res.Candidates {
		c := &res.Candidates[i]
		manual := c.Classification == Review && c.Method == MethodUnlink && c.file != nil && !c.HasFlag(FlagHardLink)
		if (c.Classification != Safe && !manual) || len(p.Items) >= MaxPlanItems {
			continue
		}
		it := PlanItem{CandidateID: c.ID, Category: c.Category, Resource: c.Resource, Method: c.Method, SizeBytes: c.SizeBytes,
			RecoverableBytes: c.RecoverableBytes}
		if manual {
			it.Risk = ReviewRisk(c)
			it.RecoverableBytes = c.file.recoverable
		}
		if c.file != nil {
			it.Scope, it.ScopeDev, it.ScopeIno, it.Rel = c.file.scopeRoot, c.file.scopeID.Dev, c.file.scopeID.Ino, c.file.rel
			it.Dev, it.Ino, it.MtimeNsec = c.file.expect.ID.Dev, c.file.expect.ID.Ino, c.file.expect.MtimeNsec
		} else if c.Method == MethodUnlink {
			continue // a file candidate without a verified reference is never planned
		}
		p.Items = append(p.Items, it)
	}
	return p
}

// PlanOptions controls ExecutePlan.
type PlanOptions struct {
	Trigger    string   // "remote"
	Categories []string // selected categories; every one must be allowed by the caller's allowlist
	// ShouldStop is checked before every item (cancellation).
	ShouldStop func() bool
	Progress   func(done, total int, o Outcome)
	RunID      string // optional; a fresh id is generated when empty

	// Items, when not empty, restricts the run to these candidate ids of the plan (advanced manual selection). Ids
	// that are not in the plan, or whose category is not selected, are skipped and reported; nothing else is touched.
	Items []string
	// AllowManual comes from the configuration (remote_cleanup.allow_manual_selection), never from the requester.
	AllowManual bool
	// ConfirmReview and ConfirmHighRisk are the requester's explicit confirmations for REVIEW_REQUIRED items
	// (RiskCaution and RiskHigh). Without them such items are skipped, even when selected.
	ConfirmReview   bool
	ConfirmHighRisk bool
}

// manualRefusal returns why a REVIEW_REQUIRED item may not be deleted in this run ("" when it may).
func manualRefusal(it *PlanItem, opt *PlanOptions, selected bool) string {
	switch {
	case !it.Manual():
		return ""
	case !selected:
		return "review item: deleted only when selected one by one"
	case !opt.AllowManual:
		return "manual selection is disabled on this server (remote_cleanup.allow_manual_selection)"
	case !opt.ConfirmReview:
		return "review item without the review confirmation"
	case it.Risk == RiskHigh && !opt.ConfirmHighRisk:
		return "high-risk item without the high-risk confirmation"
	}
	return ""
}

// ErrPlanCategory is returned when a selected category is not cleanable here.
var ErrPlanCategory = errors.New("category not cleanable")

// ExecutePlan deletes the plan's items of the selected categories. Each item is re-validated against the current
// configuration (category enabled, scope still configured and valid, path inside its scope, not protected) and then
// removed with the same descriptor-based checks as `tidywipe cleanup --safe`. Every deletion, skip and failure is
// written to the audit trail.
func ExecutePlan(ctx context.Context, s *Scanner, audit Auditor, lockPath string, plan *Plan, opt PlanOptions) (*RunResult, error) {
	cfg := s.Cfg
	if !cfg.Cleanup.Enabled {
		return nil, ErrCleanupDisabled
	}
	if len(opt.Categories) == 0 {
		return nil, fmt.Errorf("%w: no category selected", ErrPlanCategory)
	}
	for _, c := range opt.Categories {
		if c == "docker_logs" || !slices.Contains(config.CleanableCategories, c) || !cfg.CategoryEnabled(c) {
			return nil, fmt.Errorf("%w: %q", ErrPlanCategory, c)
		}
	}
	lock, err := safefs.TryLock(lockPath)
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Cleanup.MaxDurationSeconds)*time.Second)
	defer cancel()

	run := &RunResult{Type: "run", ID: opt.RunID, StartedAt: s.Now().UTC(), Mode: string(ModeSafe), Trigger: opt.Trigger,
		Categories: opt.Categories, User: currentUser()}
	if run.ID == "" {
		run.ID = newRunID()
	}
	if run.Trigger == "" {
		run.Trigger = "remote"
	}
	run.Host, _ = os.Hostname()

	var items []*PlanItem
	var unknown []string
	if len(opt.Items) > 0 {
		want := map[string]bool{}
		for _, id := range opt.Items {
			want[id] = true
		}
		for i := range plan.Items {
			if want[plan.Items[i].CandidateID] {
				items = append(items, &plan.Items[i])
				delete(want, plan.Items[i].CandidateID)
			}
		}
		for _, id := range opt.Items {
			if want[id] {
				unknown = append(unknown, id)
				delete(want, id)
			}
		}
	} else {
		for i := range plan.Items {
			if slices.Contains(opt.Categories, plan.Items[i].Category) && !plan.Items[i].Manual() {
				items = append(items, &plan.Items[i])
			}
		}
	}
	total := len(items) + len(unknown)
	fresh := safefs.ScanOpenFiles(s.ProcRoot, 2_000_000)
	deletions := 0
	done := 0
	record := func(it *PlanItem, action string, bytes int64, detail string) {
		o := Outcome{CandidateID: it.CandidateID, Category: it.Category, Resource: it.Resource, Action: action, Bytes: bytes, Detail: detail}
		switch action {
		case ActionDeleted, ActionCleaned:
			run.Deleted++
			run.ReclaimedBytes += bytes
		case ActionSkipped:
			run.Skipped++
		case ActionFailed:
			run.Failed++
		}
		if len(run.Outcomes) < maxRecordedOutcomes {
			run.Outcomes = append(run.Outcomes, o)
		}
		if action == ActionDeleted || action == ActionCleaned || action == ActionFailed {
			_ = audit.AppendHistory(ItemRecord{Type: "item", RunID: run.ID, At: s.Now().UTC(), Outcome: o})
		}
		done++
		if opt.Progress != nil {
			opt.Progress(done, total, o)
		}
	}

	for _, id := range unknown {
		record(&PlanItem{CandidateID: id}, ActionSkipped, 0, "refused: not part of this scan")
	}
	for _, it := range items {
		if !slices.Contains(opt.Categories, it.Category) {
			record(it, ActionSkipped, 0, "refused: category "+it.Category+" is not selected")
			continue
		}
		if why := manualRefusal(it, &opt, len(opt.Items) > 0); why != "" {
			record(it, ActionSkipped, 0, "refused: "+why)
			continue
		}
		if opt.ShouldStop != nil && opt.ShouldStop() {
			run.Aborted = "cancelled"
			break
		}
		if ctx.Err() != nil {
			run.Aborted = "time limit reached (cleanup.max_duration_seconds)"
			break
		}
		if deletions >= cfg.Cleanup.MaxDeletionsPerRun {
			run.Aborted = fmt.Sprintf("deletion limit reached (cleanup.max_deletions_per_run = %d)", cfg.Cleanup.MaxDeletionsPerRun)
			break
		}
		switch it.Category {
		case "journal":
			if it.Method == MethodNone {
				record(it, ActionSkipped, 0, "not cleanable")
				continue
			}
			n, err := s.vacuumJournal(ctx)
			if err != nil {
				record(it, ActionFailed, 0, err.Error())
			} else {
				record(it, ActionCleaned, n, it.Method)
			}
			deletions++
		case "package_cache":
			if PackageManagerRunning(s.ProcRoot) {
				record(it, ActionSkipped, 0, "a package manager started running")
				continue
			}
			c := Candidate{Resource: it.Resource, Method: it.Method}
			if !validPackageCache(s, &c) {
				record(it, ActionSkipped, 0, "refused: not a known package cache")
				continue
			}
			n, err := s.cleanPackageCache(ctx, &c)
			if err != nil {
				record(it, ActionFailed, 0, err.Error())
			} else {
				record(it, ActionCleaned, n, it.Method)
			}
			deletions++
		default:
			if reason := revalidateFile(cfg, it); reason != "" {
				record(it, ActionSkipped, 0, "refused: "+reason)
				continue
			}
			// An incomplete /proc index doesn't stop the run: safefs.Remove proves with a write lease, per file and
			// right before unlinking, that nobody has the file open. A file the index does see as open is skipped.
			id := safefs.FileID{Dev: it.Dev, Ino: it.Ino}
			if fresh.IsOpen(id) {
				record(it, ActionSkipped, 0, "file is open by a running process")
				continue
			}
			err := safefs.Remove(it.Scope, safefs.FileID{Dev: it.ScopeDev, Ino: it.ScopeIno}, it.Rel,
				safefs.Expect{ID: id, Size: it.SizeBytes, MtimeNsec: it.MtimeNsec})
			if err != nil {
				switch {
				case errors.Is(err, os.ErrPermission):
					record(it, ActionSkipped, 0, "permission denied (run as root)")
				case isSafetyRefusal(err):
					record(it, ActionSkipped, 0, "refused: "+err.Error())
				default:
					record(it, ActionFailed, 0, err.Error())
				}
				continue
			}
			deletions++
			record(it, ActionDeleted, it.RecoverableBytes, MethodUnlink)
		}
	}
	return finish(s, audit, run), nil
}

// revalidateFile checks a planned file against the configuration as it is now. Returns a reason when refused.
func revalidateFile(cfg *config.Config, it *PlanItem) string {
	if it.Method != MethodUnlink || it.Scope == "" || it.Rel == "" {
		return "not a file candidate"
	}
	if !slices.Contains(cfg.CategoryDirectories(it.Category), it.Scope) {
		return "scope " + it.Scope + " is no longer configured for " + it.Category
	}
	if err := config.ValidateScope(it.Scope); err != nil {
		return err.Error()
	}
	if filepath.Clean(it.Rel) != it.Rel || filepath.IsAbs(it.Rel) || it.Rel == ".." || strings.HasPrefix(it.Rel, "../") {
		return "unsafe relative path"
	}
	if filepath.Join(it.Scope, it.Rel) != it.Resource {
		return "path does not match its scope"
	}
	if p, bad := config.UnderProtected(it.Resource, cfg.Cleanup.ProtectedPaths); bad {
		return "inside protected location " + p
	}
	if ProtectedName(filepath.Base(it.Resource)) {
		return "name looks like a key, secret, database, backup or archive"
	}
	return ""
}

// validPackageCache accepts only the cache directories and methods the scanner itself would produce.
func validPackageCache(s *Scanner, c *Candidate) bool {
	switch c.Method {
	case MethodAptClean:
		return c.Resource == s.AptArchives
	case MethodDnfClean:
		return c.Resource == s.DnfCache
	case MethodYumClean:
		return c.Resource == s.YumCache
	}
	return false
}
