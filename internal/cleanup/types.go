// Package cleanup discovers cleanup candidates, classifies them and executes only what is provably safe.
//
// Scanning never deletes. Execution needs: cleanup enabled, the category enabled (and selected), the candidate inside
// an approved scope and classified SAFE_TO_CLEAN, fresh safety checks at deletion time, and an explicit trigger
// (a command, or the opted-in automatic policy restricted to cleanup.automatic_categories).
package cleanup

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
)

type Classification string

const (
	Safe      Classification = "SAFE_TO_CLEAN"
	Review    Classification = "REVIEW_REQUIRED"
	Protected Classification = "PROTECTED"
	InUse     Classification = "IN_USE"
	Unknown   Classification = "UNKNOWN"
)

// Classifications in display order.
var Classifications = []Classification{Safe, Review, InUse, Protected, Unknown}

// Protection flags explain why a candidate is not (or not automatically) cleanable.
const (
	FlagSymlink        = "symlink"
	FlagHardLink       = "hard_link"
	FlagOpen           = "open_by_process"
	FlagOpenUnverified = "open_check_incomplete"
	FlagProtectedPath  = "protected_path"
	FlagProtectedName  = "protected_name"
	FlagMountBoundary  = "mount_boundary"
	FlagActiveLog      = "active_log"
	FlagSecurityLog    = "security_record"
	FlagNeedsRoot      = "needs_root"
	FlagRecent         = "within_retention"
	FlagManaged        = "managed_by_tool"
	FlagPackageManager = "package_manager_running"
	FlagNotRegular     = "not_regular_file"
)

// Methods.
const (
	MethodUnlink        = "unlink"
	MethodJournalVacuum = "journalctl --vacuum"
	MethodAptClean      = "apt-get clean"
	MethodDnfClean      = "dnf clean packages"
	MethodYumClean      = "yum clean packages"
	MethodNone          = "none (review only)"
)

type Candidate struct {
	ID               string         `json:"id"`
	Category         string         `json:"category"`
	Resource         string         `json:"resource"`
	Scope            string         `json:"scope,omitempty"`
	SizeBytes        int64          `json:"size_bytes"`
	ModifiedAt       *time.Time     `json:"modified_at,omitempty"`
	AgeDays          int            `json:"age_days"`
	Classification   Classification `json:"classification"`
	Reason           string         `json:"reason"`
	Method           string         `json:"method"`
	RecoverableBytes int64          `json:"recoverable_bytes"`
	Protection       []string       `json:"protection,omitempty"`

	// For file candidates: what the file looked like when scanned (verified again before deletion).
	file *fileRef
}

type fileRef struct {
	scopeRoot   string
	scopeID     safefs.FileID
	rel         string
	expect      safefs.Expect
	recoverable int64 // allocated bytes, what deleting this file would free
}

// Risk of a planned item, for the advanced manual selection of a paired desktop.
const (
	RiskSafe    = "safe"    // SAFE_TO_CLEAN
	RiskCaution = "caution" // REVIEW_REQUIRED, for example a file still inside its retention period
	RiskHigh    = "high"    // REVIEW_REQUIRED security record (authentication or audit log)
)

// ReviewRisk is the risk of a REVIEW_REQUIRED file candidate that may be selected by hand.
func ReviewRisk(c *Candidate) string {
	if c.HasFlag(FlagSecurityLog) {
		return RiskHigh
	}
	return RiskCaution
}

func (c *Candidate) flag(f string) {
	for _, x := range c.Protection {
		if x == f {
			return
		}
	}
	c.Protection = append(c.Protection, f)
}

// HasFlag reports whether the candidate carries a protection flag.
func (c *Candidate) HasFlag(f string) bool {
	for _, x := range c.Protection {
		if x == f {
			return true
		}
	}
	return false
}

func candidateID(category, resource string) string {
	h := sha256.Sum256([]byte(category + "\x00" + resource))
	return hex.EncodeToString(h[:6])
}

// CategorySummary aggregates candidates per category.
type CategorySummary struct {
	Category         string                 `json:"category"`
	Enabled          bool                   `json:"enabled"`
	Candidates       int                    `json:"candidates"`
	SizeBytes        int64                  `json:"size_bytes"`
	RecoverableBytes int64                  `json:"recoverable_bytes"`
	ByClass          map[Classification]int `json:"by_classification"`
}

type ScanResult struct {
	StartedAt         time.Time              `json:"started_at"`
	FinishedAt        time.Time              `json:"finished_at"`
	Candidates        []Candidate            `json:"candidates"`
	Categories        []CategorySummary      `json:"categories"`
	Totals            map[Classification]int `json:"totals"`
	RecoverableBytes  int64                  `json:"recoverable_bytes"` // SAFE_TO_CLEAN only
	ReviewBytes       int64                  `json:"review_bytes"`
	Warnings          []string               `json:"warnings,omitempty"`
	OpenIndexComplete bool                   `json:"open_file_check_complete"`
	Truncated         bool                   `json:"truncated,omitempty"`
	Omitted           int                    `json:"omitted_candidates,omitempty"` // counted in the totals but not listed
	Root              bool                   `json:"running_as_root"`
}

// Outcome of one candidate during execution.
type Outcome struct {
	CandidateID string `json:"candidate_id"`
	Category    string `json:"category"`
	Resource    string `json:"resource"`
	Action      string `json:"action"` // deleted, would_delete, vacuumed, cleaned, skipped, failed
	Bytes       int64  `json:"bytes"`
	Detail      string `json:"detail,omitempty"`
}

const (
	ActionDeleted     = "deleted"
	ActionWouldDelete = "would_delete"
	ActionCleaned     = "cleaned"
	ActionSkipped     = "skipped"
	ActionFailed      = "failed"
)

// RunResult is one cleanup run (also the history record with type "run").
type RunResult struct {
	Type              string    `json:"type"` // "run"
	ID                string    `json:"id"`
	StartedAt         time.Time `json:"started_at"`
	FinishedAt        time.Time `json:"finished_at"`
	Mode              string    `json:"mode"`    // dry-run, safe, interactive
	Trigger           string    `json:"trigger"` // manual, automatic
	Categories        []string  `json:"categories"`
	Outcomes          []Outcome `json:"outcomes"`
	ReclaimedBytes    int64     `json:"reclaimed_bytes"`
	WouldReclaimBytes int64     `json:"would_reclaim_bytes"`
	Deleted           int       `json:"deleted"`
	Skipped           int       `json:"skipped"`
	Failed            int       `json:"failed"`
	Aborted           string    `json:"aborted,omitempty"`
	User              string    `json:"user"`
	Host              string    `json:"host"`
}

// ItemRecord is the per-file audit line (history type "item").
type ItemRecord struct {
	Type  string    `json:"type"` // "item"
	RunID string    `json:"run_id"`
	At    time.Time `json:"at"`
	Outcome
}
