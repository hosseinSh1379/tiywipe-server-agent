// Package config loads and validates the agent configuration (YAML).
//
// The configuration never grants deletion on its own: cleanup still needs an explicit command (or the separately
// opted-in automatic policy), an enabled category, an approved scope and passing safety checks.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultPath is the system configuration file written by the installer.
const DefaultPath = "/etc/tidywipe-agent/config.yaml"

// DefaultStateDir is the service's state directory (history, metrics, local API identity).
const DefaultStateDir = "/var/lib/tidywipe-agent"

type Config struct {
	Agent    Agent    `yaml:"agent" json:"agent"`
	LocalAPI LocalAPI `yaml:"local_api" json:"local_api"`
	Disk     Disk     `yaml:"disk" json:"disk"`
	Memory   Memory   `yaml:"memory" json:"memory"`
	Services Services `yaml:"services" json:"services"`
	Cleanup  Cleanup  `yaml:"cleanup" json:"cleanup"`
	Analysis Analysis `yaml:"analysis" json:"analysis"`
	// RemoteCleanup allows scans and cleanups requested by a paired desktop through the local API. Off by default;
	// the server owner decides here which categories may ever be cleaned that way.
	RemoteCleanup RemoteCleanup `yaml:"remote_cleanup" json:"remote_cleanup"`

	// Keys of agent versions before 1.0 (which reported to a TidyWipe backend). Accepted so an upgraded server keeps
	// working, ignored, and listed by Deprecated(). 1.0 has no outbound connection of any kind.
	LegacyAPI       any `yaml:"api,omitempty" json:"-"`
	LegacyReporting any `yaml:"reporting,omitempty" json:"-"`

	// Path is where the configuration was loaded from ("" = built-in defaults).
	Path string `yaml:"-" json:"path"`
}

type Agent struct {
	Enabled                   bool   `yaml:"enabled" json:"enabled"`
	Name                      string `yaml:"name" json:"name"`
	MonitoringIntervalSeconds int    `yaml:"monitoring_interval_seconds" json:"monitoring_interval_seconds"`
	ScanIntervalHours         int    `yaml:"scan_interval_hours" json:"scan_interval_hours"`
	MetricHistorySize         int    `yaml:"metric_history_size" json:"metric_history_size"`
	LegacyRemotePolicy        *bool  `yaml:"accept_remote_policy,omitempty" json:"-"`
	StateDir                  string `yaml:"state_dir" json:"state_dir"`
	LogLevel                  string `yaml:"log_level" json:"log_level"`
}

// RemoteCleanup: requests from the local API carry only a job type, category names and a scan id. Paths, commands
// and scripts are never accepted; the privileged helper scans and deletes with the same rules as the local CLI.
type RemoteCleanup struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	AllowedCategories []string `yaml:"allowed_categories" json:"allowed_categories"`
	MaxScanAgeMinutes int      `yaml:"max_scan_age_minutes" json:"max_scan_age_minutes"`
	// AllowManualSelection lets a paired desktop also delete individual REVIEW_REQUIRED files of a stored scan that
	// its user selected one by one (advanced manual cleanup). Off by default. The desktop still sends only candidate
	// ids from that scan, never a path; each file is verified again like a SAFE_TO_CLEAN one, and the request needs
	// confirm_review (and confirm_high_risk for security records).
	AllowManualSelection bool `yaml:"allow_manual_selection" json:"allow_manual_selection"`
	// AllowLogRotation lets a paired desktop run "Safely rotate and clean logs": journald rotation and vacuum (needs
	// the journal category in allowed_categories), nginx log rotation with a reopen signal and compression of the
	// rotated file, and removal or compression of inactive PostgreSQL logging-collector files, all inside
	// cleanup.service_logs. Off by default. A request carries only the id of a preview the helper stored itself.
	AllowLogRotation bool `yaml:"allow_log_rotation" json:"allow_log_rotation"`
	LegacyPoll       *int `yaml:"poll_interval_seconds,omitempty" json:"-"`
}

// LocalAPI is the optional HTTPS API for the owner's TidyWipe desktop. Mutual TLS with pinned certificates; loopback
// only unless allow_non_loopback is set (the desktop reaches it through an SSH port forward). The agent never opens
// firewall ports.
type LocalAPI struct {
	Enabled          bool   `yaml:"enabled" json:"enabled"`
	Listen           string `yaml:"listen" json:"listen"`
	ClientsFile      string `yaml:"clients_file" json:"clients_file"`
	AllowNonLoopback bool   `yaml:"allow_non_loopback" json:"allow_non_loopback"`
}

type Disk struct {
	WarningPercent       int `yaml:"warning_percent" json:"warning_percent"`
	CriticalPercent      int `yaml:"critical_percent" json:"critical_percent"`
	InodeWarningPercent  int `yaml:"inode_warning_percent" json:"inode_warning_percent"`
	InodeCriticalPercent int `yaml:"inode_critical_percent" json:"inode_critical_percent"`
}

type Memory struct {
	WarningPercent  int `yaml:"warning_percent" json:"warning_percent"`
	CriticalPercent int `yaml:"critical_percent" json:"critical_percent"`
}

type Services struct {
	// Watch lists systemd units whose state is shown and reported (e.g. nginx, postgresql). Never restarted.
	Watch []string `yaml:"watch" json:"watch"`
}

type Cleanup struct {
	Enabled             bool     `yaml:"enabled" json:"enabled"`
	Automatic           bool     `yaml:"automatic" json:"automatic"`
	AutomaticCategories []string `yaml:"automatic_categories" json:"automatic_categories"`
	DryRunByDefault     bool     `yaml:"dry_run_by_default" json:"dry_run_by_default"`
	MaxDurationSeconds  int      `yaml:"max_duration_seconds" json:"max_duration_seconds"`
	MaxDeletionsPerRun  int      `yaml:"max_deletions_per_run" json:"max_deletions_per_run"`
	ProtectedPaths      []string `yaml:"protected_paths" json:"protected_paths"`

	Logs              DirCategory `yaml:"logs" json:"logs"`
	TemporaryFiles    DirCategory `yaml:"temporary_files" json:"temporary_files"`
	Journal           Journal     `yaml:"journal" json:"journal"`
	PackageCache      Toggle      `yaml:"package_cache" json:"package_cache"`
	Diagnostics       DirCategory `yaml:"diagnostics" json:"diagnostics"`
	ApplicationCaches DirCategory `yaml:"application_caches" json:"application_caches"`
	DockerLogs        DockerLogs  `yaml:"docker_logs" json:"docker_logs"`
	ServiceLogs       ServiceLogs `yaml:"service_logs" json:"service_logs"`
}

// ServiceLogs: logs that a running service keeps open. They are never deleted or truncated while open; they are
// rotated with the service's own mechanism (remote_cleanup.allow_log_rotation). The directories are approved scopes
// like the logs category's: a log outside them is reported and left alone.
type ServiceLogs struct {
	Enabled               bool     `yaml:"enabled" json:"enabled"`
	NginxDirectories      []string `yaml:"nginx_directories" json:"nginx_directories"`
	PostgresqlDirectories []string `yaml:"postgresql_directories" json:"postgresql_directories"`
	// RetentionDays: inactive PostgreSQL logs at least this old may be deleted; younger ones only compressed.
	RetentionDays int `yaml:"retention_days" json:"retention_days"`
	// MinRotateMB: an active nginx log is rotated only from this size.
	MinRotateMB int `yaml:"min_rotate_mb" json:"min_rotate_mb"`
}

// DirCategory is a file-based category limited to explicit directories (its approved scopes).
type DirCategory struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	Directories    []string `yaml:"directories" json:"directories"`
	RetentionDays  int      `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
	MinimumAgeDays int      `yaml:"minimum_age_days,omitempty" json:"minimum_age_days,omitempty"`
}

// AgeDays is the minimum age of a candidate: retention_days for logs/diagnostics, minimum_age_days otherwise.
func (d DirCategory) AgeDays() int {
	if d.RetentionDays > 0 {
		return d.RetentionDays
	}
	return d.MinimumAgeDays
}

type Journal struct {
	Enabled       bool `yaml:"enabled" json:"enabled"`
	RetentionDays int  `yaml:"retention_days" json:"retention_days"`
	MaxSizeMB     int  `yaml:"max_size_mb" json:"max_size_mb"`
}

type Toggle struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

type DockerLogs struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	Root       string `yaml:"root" json:"root"`
	WarnSizeMB int    `yaml:"warn_size_mb" json:"warn_size_mb"`
}

type Analysis struct {
	MaxScanEntries  int      `yaml:"max_scan_entries" json:"max_scan_entries"`
	MaxDepth        int      `yaml:"max_depth" json:"max_depth"`
	LargeFileMB     int      `yaml:"large_file_mb" json:"large_file_mb"`
	LargeFileScopes []string `yaml:"large_file_scopes" json:"large_file_scopes"`
}

// Defaults returns the built-in configuration: monitoring on, reporting on once connected, every cleanup category in
// discovery mode, automatic cleanup off, temporary-file and application-cache scopes empty (nothing approved).
func Defaults() *Config {
	return &Config{
		Agent: Agent{Enabled: true, MonitoringIntervalSeconds: 60, ScanIntervalHours: 24, MetricHistorySize: 1440,
			LogLevel: "info"},
		LocalAPI: LocalAPI{Enabled: false, Listen: "127.0.0.1:7443", ClientsFile: "/etc/tidywipe-agent/api-clients.json"},
		Disk:     Disk{WarningPercent: 80, CriticalPercent: 90, InodeWarningPercent: 80, InodeCriticalPercent: 90},
		Memory:   Memory{WarningPercent: 90, CriticalPercent: 97},
		Cleanup: Cleanup{
			Enabled: true, DryRunByDefault: true, MaxDurationSeconds: 600, MaxDeletionsPerRun: 5000,
			Logs:              DirCategory{Enabled: true, Directories: []string{"/var/log"}, RetentionDays: 30},
			TemporaryFiles:    DirCategory{Enabled: true, Directories: []string{}, MinimumAgeDays: 7},
			Journal:           Journal{Enabled: true, RetentionDays: 30, MaxSizeMB: 500},
			PackageCache:      Toggle{Enabled: true},
			Diagnostics:       DirCategory{Enabled: true, Directories: []string{"/var/crash", "/var/lib/systemd/coredump"}, RetentionDays: 30},
			ApplicationCaches: DirCategory{Enabled: false, Directories: []string{}, MinimumAgeDays: 14},
			DockerLogs:        DockerLogs{Enabled: true, Root: "/var/lib/docker/containers", WarnSizeMB: 100},
			ServiceLogs: ServiceLogs{Enabled: true, NginxDirectories: []string{"/var/log/nginx"},
				PostgresqlDirectories: []string{"/var/lib/pgsql/data/log"}, RetentionDays: 30, MinRotateMB: 50},
		},
		Analysis:      Analysis{MaxScanEntries: 200000, MaxDepth: 8, LargeFileMB: 500, LargeFileScopes: []string{"/var/log", "/tmp", "/var/tmp"}},
		RemoteCleanup: RemoteCleanup{Enabled: false, AllowedCategories: []string{}, MaxScanAgeMinutes: 30},
	}
}

// ErrNotFound is returned by Load when an explicitly requested file doesn't exist.
var ErrNotFound = errors.New("configuration file not found")

// Resolve picks the configuration file: an explicit path, then $TIDYWIPE_CONFIG, then DefaultPath if it exists.
// "" means built-in defaults.
func Resolve(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if p := os.Getenv("TIDYWIPE_CONFIG"); p != "" {
		return p
	}
	if _, err := os.Stat(DefaultPath); err == nil {
		return DefaultPath
	}
	return ""
}

// Load reads and validates a configuration. An empty path returns the defaults. Unknown keys are errors, so a typo
// can't silently leave a safety setting at an unexpected value.
func Load(path string) (*Config, error) {
	c := Defaults()
	if path == "" {
		return c, c.Validate()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	c, err = Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	return c, c.Validate()
}

// Parse decodes a configuration file's contents over the defaults, without validating it. Unknown keys are errors.
func Parse(data []byte) (*Config, error) {
	c := Defaults()
	if len(data) > 1<<20 {
		return nil, errors.New("configuration file is larger than 1 MiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) { // an empty file means "all defaults"
		return nil, err
	}
	return c, nil
}

// ValidationError lists every problem found, not just the first.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid configuration:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// Categories that can ever be deleted from. Docker logs are analysis-only and can't be enabled for deletion.
var CleanableCategories = []string{"logs", "temporary_files", "journal", "package_cache", "diagnostics", "application_caches"}

// forbiddenScopes may never be a cleanup scope themselves (too broad), and nothing below the protected prefixes may be.
var forbiddenScopes = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true, "/home": true, "/lib": true, "/lib32": true,
	"/lib64": true, "/media": true, "/mnt": true, "/opt": true, "/proc": true, "/root": true, "/run": true, "/sbin": true,
	"/srv": true, "/sys": true, "/usr": true, "/var": true, "/var/lib": true, "/var/cache": true, "/var/www": true,
	"/var/backups": true, "/var/spool": true, "/var/mail": true, "/snap": true,
}

// ProtectedPrefixes are never valid scopes (or inside one). Cleanup also refuses any candidate below them.
var ProtectedPrefixes = []string{
	"/boot", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/usr", "/etc", "/proc", "/sys", "/dev", "/run",
	"/root", "/home", "/srv", "/opt", "/media", "/mnt", "/snap",
	"/var/backups", "/var/www", "/var/mail", "/var/spool", "/var/lib/postgresql", "/var/lib/mysql",
	"/var/lib/mongodb", "/var/lib/redis", "/var/lib/docker/volumes", "/var/lib/docker/overlay2", "/var/lib/containerd",
	"/var/lib/tidywipe", "/var/lib/tidywipe-agent", "/var/log/audit",
}

func (c *Config) Validate() error {
	var p []string
	add := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	rng := func(name string, v, lo, hi int) {
		if v < lo || v > hi {
			add("%s must be between %d and %d (is %d)", name, lo, hi, v)
		}
	}
	rng("agent.monitoring_interval_seconds", c.Agent.MonitoringIntervalSeconds, 10, 3600)
	rng("agent.scan_interval_hours", c.Agent.ScanIntervalHours, 1, 168)
	rng("agent.metric_history_size", c.Agent.MetricHistorySize, 60, 20160)
	switch c.Agent.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		add("agent.log_level must be debug, info, warn or error")
	}
	if c.Agent.StateDir != "" && !filepath.IsAbs(c.Agent.StateDir) {
		add("agent.state_dir must be an absolute path")
	}
	if len(c.Agent.Name) > 100 {
		add("agent.name is longer than 100 characters")
	}
	if err := ValidateListen(c.LocalAPI.Listen, c.LocalAPI.AllowNonLoopback); err != nil {
		add("local_api.listen: %v", err)
	}
	if f := c.LocalAPI.ClientsFile; !filepath.IsAbs(f) || filepath.Clean(f) != f {
		add("local_api.clients_file must be a clean absolute path")
	}
	pct := func(prefix string, warn, crit int) {
		rng(prefix+"warning_percent", warn, 1, 99)
		rng(prefix+"critical_percent", crit, 2, 100)
		if warn >= crit {
			add("%swarning_percent must be lower than %scritical_percent", prefix, prefix)
		}
	}
	pct("disk.", c.Disk.WarningPercent, c.Disk.CriticalPercent)
	pct("disk.inode_", c.Disk.InodeWarningPercent, c.Disk.InodeCriticalPercent)
	pct("memory.", c.Memory.WarningPercent, c.Memory.CriticalPercent)
	for _, s := range c.Services.Watch {
		if !ValidUnitName(s) {
			add("services.watch: %q is not a valid systemd unit name", s)
		}
	}
	if len(c.Services.Watch) > 50 {
		add("services.watch lists more than 50 units")
	}

	cl := &c.Cleanup
	rng("cleanup.max_duration_seconds", cl.MaxDurationSeconds, 10, 7200)
	rng("cleanup.max_deletions_per_run", cl.MaxDeletionsPerRun, 1, 100000)
	for _, path := range cl.ProtectedPaths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			add("cleanup.protected_paths: %q must be a clean absolute path", path)
		}
	}
	scopes := func(name string, d DirCategory, minAge, maxAge int) {
		for _, dir := range d.Directories {
			if err := ValidateScope(dir); err != nil {
				add("cleanup.%s.directories: %v", name, err)
			}
		}
		if len(d.Directories) > 20 {
			add("cleanup.%s.directories lists more than 20 directories", name)
		}
		rng("cleanup."+name+" age (days)", d.AgeDays(), minAge, maxAge)
	}
	scopes("logs", cl.Logs, 1, 3650)
	scopes("temporary_files", cl.TemporaryFiles, 1, 3650)
	scopes("diagnostics", cl.Diagnostics, 1, 3650)
	scopes("application_caches", cl.ApplicationCaches, 1, 3650)
	rng("cleanup.journal.retention_days", cl.Journal.RetentionDays, 1, 3650)
	rng("cleanup.journal.max_size_mb", cl.Journal.MaxSizeMB, 16, 1<<20)
	if cl.DockerLogs.Root != "" && (!filepath.IsAbs(cl.DockerLogs.Root) || filepath.Clean(cl.DockerLogs.Root) != cl.DockerLogs.Root) {
		add("cleanup.docker_logs.root must be a clean absolute path")
	}
	rng("cleanup.docker_logs.warn_size_mb", cl.DockerLogs.WarnSizeMB, 1, 1<<20)
	for name, dirs := range map[string][]string{"nginx_directories": cl.ServiceLogs.NginxDirectories, "postgresql_directories": cl.ServiceLogs.PostgresqlDirectories} {
		for _, dir := range dirs {
			if err := ValidateScope(dir); err != nil {
				add("cleanup.service_logs.%s: %v", name, err)
			}
		}
		if len(dirs) > 20 {
			add("cleanup.service_logs.%s lists more than 20 directories", name)
		}
	}
	rng("cleanup.service_logs.retention_days", cl.ServiceLogs.RetentionDays, 1, 3650)
	rng("cleanup.service_logs.min_rotate_mb", cl.ServiceLogs.MinRotateMB, 1, 1<<20)
	if c.RemoteCleanup.AllowLogRotation && !cl.ServiceLogs.Enabled && !slices.Contains(c.RemoteCleanup.AllowedCategories, "journal") {
		add("remote_cleanup.allow_log_rotation is true but cleanup.service_logs is disabled and journal isn't in remote_cleanup.allowed_categories")
	}
	for _, cat := range cl.AutomaticCategories {
		if !contains(CleanableCategories, cat) {
			add("cleanup.automatic_categories: %q is not a cleanable category (%s)", cat, strings.Join(CleanableCategories, ", "))
		} else if !c.CategoryEnabled(cat) {
			add("cleanup.automatic_categories: %q is listed but the category is disabled", cat)
		}
	}
	rc := c.RemoteCleanup
	rng("remote_cleanup.max_scan_age_minutes", rc.MaxScanAgeMinutes, 5, 120)
	for _, cat := range rc.AllowedCategories {
		if !slices.Contains(CleanableCategories, cat) {
			add("remote_cleanup.allowed_categories: %q is not a cleanable category (%s)", cat, strings.Join(CleanableCategories, ", "))
		} else if !c.CategoryEnabled(cat) {
			add("remote_cleanup.allowed_categories: %q is listed but the category is disabled", cat)
		}
	}
	// enabled with an empty allowed_categories is scan-only mode: remote scans and previews, never a remote deletion.
	if cl.Automatic && len(cl.AutomaticCategories) == 0 {
		add("cleanup.automatic is true but cleanup.automatic_categories is empty (list the categories explicitly)")
	}

	rng("analysis.max_scan_entries", c.Analysis.MaxScanEntries, 1000, 5000000)
	rng("analysis.max_depth", c.Analysis.MaxDepth, 1, 32)
	rng("analysis.large_file_mb", c.Analysis.LargeFileMB, 1, 1<<20)
	for _, dir := range c.Analysis.LargeFileScopes {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
			add("analysis.large_file_scopes: %q must be a clean absolute path other than /", dir)
		}
	}
	if len(p) > 0 {
		sort.Strings(p)
		return &ValidationError{Problems: p}
	}
	return nil
}

// CategoryEnabled reports whether a cleanable category is enabled in the configuration.
func (c *Config) CategoryEnabled(cat string) bool {
	switch cat {
	case "logs":
		return c.Cleanup.Logs.Enabled
	case "temporary_files":
		return c.Cleanup.TemporaryFiles.Enabled
	case "journal":
		return c.Cleanup.Journal.Enabled
	case "package_cache":
		return c.Cleanup.PackageCache.Enabled
	case "diagnostics":
		return c.Cleanup.Diagnostics.Enabled
	case "application_caches":
		return c.Cleanup.ApplicationCaches.Enabled
	case "docker_logs":
		return c.Cleanup.DockerLogs.Enabled
	}
	return false
}

// ValidateScope checks that a directory may be an approved cleanup scope: absolute, already clean (no "..", no
// trailing slash, no glob characters), not a broad system directory and not inside a protected location.
func ValidateScope(dir string) error {
	switch {
	case dir == "":
		return errors.New("empty directory")
	case !filepath.IsAbs(dir):
		return fmt.Errorf("%q is not an absolute path", dir)
	case filepath.Clean(dir) != dir:
		return fmt.Errorf("%q is not a clean path (no '..', '.', double or trailing slashes)", dir)
	case strings.ContainsAny(dir, "*?[]{}\n\x00"):
		return fmt.Errorf("%q contains glob or control characters; list directories explicitly", dir)
	case forbiddenScopes[dir]:
		return fmt.Errorf("%q is too broad to be a cleanup scope", dir)
	}
	if prefix, ok := UnderProtected(dir, nil); ok {
		return fmt.Errorf("%q is inside the protected location %s", dir, prefix)
	}
	return nil
}

// UnderProtected reports whether path equals or is below a protected prefix (built-in or extra).
func UnderProtected(path string, extra []string) (string, bool) {
	for _, list := range [][]string{ProtectedPrefixes, extra} {
		for _, prefix := range list {
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return prefix, true
			}
		}
	}
	return "", false
}

// ValidateListen accepts "IP:port" with a literal IP. Non-loopback addresses need allow_non_loopback (and are then
// only as reachable as the server's own firewall allows; the agent never changes firewall rules).
func ValidateListen(addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%q must be IP:port", addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%q is not a literal IP address (host names are not accepted)", host)
	}
	if !ip.IsLoopback() && !allowNonLoopback {
		return fmt.Errorf("%s is not a loopback address; use 127.0.0.1 with an SSH port forward, or set allow_non_loopback: true deliberately", host)
	}
	return nil
}

// Deprecated lists keys from agent versions before 1.0 that are present in the file and ignored.
func (c *Config) Deprecated() []string {
	var d []string
	if c.LegacyAPI != nil {
		d = append(d, "api")
	}
	if c.LegacyReporting != nil {
		d = append(d, "reporting")
	}
	if c.Agent.LegacyRemotePolicy != nil {
		d = append(d, "agent.accept_remote_policy")
	}
	if c.RemoteCleanup.LegacyPoll != nil {
		d = append(d, "remote_cleanup.poll_interval_seconds")
	}
	return d
}

// ValidUnitName accepts systemd unit names without shell or path characters.
func ValidUnitName(s string) bool {
	if s == "" || len(s) > 128 || strings.HasPrefix(s, "-") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.@:\\", r)) {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// CategoryDirectories returns the configured scope directories of a directory-based category (nil for others).
func (c *Config) CategoryDirectories(cat string) []string {
	switch cat {
	case "logs":
		return c.Cleanup.Logs.Directories
	case "temporary_files":
		return c.Cleanup.TemporaryFiles.Directories
	case "diagnostics":
		return c.Cleanup.Diagnostics.Directories
	case "application_caches":
		return c.Cleanup.ApplicationCaches.Directories
	}
	return nil
}
