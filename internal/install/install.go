// Package install writes the agent's files and systemd units. With Root other than "/" it only writes files below
// that directory (used by tests and packaging) and never touches users, systemd or the running system.
package install

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/helper"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/sysexec"
)

//go:embed config.example.yaml
var ConfigTemplate string

const (
	BinPath          = "/usr/local/bin/tidywipe"
	ConfigDir        = "/etc/tidywipe-agent"
	UnitDir          = "/etc/systemd/system"
	ServiceName      = "tidywipe-agent.service"
	CleanupService   = "tidywipe-cleanup.service"
	CleanupTimer     = "tidywipe-cleanup.timer"
	ServiceUser      = "tidywipe-agent"
	HelperService    = "tidywipe-helper.service"
	HelperPath       = "tidywipe-helper.path"
	defaultCleanupAt = "daily"
)

type Options struct {
	Root              string // "/" for a real installation
	EnableAutoCleanup bool   // install the root cleanup timer (still needs cleanup.automatic in the configuration)
	// EnableRemoteCleanup installs the privileged helper for scans and cleanups requested through the local API (still needs
	// remote_cleanup.enabled and remote_cleanup.allowed_categories in the configuration).
	EnableRemoteCleanup bool
	// EnableLocalAPI writes the default configuration with local_api.enabled: true (loopback only, mutual TLS; a
	// desktop still has to be paired by root). An existing configuration is never changed.
	EnableLocalAPI bool
	// EnableLocalAPIInConfig sets local_api.enabled: true in an EXISTING configuration (update, repair), changing only
	// that value; the previous file is kept next to it. Without a configuration it behaves like EnableLocalAPI.
	EnableLocalAPIInConfig bool
	DryRun                 bool // only report what would be done
	Groups                 []string
	Exe                    string // binary to install (default: the running executable)
	// Run executes system commands (useradd, systemctl). Replaceable in tests; only used when Root is "/".
	Run func(name string, args ...string) error
}

func (o *Options) path(p string) string { return filepath.Join(o.Root, p) }

func (o *Options) real() bool { return o.Root == "/" || o.Root == "" }

// Plan describes the installation steps (also printed for --dry-run).
type Plan struct{ Steps []string }

func (p *Plan) add(format string, a ...any) { p.Steps = append(p.Steps, fmt.Sprintf(format, a...)) }

// ServiceUnit is the unprivileged monitoring service. The agent makes no outbound connections; systemd enforces that
// with IPAddressDeny=any / IPAddressAllow=localhost, so the only possible traffic is the local API on loopback (reached
// through an SSH port forward). With local_api.allow_non_loopback the address filter is left out — firewalling that
// interface is then the owner's decision; the agent never changes firewall rules.
func ServiceUnit(groups []string, allowNonLoopback bool) string {
	sg := ""
	if len(groups) > 0 {
		sg = "SupplementaryGroups=" + strings.Join(groups, " ") + "\n"
	}
	ipFilter := "# Loopback only: no outbound connections, and the local API is reachable only through an SSH port forward.\n" +
		"IPAddressDeny=any\nIPAddressAllow=localhost\n"
	if allowNonLoopback {
		ipFilter = "# local_api.allow_non_loopback is set: no IP address filter (firewall that interface yourself).\n"
	}
	return `[Unit]
Description=TidyWipe server agent (local monitoring and optional local API; no outbound connections, no deletion)
After=network.target

[Service]
Type=simple
User=` + ServiceUser + `
Group=` + ServiceUser + `
` + sg + `ExecStart=` + BinPath + ` agent run --config ` + ConfigDir + `/config.yaml
Restart=on-failure
RestartSec=30
StateDirectory=tidywipe-agent
StateDirectoryMode=0700

# Hardening: the service only reads system information and writes its own state directory.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
# The helper's request spool (only if the remote cleanup helper is installed; the directory's mode 0730
# root:tidywipe-agent lets the agent create requests but not read or replace anything there).
ReadWritePaths=/var/lib/tidywipe-agent -/var/lib/tidywipe-helper/requests
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
` + ipFilter + `
# Resource limits.
MemoryMax=128M
CPUQuota=20%
TasksMax=32
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=multi-user.target
`
}

// CleanupUnits are the optional root cleanup service and timer. The service can only write the approved scopes
// (ReadWritePaths) and has no network access; the cleanup command itself still requires cleanup.automatic and
// cleanup.automatic_categories in the configuration.
func CleanupUnits(cfg *config.Config) (service, timer string) {
	paths := writablePaths(cfg, cfg.Cleanup.AutomaticCategories, "/var/lib/tidywipe-agent")
	service = `[Unit]
Description=TidyWipe automatic safe cleanup (only categories listed in cleanup.automatic_categories)
ConditionPathExists=` + ConfigDir + `/config.yaml

[Service]
Type=oneshot
ExecStart=` + BinPath + ` cleanup --automatic --config ` + ConfigDir + `/config.yaml
TimeoutStartSec=` + strconv.Itoa(cfg.Cleanup.MaxDurationSeconds+120) + `
Nice=19
IOSchedulingClass=idle
CPUQuota=25%
MemoryMax=256M

# Hardening: the only writable locations are the approved cleanup scopes and the agent's state directory.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=` + strings.Join(paths, " ") + `
PrivateNetwork=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_LEASE
`
	timer = `[Unit]
Description=Daily TidyWipe automatic safe cleanup

[Timer]
OnCalendar=` + defaultCleanupAt + `
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
`
	return service, timer
}

// writablePaths lists the directories a root unit may write for the given categories ("-": ignored if missing).
func writablePaths(cfg *config.Config, cats []string, fixed ...string) []string {
	paths := slices.Clone(fixed)
	add := func(dirs ...string) {
		for _, d := range dirs {
			paths = append(paths, "-"+d) // "-": ignore paths that don't exist
		}
	}
	for _, cat := range cats {
		switch cat {
		case "logs":
			add(cfg.Cleanup.Logs.Directories...)
		case "temporary_files":
			add(cfg.Cleanup.TemporaryFiles.Directories...)
		case "diagnostics":
			add(cfg.Cleanup.Diagnostics.Directories...)
		case "application_caches":
			add(cfg.Cleanup.ApplicationCaches.Directories...)
		case "journal":
			add("/var/log/journal", "/run/log/journal")
		case "package_cache":
			add("/var/cache/apt", "/var/lib/apt/lists", "/var/cache/dnf", "/var/cache/yum", "/var/lib/dnf")
		}
	}
	return paths
}

// HelperUnits are the privileged remote-cleanup helper: a path unit that starts the oneshot service when the agent
// queues a request. The service accepts only the predefined operations of `tidywipe helper run` (scan, cleanup of
// allowlisted categories); it has no network access and can write only the scopes of
// remote_cleanup.allowed_categories, its own directory and the agent's state directory. In scan-only mode (no
// allowed categories) no scope is writable, so the kernel refuses any deletion, and CAP_FOWNER (needed only to
// delete other users' files) is dropped. CAP_LEASE stays: the scan uses a lease to see whether a file is open.
func HelperUnits(cfg *config.Config) (service, path string) {
	paths := writablePaths(cfg, cfg.RemoteCleanup.AllowedCategories, "/var/lib/tidywipe-agent", helper.DefaultBase)
	if cfg.RemoteCleanup.AllowLogRotation && cfg.Cleanup.ServiceLogs.Enabled {
		// "Safely rotate and clean logs": renaming and compressing inside the approved service log directories only.
		// No capability is added: nginx's master runs as root like the helper, and PostgreSQL is never signalled.
		for _, d := range append(slices.Clone(cfg.Cleanup.ServiceLogs.NginxDirectories), cfg.Cleanup.ServiceLogs.PostgresqlDirectories...) {
			if !slices.Contains(paths, "-"+d) {
				paths = append(paths, "-"+d)
			}
		}
	}
	caps := "CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_LEASE"
	if len(cfg.RemoteCleanup.AllowedCategories) == 0 {
		caps = "CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_LEASE"
	}
	service = `[Unit]
Description=TidyWipe cleanup helper (predefined scan and cleanup operations requested through the local API)
ConditionPathExists=` + ConfigDir + `/config.yaml
# One start per request: systemd's default (5 starts in 10 s) is hit by a desktop that scans and cleans in quick
# succession, after which queued requests were never picked up. Still bounded, so a helper that keeps failing stops.
StartLimitIntervalSec=60
StartLimitBurst=60

[Service]
Type=oneshot
ExecStart=` + BinPath + ` helper run --config ` + ConfigDir + `/config.yaml
TimeoutStartSec=` + strconv.Itoa(cfg.Cleanup.MaxDurationSeconds+600) + `
Nice=19
IOSchedulingClass=idle
CPUQuota=25%
MemoryMax=256M

# Hardening: no network, and the only writable locations are the approved scopes, the helper's directory and the
# agent's state directory (audit history).
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=` + strings.Join(paths, " ") + `
PrivateNetwork=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=` + caps + `
`
	path = `[Unit]
Description=Start the TidyWipe remote cleanup helper when the agent queues a request

[Path]
DirectoryNotEmpty=` + helper.DefaultBase + `/requests
Unit=` + HelperService + `

[Install]
WantedBy=paths.target
`
	return service, path
}

// HelperSandboxCurrent reports whether the installed helper unit at root+UnitDir is the one this configuration
// produces. The helper refuses to run when it isn't: its writable scopes would not match remote_cleanup (deletions
// would fail with "read-only file system", or a removed category would stay writable).
func HelperSandboxCurrent(root string, cfg *config.Config) (bool, error) {
	if root == "" {
		root = "/"
	}
	got, err := os.ReadFile(filepath.Join(root, UnitDir, HelperService))
	if err != nil {
		return false, err
	}
	want, _ := HelperUnits(cfg)
	return string(got) == want, nil
}

// localAPIDisabledLine is the one line of the default configuration that --enable-local-api changes.
const localAPIDisabledLine = "local_api:                          # optional HTTPS API for your TidyWipe desktop (no outbound connections, ever)\n  enabled: false "

// withLocalAPIEnabled returns the default configuration with local_api.enabled: true. It refuses a template that
// doesn't contain the expected line exactly once, so a changed template can never be edited in the wrong place.
func withLocalAPIEnabled(template string) (string, error) {
	if strings.Count(template, localAPIDisabledLine) != 1 {
		return "", errors.New("internal error: the default configuration has no unique local_api.enabled line")
	}
	return strings.Replace(template, localAPIDisabledLine, strings.Replace(localAPIDisabledLine, "enabled: false", "enabled: true ", 1), 1), nil
}

// Install performs (or with DryRun, plans) the installation.
func Install(o Options) (*Plan, error) {
	if o.Root == "" {
		o.Root = "/"
	}
	if o.real() && os.Geteuid() != 0 && !o.DryRun {
		return nil, errors.New("installing the agent needs root (sudo tidywipe agent install)")
	}
	if o.Run == nil {
		o.Run = run
	}
	p := &Plan{}
	// An installed helper is always rewritten, even without --enable-remote-cleanup: its sandbox (the writable
	// scopes) is derived from the configuration, and a reinstall or update is how a changed remote_cleanup section is
	// applied. Without this, a repair kept a sandbox generated for an older configuration.
	if !o.EnableRemoteCleanup {
		if _, err := os.Lstat(o.path(UnitDir + "/" + HelperService)); err == nil {
			o.EnableRemoteCleanup = true
			p.add("the remote cleanup helper is installed: its units are regenerated from the current configuration")
		}
	}
	// The configuration change is prepared and checked before anything is installed, so a refusal changes nothing.
	cfgPath := o.path(ConfigDir + "/config.yaml")
	var cfgEdit []byte
	var cfgInfo os.FileInfo
	if o.EnableLocalAPIInConfig {
		if fi, err := os.Lstat(cfgPath); err == nil {
			if !fi.Mode().IsRegular() {
				return p, fmt.Errorf("--enable-local-api-in-config: %s isn't a regular file; nothing was changed", cfgPath)
			}
			data, err := os.ReadFile(cfgPath)
			if err != nil {
				return p, err
			}
			out, changed, err := EnableLocalAPIInConfig(data)
			if err != nil {
				return p, fmt.Errorf("--enable-local-api-in-config: %w; nothing was changed", err)
			}
			if changed {
				cfgEdit, cfgInfo = out, fi
			}
		} else {
			o.EnableLocalAPI = true // no configuration yet: the new one is written with the local API on
		}
	}

	if o.real() {
		if _, err := user.Lookup(ServiceUser); err != nil {
			p.add("create system user %s (no login shell, no home directory)", ServiceUser)
			if !o.DryRun {
				if err := o.Run("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
					"--user-group", ServiceUser); err != nil {
					return p, fmt.Errorf("useradd: %w", err)
				}
			}
		}
		if o.Groups == nil {
			for _, g := range []string{"adm", "systemd-journal"} {
				if _, err := user.LookupGroup(g); err == nil {
					o.Groups = append(o.Groups, g)
				}
			}
		}
	}

	exe := o.Exe
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return p, err
		}
	}
	bin := o.path(BinPath)
	if same, _ := sameFile(exe, bin); !same {
		p.add("install %s -> %s (0755)", exe, bin)
		if !o.DryRun {
			if err := copyFile(exe, bin, 0o755); err != nil {
				return p, err
			}
		}
	}

	if _, err := os.Lstat(cfgPath); err == nil && cfgEdit != nil {
		backup := cfgPath + ".bak-" + time.Now().UTC().Format("20060102T150405Z")
		p.add("set local_api.enabled: true in %s (only that value changes; the previous file is kept as %s)", cfgPath, backup)
		if !o.DryRun {
			if err := replaceConfig(cfgPath, backup, cfgEdit, cfgInfo); err != nil {
				return p, err
			}
		}
	} else if err == nil && o.EnableLocalAPIInConfig {
		p.add("keep existing configuration %s (local_api.enabled is already true)", cfgPath)
	} else if err == nil {
		if o.EnableLocalAPI {
			p.add("keep existing configuration %s (local_api.enabled is left as it is)", cfgPath)
		} else {
			p.add("keep existing configuration %s", cfgPath)
		}
	} else {
		template := ConfigTemplate
		if o.EnableLocalAPI {
			var err error
			if template, err = withLocalAPIEnabled(ConfigTemplate); err != nil {
				return p, err
			}
			p.add("write default configuration %s (0640, monitoring and scan only; local API enabled on loopback)", cfgPath)
		} else {
			p.add("write default configuration %s (0640, monitoring and scan only)", cfgPath)
		}
		if !o.DryRun {
			if err := writeFile(cfgPath, []byte(template), 0o640); err != nil {
				return p, err
			}
			if o.real() {
				chownGroup(cfgPath, ServiceUser)
			}
		}
	}

	stateDir := o.path(config.DefaultStateDir)
	p.add("create state directory %s (0700, owned by %s)", stateDir, ServiceUser)
	if !o.DryRun {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return p, err
		}
		if o.real() {
			chownUser(stateDir, ServiceUser)
		}
	}

	unit := o.path(UnitDir + "/" + ServiceName)
	p.add("write %s (runs as %s, groups: %s)", unit, ServiceUser, strings.Join(o.Groups, ", "))
	if !o.DryRun {
		nonLoopback := false
		if c, err := config.Load(cfgPath); err == nil {
			nonLoopback = c.LocalAPI.Enabled && c.LocalAPI.AllowNonLoopback
		}
		if err := writeFile(unit, []byte(ServiceUnit(o.Groups, nonLoopback)), 0o644); err != nil {
			return p, err
		}
	}

	if o.EnableAutoCleanup {
		cfg, err := config.Load(cfgPath)
		if o.DryRun && err != nil {
			cfg, err = config.Load("")
		}
		if err != nil {
			return p, fmt.Errorf("configuration: %w", err)
		}
		svc, tmr := CleanupUnits(cfg)
		p.add("write %s and %s (root, daily; deletes only cleanup.automatic_categories when cleanup.automatic is true)",
			o.path(UnitDir+"/"+CleanupService), o.path(UnitDir+"/"+CleanupTimer))
		if !cfg.Cleanup.Automatic {
			p.add("note: cleanup.automatic is false in %s, so the timer will only log that automatic cleanup is disabled", cfgPath)
		}
		if !o.DryRun {
			if err := writeFile(o.path(UnitDir+"/"+CleanupService), []byte(svc), 0o644); err != nil {
				return p, err
			}
			if err := writeFile(o.path(UnitDir+"/"+CleanupTimer), []byte(tmr), 0o644); err != nil {
				return p, err
			}
		}
	}

	if o.EnableRemoteCleanup {
		cfg, err := config.Load(cfgPath)
		if o.DryRun && err != nil {
			cfg, err = config.Load("")
		}
		if err != nil {
			return p, fmt.Errorf("configuration: %w", err)
		}
		dirs := helper.Dirs{Base: o.path(helper.DefaultBase)}
		p.add("create %s (0711 root), requests/ (0730 root:%s), out/ (0750 root:%s), private/ (0700 root)", dirs.Base, ServiceUser, ServiceUser)
		svc, pth := HelperUnits(cfg)
		p.add("write %s and %s (root, no network; predefined scan/cleanup operations only)",
			o.path(UnitDir+"/"+HelperService), o.path(UnitDir+"/"+HelperPath))
		switch {
		case !cfg.RemoteCleanup.Enabled:
			p.add("note: remote_cleanup.enabled is false in %s, so every remote job will be refused", cfgPath)
		case len(cfg.RemoteCleanup.AllowedCategories) == 0:
			p.add("note: scan-only mode (remote_cleanup.allowed_categories is empty): remote scans run, every remote cleanup is refused and no cleanup scope is writable")
		}
		if !o.DryRun {
			gid := -1
			if o.real() {
				g, err := user.LookupGroup(ServiceUser)
				if err != nil {
					return p, fmt.Errorf("group %s: %w", ServiceUser, err)
				}
				gid, _ = strconv.Atoi(g.Gid)
			} else if err := os.MkdirAll(filepath.Dir(dirs.Base), 0o755); err != nil {
				return p, err
			}
			if err := helper.Init(dirs, gid); err != nil {
				return p, err
			}
			if err := writeFile(o.path(UnitDir+"/"+HelperService), []byte(svc), 0o644); err != nil {
				return p, err
			}
			if err := writeFile(o.path(UnitDir+"/"+HelperPath), []byte(pth), 0o644); err != nil {
				return p, err
			}
		}
	}

	if o.real() {
		for _, args := range systemctlSteps(o) {
			p.add("systemctl %s", strings.Join(args, " "))
		}
		if !o.DryRun {
			for _, args := range systemctlSteps(o) {
				if err := o.Run("systemctl", args...); err != nil {
					return p, err
				}
			}
		}
	}
	return p, nil
}

// systemctlSteps is the service activation sequence. The agent is always restarted last: on an upgrade the running
// process would otherwise keep the old binary (enable --now doesn't restart an active unit), and with
// --enable-remote-cleanup it must pick up the request spool in ReadWritePaths. restart also starts a stopped service,
// so a first install behaves the same.
func systemctlSteps(o Options) [][]string {
	steps := [][]string{{"daemon-reload"}, {"enable", ServiceName}}
	if o.EnableAutoCleanup {
		steps = append(steps, []string{"enable", "--now", CleanupTimer})
	}
	if o.EnableRemoteCleanup {
		steps = append(steps, []string{"enable", "--now", HelperPath})
	}
	return append(steps, []string{"restart", ServiceName})
}

// Uninstall removes the units and the binary. Configuration, state (history, credential) and the user are kept
// unless purge is set. It only ever removes the agent's own fixed paths.
func Uninstall(o Options, purge bool) (*Plan, error) {
	if o.Root == "" {
		o.Root = "/"
	}
	if o.real() && os.Geteuid() != 0 && !o.DryRun {
		return nil, errors.New("uninstalling the agent needs root (sudo tidywipe agent uninstall)")
	}
	if o.Run == nil {
		o.Run = run
	}
	p := &Plan{}
	if o.real() {
		p.add("systemctl disable --now %s %s %s", HelperPath, CleanupTimer, ServiceName)
		if !o.DryRun {
			_ = o.Run("systemctl", "disable", "--now", HelperPath)
			_ = o.Run("systemctl", "disable", "--now", CleanupTimer)
			_ = o.Run("systemctl", "disable", "--now", ServiceName)
		}
	}
	files := []string{UnitDir + "/" + ServiceName, UnitDir + "/" + CleanupService, UnitDir + "/" + CleanupTimer,
		UnitDir + "/" + HelperService, UnitDir + "/" + HelperPath, BinPath}
	for _, f := range files {
		path := o.path(f)
		if _, err := os.Lstat(path); err != nil {
			continue
		}
		p.add("remove %s", path)
		if !o.DryRun {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return p, err
			}
		}
	}
	if o.real() && !o.DryRun {
		_ = o.Run("systemctl", "daemon-reload")
	}
	if purge {
		for _, d := range []string{ConfigDir, config.DefaultStateDir, helper.DefaultBase} {
			path := o.path(d)
			if _, err := os.Lstat(path); err != nil {
				continue
			}
			p.add("remove %s (configuration / state, history and credential)", path)
			if !o.DryRun {
				if err := os.RemoveAll(path); err != nil {
					return p, err
				}
			}
		}
		if o.real() {
			if _, err := user.Lookup(ServiceUser); err == nil {
				p.add("remove system user %s", ServiceUser)
				if !o.DryRun {
					_ = o.Run("userdel", ServiceUser)
				}
			}
		}
	} else {
		p.add("kept %s and %s (use --purge to remove them)", o.path(ConfigDir), o.path(config.DefaultStateDir))
	}
	return p, nil
}

// replaceConfig keeps the current configuration as backup (same mode and owner), then atomically replaces it with data
// (same mode and owner). It refuses when the file changed since it was read.
func replaceConfig(path, backup string, data []byte, read os.FileInfo) error {
	now, err := os.Lstat(path)
	if err != nil || !os.SameFile(now, read) || now.ModTime() != read.ModTime() || now.Size() != read.Size() {
		return fmt.Errorf("%s changed while the installer was running; nothing was changed, run it again", path)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	mode := read.Mode().Perm()
	uid, gid := -1, -1
	if st, ok := read.Sys().(*syscall.Stat_t); ok {
		uid, gid = int(st.Uid), int(st.Gid)
	}
	f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("backup of the configuration: %w", err)
	}
	if _, err := f.Write(old); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if uid >= 0 {
		_ = os.Lchown(backup, uid, gid)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tidywipe-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if uid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil && os.Geteuid() == 0 {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func run(name string, args ...string) error {
	cmd, err := sysexec.CommandContext(context.Background(), name, args...)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}

func sameFile(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(fa, fb), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tidywipe-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tidywipe-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func chownUser(path, name string) {
	if u, err := user.Lookup(name); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Lchown(path, uid, gid)
	}
}

func chownGroup(path, name string) {
	if g, err := user.LookupGroup(name); err == nil {
		gid, _ := strconv.Atoi(g.Gid)
		_ = os.Lchown(path, 0, gid)
	}
}
