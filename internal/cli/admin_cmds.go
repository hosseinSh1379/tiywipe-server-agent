package cli

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/agent"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/install"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/localapi"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/sysexec"
)

func init() {
	register(&command{name: "config show", summary: "Show the effective configuration",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			if a.jsonOut {
				return a.emit(map[string]any{"path": cfg.Path, "config": cfg, "ignored_legacy_keys": cfg.Deprecated()})
			}
			src := cfg.Path
			if src == "" {
				src = "built-in defaults (no configuration file)"
			}
			a.printf("# source: %s\n", src)
			if d := cfg.Deprecated(); len(d) > 0 {
				a.printf("# ignored keys from agent versions before 1.0: %s (safe to delete)\n", strings.Join(d, ", "))
			}
			out, _ := yaml.Marshal(cfg)
			a.printf("%s", out)
			return ExitOK
		}})

	var validateFile string
	register(&command{name: "config validate", summary: "Validate a configuration file", usage: "[--file FILE]",
		help: "Exit code 0 when valid, 5 when invalid (every problem is listed).",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&validateFile, "file", "", "file to validate (default: the active configuration)")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			path := validateFile
			if path == "" {
				path = config.Resolve(a.configPath)
			}
			_, err := config.Load(path)
			if path == "" {
				path = "(built-in defaults)"
			}
			if a.jsonOut {
				out := map[string]any{"path": path, "valid": err == nil}
				if err != nil {
					out["error"] = err.Error()
				}
				a.emit(out)
				if err != nil {
					return ExitConfig
				}
				return ExitOK
			}
			if err != nil {
				fmt.Fprintf(a.Err, "%s: %v\n", path, err)
				return ExitConfig
			}
			a.printf("%s: configuration is valid\n", path)
			return ExitOK
		}})

	register(&command{name: "api fingerprint", summary: "Show the local API's server certificate fingerprint (creates the identity on first use)",
		help: `Compare this fingerprint with the one the TidyWipe desktop shows when you pair it. The key is generated on
this server and never leaves it. Run with sudo on a server where the agent service is installed.`,
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			store, err := a.openStore(cfg)
			if err != nil {
				return a.handle(err)
			}
			id, err := localapi.LoadOrCreateIdentity(store.Dir, time.Now())
			if err != nil {
				return a.handle(err)
			}
			fp := localapi.Fingerprint(id.Certificate[0])
			if a.jsonOut {
				return a.emit(map[string]any{"fingerprint": fp, "listen": cfg.LocalAPI.Listen, "enabled": cfg.LocalAPI.Enabled})
			}
			a.printf("Server fingerprint  sha256:%s\n", fp)
			a.printf("Listen address      %s (%s)\n", cfg.LocalAPI.Listen, map[bool]string{true: "enabled", false: "disabled: set local_api.enabled: true"}[cfg.LocalAPI.Enabled])
			return ExitOK
		}})

	register(&command{name: "clients list", summary: "Desktops paired with the local API",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			list, err := localapi.ReadClients(cfg.LocalAPI.ClientsFile)
			if err != nil {
				return a.handle(err)
			}
			if a.jsonOut {
				if list == nil {
					list = []localapi.Client{}
				}
				return a.emit(map[string]any{"clients": list})
			}
			if len(list) == 0 {
				a.printf("No desktop is paired. Pair one with: sudo tidywipe clients add --name NAME --fingerprint FINGERPRINT\n")
				return ExitOK
			}
			for _, c := range list {
				a.printf("%-24s sha256:%s  (added %s)\n", c.Name, c.Fingerprint, c.AddedAt.Format("2006-01-02"))
			}
			return ExitOK
		}})

	var clientName, clientFP string
	register(&command{name: "clients add", summary: "Pair a desktop by its certificate fingerprint", usage: "--name NAME --fingerprint FINGERPRINT",
		help: `The TidyWipe desktop shows its client certificate fingerprint (sha256:…) when you add the agent. Only the
fingerprint is stored here; the desktop's private key never leaves the desktop. Run with sudo: the list is
root-owned so the agent can read it but never change who may connect.`,
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&clientName, "name", "", "a name for this desktop, e.g. \"office laptop\"")
			fs.StringVar(&clientFP, "fingerprint", "", "the desktop's certificate fingerprint (sha256:…)")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			c, err := localapi.AddClient(cfg.LocalAPI.ClientsFile, clientName, clientFP, time.Now())
			if err != nil {
				return a.handle(fail(ExitUsage, "%v", err))
			}
			if a.jsonOut {
				return a.emit(c)
			}
			a.printf("Paired %q (sha256:%s).\n", c.Name, c.Fingerprint)
			if !cfg.LocalAPI.Enabled {
				a.printf("note: the local API is disabled; set local_api.enabled: true and restart tidywipe-agent.\n")
			}
			return ExitOK
		}})

	register(&command{name: "clients remove", summary: "Unpair a desktop (takes effect on its next request)", usage: "NAME|FINGERPRINT",
		run: func(a *App, _ *flag.FlagSet, args []string) int {
			if len(args) != 1 {
				return a.handle(fail(ExitUsage, "give the name or fingerprint of the desktop to remove"))
			}
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			ok, err := localapi.RemoveClient(cfg.LocalAPI.ClientsFile, args[0])
			if err != nil {
				return a.handle(err)
			}
			if !ok {
				return a.handle(fail(ExitUsage, "no paired desktop matches %q", args[0]))
			}
			if a.jsonOut {
				return a.emit(map[string]any{"removed": args[0]})
			}
			a.printf("Removed %q.\n", args[0])
			return ExitOK
		}})

	register(&command{name: "agent status", summary: "State of the background agent service",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			store, err := a.openStore(cfg)
			if err != nil {
				return a.handle(err)
			}
			st, _ := store.LoadStatus()
			active := serviceState()
			code := ExitOK
			stale := st == nil || time.Since(st.UpdatedAt) > 3*time.Duration(cfg.Agent.MonitoringIntervalSeconds)*time.Second+time.Minute
			if active != "active" || stale {
				code = ExitWarning
			}
			if a.jsonOut {
				a.emit(map[string]any{"service": active, "state_dir": store.Dir, "status": st, "stale": stale,
					"local_api_enabled": cfg.LocalAPI.Enabled, "remote_cleanup_enabled": cfg.RemoteCleanup.Enabled})
				return code
			}
			a.printf("Service       %s\n", active)
			a.printf("State dir     %s\n", store.Dir)
			a.printf("Network       none outbound; local API %s\n", map[bool]string{true: "enabled on " + cfg.LocalAPI.Listen, false: "disabled"}[cfg.LocalAPI.Enabled])
			if st == nil {
				a.printf("Agent         has not run yet\n")
				return code
			}
			a.printf("Version       %s\n", st.Version)
			a.printf("Last update   %s%s\n", ago(st.UpdatedAt), map[bool]string{true: " (stale)", false: ""}[stale])
			a.printf("Last sample   %s\n", ago(st.LastSampleAt))
			a.printf("Last scan     %s (safe to clean: %s)\n", ago(st.LastScanAt), human(st.LastScanRecoverable))
			if st.LocalAPI != "" {
				a.printf("Local API     listening on %s\n", st.LocalAPI)
			}
			if st.LastError != "" {
				a.printf("Last error    %s\n", st.LastError)
			}
			return code
		}})

	var agentHelperDir string
	register(&command{name: "agent run", summary: "Run the monitoring agent in the foreground (used by the systemd service)",
		help: "Samples metrics, keeps local history, runs a read-only scan every agent.scan_interval_hours and, with\n" +
			"local_api.enabled, serves paired desktops over mutual TLS. No outbound connections. It never deletes files.\n" +
			"Stops cleanly on SIGTERM/SIGINT.",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&agentHelperDir, "helper-dir", "", "remote cleanup helper directory (tests only; default /var/lib/tidywipe-helper)")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			if agentHelperDir != "" && os.Geteuid() == 0 {
				return a.handle(fail(ExitUsage, "--helper-dir is for tests only and is refused as root"))
			}
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			if !cfg.Agent.Enabled {
				fmt.Fprintln(a.Err, "agent.enabled is false; exiting")
				return ExitOK
			}
			store, err := a.openStore(cfg)
			if err != nil {
				return a.handle(err)
			}
			level := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}[cfg.Agent.LogLevel]
			log := slog.New(slog.NewTextHandler(a.Err, &slog.HandlerOptions{Level: level}))
			lock, err := lockAgent(store)
			if err != nil {
				return a.handle(err)
			}
			defer lock()
			ag := agent.New(cfg, store, log)
			ag.HelperDir = agentHelperDir
			if err := ag.Run(a.ctx); err != nil {
				return a.handle(err)
			}
			return ExitOK
		}})

	var root string
	var autoCleanup, remoteCleanup, localAPI, localAPIInConfig, dryRun, purge bool
	register(&command{name: "agent install", summary: "Install the binary, configuration and systemd service",
		usage: "[--enable-auto-cleanup] [--enable-remote-cleanup] [--enable-local-api] [--enable-local-api-in-config] [--dry-run]",
		help: `Creates the unprivileged system user tidywipe-agent, installs /usr/local/bin/tidywipe, writes
/etc/tidywipe-agent/config.yaml (kept if it exists) and tidywipe-agent.service, then enables the service.
The service monitors and scans only. --enable-auto-cleanup additionally installs a daily root timer that runs
'tidywipe cleanup --automatic'; it deletes nothing unless cleanup.automatic is true and categories are listed in
cleanup.automatic_categories. --enable-remote-cleanup installs the privileged helper (tidywipe-helper.path and
tidywipe-helper.service) that runs scans and cleanups requested by a paired desktop through the local API; it refuses every request unless
remote_cleanup.enabled is true, and cleans only remote_cleanup.allowed_categories. --enable-local-api writes a new
configuration with the loopback-only local API switched on (an existing configuration is kept unchanged); a desktop
can connect only after root pairs it with 'tidywipe clients add'. --enable-local-api-in-config turns the local API on in
an EXISTING configuration (update, repair): only local_api.enabled is changed, the previous file is kept next to it
as config.yaml.bak-<time>, and nothing is changed if the file can't be edited safely.`,
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&root, "root", "/", "install below this directory instead of / (packaging and tests; no system changes)")
			fs.BoolVar(&autoCleanup, "enable-auto-cleanup", false, "also install the daily automatic cleanup timer")
			fs.BoolVar(&remoteCleanup, "enable-remote-cleanup", false, "also install the privileged helper for cleanup requested through the local API")
			fs.BoolVar(&localAPI, "enable-local-api", false, "write a new configuration with the loopback-only local API enabled (an existing one is kept)")
			fs.BoolVar(&localAPIInConfig, "enable-local-api-in-config", false, "set local_api.enabled: true in an existing configuration (only that value; a backup is kept)")
			fs.BoolVar(&dryRun, "dry-run", false, "only show what would be done")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			p, err := install.Install(install.Options{Root: root, EnableAutoCleanup: autoCleanup, EnableRemoteCleanup: remoteCleanup,
				EnableLocalAPI: localAPI, EnableLocalAPIInConfig: localAPIInConfig, DryRun: dryRun})
			return a.printPlan(p, err, dryRun)
		}})

	register(&command{name: "agent uninstall", summary: "Remove the service, timer and binary (configuration and history are kept)",
		usage: "[--purge] [--dry-run]",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&root, "root", "/", "uninstall below this directory instead of /")
			fs.BoolVar(&purge, "purge", false, "also remove /etc/tidywipe-agent, /var/lib/tidywipe-agent and the system user")
			fs.BoolVar(&dryRun, "dry-run", false, "only show what would be done")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			p, err := install.Uninstall(install.Options{Root: root, DryRun: dryRun}, purge)
			return a.printPlan(p, err, dryRun)
		}})

	var helperDir string
	register(&command{name: "helper run", summary: "Process queued remote scan/cleanup requests (root; started by tidywipe-helper.path)",
		help: `Handles the requests the agent queued in /var/lib/tidywipe-helper/requests and exits. Only two operations exist:
a read-only scan, and the cleanup of a fresh, previously stored scan for categories listed in
remote_cleanup.allowed_categories. Requests never contain paths or commands. Not meant to be run by hand.`,
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&helperDir, "helper-dir", "", "helper directory (tests only; default /var/lib/tidywipe-helper)")
		},
		run: func(a *App, _ *flag.FlagSet, args []string) int {
			if len(args) > 0 {
				return a.handle(fail(ExitUsage, "helper run takes no arguments"))
			}
			return a.helperRun(helperDir)
		}})

	register(&command{name: "completion", summary: "Print a shell completion script", usage: "bash|zsh|fish",
		help: "Example: tidywipe completion bash | sudo tee /etc/bash_completion.d/tidywipe",
		run: func(a *App, _ *flag.FlagSet, args []string) int {
			if len(args) != 1 {
				return a.handle(fail(ExitUsage, "usage: tidywipe completion bash|zsh|fish"))
			}
			s, err := completion(args[0])
			if err != nil {
				return a.handle(fail(ExitUsage, "%v", err))
			}
			a.printf("%s", s)
			return ExitOK
		}})
}

func (a *App) printPlan(p *install.Plan, err error, dry bool) int {
	if p != nil {
		if a.jsonOut {
			out := map[string]any{"steps": p.Steps, "dry_run": dry}
			if err != nil {
				out["error"] = err.Error()
			}
			a.emit(out)
		} else {
			for _, s := range p.Steps {
				prefix := "✓"
				if dry {
					prefix = "would"
				}
				a.printf("  %s %s\n", prefix, s)
			}
		}
	}
	if err != nil {
		if a.jsonOut {
			return classify(err)
		}
		return a.handle(err)
	}
	return ExitOK
}

func serviceState() string {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return "unknown (no systemd)"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out []byte
	if cmd, err := sysexec.CommandContext(ctx, "systemctl", "is-active", install.ServiceName); err == nil {
		out, _ = cmd.Output()
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "unknown"
	}
	return s
}

// lockAgent prevents two agents from sharing one state directory.
func lockAgent(store *state.Store) (func(), error) {
	l, err := tryLock(store.Dir + "/agent.lock")
	if err != nil {
		return nil, fmt.Errorf("another agent is already running with state directory %s: %w", store.Dir, err)
	}
	return l, nil
}
