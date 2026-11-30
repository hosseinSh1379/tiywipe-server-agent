package cli

import (
	"context"
	"flag"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/maintenance"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/monitor"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/sysexec"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/version"
)

func exitFor(s maintenance.Severity) int {
	switch s {
	case maintenance.Critical:
		return ExitCritical
	case maintenance.Warning:
		return ExitWarning
	}
	return ExitOK
}

func (a *App) snapshot(cfg *config.Config) (*monitor.Snapshot, error) {
	ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
	defer cancel()
	return monitor.NewCollector(cfg.Services.Watch).Collect(ctx)
}

func severityLabel(s maintenance.Severity) string {
	switch s {
	case maintenance.Critical:
		return "CRITICAL"
	case maintenance.Warning:
		return "WARNING"
	}
	return "OK"
}

func init() {
	register(&command{name: "version", summary: "Show the version", run: func(a *App, _ *flag.FlagSet, _ []string) int {
		if a.jsonOut {
			return a.emit(map[string]string{"version": version.Version, "commit": version.Commit, "date": version.Date,
				"go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH})
		}
		a.printf("%s\n", version.String())
		return ExitOK
	}})

	register(&command{name: "status", summary: "Overview: host, resources, health and agent connection",
		help: "Exit code: 0 healthy, 1 warning, 2 critical.",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			snap, err := a.snapshot(cfg)
			if err != nil {
				return a.handle(err)
			}
			var hist []state.Sample
			var st *state.Status
			if store, err := a.openStore(cfg); err == nil {
				hist, _ = store.Metrics(0)
				st, _ = store.LoadStatus()
			}
			findings := maintenance.Health(cfg, snap, hist)
			worst := maintenance.Worst(findings)
			if a.jsonOut {
				out := map[string]any{"health": worst, "snapshot": snap, "findings": findings}
				if st != nil {
					out["agent"] = st
				}
				a.emit(out)
				return exitFor(worst)
			}
			h := snap.Host
			a.printf("Host      %s — %s, kernel %s, %s\n", h.Hostname, h.OS, h.Kernel, h.Arch)
			a.printf("Uptime    %s\n", duration(h.UptimeSeconds))
			a.printf("CPU       %.1f%% (%d cores), load %.2f %.2f %.2f\n", snap.CPU.Percent, snap.CPU.Cores, snap.CPU.Load1, snap.CPU.Load5, snap.CPU.Load15)
			a.printf("Memory    %.1f%% of %s used", snap.Memory.UsedPercent, human(snap.Memory.TotalBytes))
			if snap.Memory.SwapTotalBytes > 0 {
				a.printf(", swap %s of %s", human(snap.Memory.SwapUsedBytes), human(snap.Memory.SwapTotalBytes))
			}
			a.printf("\n")
			for _, f := range snap.Filesystems {
				a.printf("Disk      %-20s %5.1f%%  %s free of %s\n", f.Mount, f.UsedPercent, human(f.FreeBytes), human(f.TotalBytes))
			}
			if snap.Services.Systemd {
				a.printf("Services  %d failed unit(s)\n", snap.Services.FailedCount)
			}
			switch {
			case st == nil:
				a.printf("Agent     service has not run yet\n")
			case st.LocalAPI != "":
				a.printf("Agent     last sample %s, local API on %s\n", ago(st.LastSampleAt), st.LocalAPI)
			default:
				a.printf("Agent     last sample %s, local API off\n", ago(st.LastSampleAt))
			}
			a.printf("Health    %s\n", severityLabel(worst))
			for _, f := range findings {
				if f.Severity != maintenance.OK {
					a.printf("  - [%s] %s\n", severityLabel(f.Severity), f.Message)
				}
			}
			return exitFor(worst)
		}})

	register(&command{name: "health", summary: "Health checks with recommendations",
		help: "Exit code: 0 healthy, 1 warning, 2 critical — suitable for monitoring scripts.",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			snap, err := a.snapshot(cfg)
			if err != nil {
				return a.handle(err)
			}
			var hist []state.Sample
			if store, err := a.openStore(cfg); err == nil {
				hist, _ = store.Metrics(0)
			}
			findings := maintenance.Health(cfg, snap, hist)
			worst := maintenance.Worst(findings)
			if a.jsonOut {
				a.emit(map[string]any{"health": worst, "findings": findings})
				return exitFor(worst)
			}
			tw := a.table()
			fmt.Fprintln(tw, "STATUS\tCHECK\tDETAIL")
			for _, f := range findings {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", severityLabel(f.Severity), f.Check, f.Message)
			}
			tw.Flush()
			var recs []string
			for _, f := range findings {
				if f.Recommendation != "" && f.Severity != maintenance.OK {
					recs = append(recs, "  - "+f.Recommendation)
				}
			}
			if len(recs) > 0 {
				a.printf("\nRecommendations:\n%s\n", strings.Join(recs, "\n"))
			}
			a.printf("\nOverall: %s\n", severityLabel(worst))
			return exitFor(worst)
		}})

	var units stringList
	register(&command{name: "services", summary: "systemd services: failed units and watched services (read-only)",
		usage: "[--unit NAME ...]",
		flags: func(fs *flag.FlagSet) {
			units = nil
			fs.Var(&units, "unit", "also show these units (repeatable or comma-separated)")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			for _, u := range units {
				if !config.ValidUnitName(u) {
					return a.handle(fail(ExitUsage, "%q is not a valid unit name", u))
				}
			}
			cfg.Services.Watch = append(cfg.Services.Watch, units...)
			snap, err := a.snapshot(cfg)
			if err != nil {
				return a.handle(err)
			}
			s := snap.Services
			code := ExitOK
			if s.FailedCount > 0 {
				code = ExitWarning
			}
			for _, u := range s.Watched {
				if u.Active != "active" {
					code = ExitCritical
				}
			}
			if a.jsonOut {
				a.emit(s)
				return code
			}
			if !s.Systemd {
				a.printf("systemd is not running on this system.\n")
				return ExitOK
			}
			if s.Error != "" {
				a.printf("note: %s\n", s.Error)
			}
			a.printf("Failed units: %d\n", s.FailedCount)
			for _, u := range s.FailedUnits {
				a.printf("  - %s   (inspect: systemctl status %s; journalctl -u %s)\n", u, u, u)
			}
			if len(s.Watched) > 0 {
				a.printf("\n")
				tw := a.table()
				fmt.Fprintln(tw, "UNIT\tLOAD\tACTIVE\tSUB")
				for _, u := range s.Watched {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Name, u.Load, u.Active, u.Sub)
				}
				tw.Flush()
			}
			a.printf("\nTidyWipe never starts, stops or restarts services.\n")
			return code
		}})

	var diskPath string
	var diskTop int
	register(&command{name: "disk analyze", summary: "Filesystem usage, growth and the largest directories and files",
		usage: "[--path DIR] [--top N]",
		help: "Without --path, analyses the directories in analysis.large_file_scopes. Reads metadata only, never follows\n" +
			"symlinks, never crosses into other filesystems, and stops after analysis.max_scan_entries entries.",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&diskPath, "path", "", "directory to analyse")
			fs.IntVar(&diskTop, "top", 10, "number of directories and files to list")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			if diskTop < 1 || diskTop > 1000 {
				return a.handle(fail(ExitUsage, "--top must be between 1 and 1000"))
			}
			snap, err := a.snapshot(cfg)
			if err != nil {
				return a.handle(err)
			}
			var hist []state.Sample
			if store, err := a.openStore(cfg); err == nil {
				hist, _ = store.Metrics(0)
			}
			paths := cfg.Analysis.LargeFileScopes
			if diskPath != "" {
				paths = []string{diskPath}
			}
			var analyses []*maintenance.DiskAnalysis
			var warnings []string
			for _, p := range paths {
				an, err := maintenance.AnalyzeDir(a.ctx, p, cfg.Analysis.MaxScanEntries, cfg.Analysis.MaxDepth, diskTop)
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("%s: %v", p, err))
					continue
				}
				analyses = append(analyses, an)
			}
			growth := maintenance.GrowthPerDay(hist)
			days, full := maintenance.DaysUntilFull(hist)
			if a.jsonOut {
				out := map[string]any{"filesystems": snap.Filesystems, "analyses": analyses, "warnings": warnings,
					"root_growth_bytes_per_day": growth}
				if full {
					out["root_days_until_full"] = days
				}
				return a.emit(out)
			}
			tw := a.table()
			fmt.Fprintln(tw, "MOUNT\tTYPE\tSIZE\tUSED\tFREE\tUSE%\tINODES%")
			for _, f := range snap.Filesystems {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%.1f%%\t%.1f%%\n", f.Mount, f.Type, human(f.TotalBytes), human(f.UsedBytes), human(f.FreeBytes), f.UsedPercent, f.InodesUsedPercent)
			}
			tw.Flush()
			if growth != 0 {
				a.printf("\nRoot filesystem growth: %s/day (from local history)", human(growth))
				if full {
					a.printf(", full in about %.1f days", days)
				}
				a.printf("\n")
			}
			for _, an := range analyses {
				a.printf("\n%s — %s in %d files (%s)%s\n", an.Path, human(an.TotalBytes), an.Files, an.Elapsed, truncNote(an.Truncated, an.Denied))
				tw := a.table()
				for _, d := range an.Directories {
					fmt.Fprintf(tw, "  %s\t%s\t%d files\n", human(d.Bytes), d.Path, d.Files)
				}
				tw.Flush()
				if len(an.LargestFiles) > 0 {
					a.printf("  Largest files:\n")
					tw = a.table()
					for _, f := range an.LargestFiles {
						fmt.Fprintf(tw, "    %s\t%s\t%s\n", human(f.Bytes), f.Path, ago(f.ModifiedAt))
					}
					tw.Flush()
				}
			}
			for _, w := range warnings {
				a.printf("warning: %s\n", w)
			}
			return ExitOK
		}})

	register(&command{name: "logs analyze", summary: "Log volume, rotation and journal size (log contents are never read)",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			la, err := maintenance.AnalyzeLogs(a.ctx, cfg, cleanup.RunCommand)
			if err != nil {
				return a.handle(err)
			}
			worst := maintenance.Worst(la.Findings)
			if a.jsonOut {
				a.emit(la)
				return exitFor(worst)
			}
			a.printf("%s: %s total, %s in rotated logs (%s uncompressed)%s\n", la.Root, human(la.TotalBytes), human(la.RotatedBytes),
				human(la.UncompressedRotate), truncNote(false, la.Denied))
			if la.JournalKnown {
				a.printf("systemd journal: %s\n", human(la.JournalBytes))
			}
			a.printf("\nLargest directories:\n")
			tw := a.table()
			for _, d := range la.Directories {
				fmt.Fprintf(tw, "  %s\t%s\n", human(d.Bytes), d.Path)
			}
			tw.Flush()
			a.printf("\nLargest files:\n")
			tw = a.table()
			for _, f := range la.LargestFiles {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", human(f.Bytes), f.Path, ago(f.ModifiedAt))
			}
			tw.Flush()
			if len(la.Findings) > 0 {
				a.printf("\nFindings:\n")
				for _, f := range la.Findings {
					a.printf("  - [%s] %s\n    → %s\n", severityLabel(f.Severity), f.Message, f.Recommendation)
				}
			}
			return exitFor(worst)
		}})

	register(&command{name: "updates check", summary: "Pending package updates and reboot requirement (never installs anything)",
		help: "Uses the package manager's existing metadata (no repository refresh, no root needed). Exit code 1 when\n" +
			"security updates are pending or a reboot is required.",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			u := maintenance.CheckUpdates(a.ctx, cleanup.RunCommand, sysexec.LookPath, "/var/run/reboot-required")
			code := ExitOK
			if u.Security > 0 || u.RebootRequired {
				code = ExitWarning
			}
			if a.jsonOut {
				a.emit(u)
				return code
			}
			if !u.Checked {
				a.printf("Could not check updates: %s\n", u.Note)
				return ExitError
			}
			a.printf("%s: %d update(s) available", u.Manager, u.Available)
			if u.Manager == "apt" {
				a.printf(", %d from security repositories", u.Security)
			}
			a.printf("\n")
			if len(u.Packages) > 0 {
				shown := u.Packages
				if len(shown) > 20 {
					shown = shown[:20]
				}
				a.printf("  %s", strings.Join(shown, ", "))
				if len(u.Packages) > 20 {
					a.printf(" … and %d more", len(u.Packages)-20)
				}
				a.printf("\n")
			}
			if u.RebootRequired {
				a.printf("A reboot is required (TidyWipe never reboots the server).\n")
			}
			a.printf("Note: %s\n", u.Note)
			return code
		}})
}

func truncNote(truncated bool, denied int) string {
	var parts []string
	if truncated {
		parts = append(parts, "scan limit reached, results are partial")
	}
	if denied > 0 {
		parts = append(parts, fmt.Sprintf("%d unreadable director(ies), run as root for full results", denied))
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, "; ") + "]"
}
