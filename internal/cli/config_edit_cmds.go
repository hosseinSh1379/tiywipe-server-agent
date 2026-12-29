package cli

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/confedit"
)

// Settings management for the TidyWipe desktop (over SSH with sudo) and for administrators: read the values, change
// selected settings, list and restore backups. Changes go through confedit (backup, atomic write, validation, restart,
// health check, automatic rollback); they are never possible through the local API.
func init() {
	register(&command{name: "config get", summary: "Show the manageable settings with their current values",
		help: `Reads /etc/tidywipe-agent/config.yaml (needs read access: root, or the file's group) and lists every setting
'tidywipe config set' can change, plus a few shown for information. With --json the output also has the file's
SHA-256 (pass it to config set --expect-sha256), the installed helper and timer units and the backups.`,
		run: func(a *App, _ *flag.FlagSet, args []string) int {
			if len(args) > 0 || a.configPath != "" {
				return a.handle(fail(ExitUsage, "config get takes no arguments and always reads %s", "/etc/tidywipe-agent/config.yaml"))
			}
			s, err := confedit.Read(confedit.Env{})
			if err != nil {
				return a.editFailure(err)
			}
			if a.jsonOut {
				return a.emit(s)
			}
			a.printf("# %s (sha256 %s)\n", s.Path, s.SHA256)
			if s.Error != "" {
				a.printf("# NOT READABLE: %s\n", s.Error)
				return ExitConfig
			}
			for _, p := range s.Problems {
				a.printf("# problem: %s\n", p)
			}
			tw := a.table()
			for _, k := range s.Editable {
				fmt.Fprintf(tw, "%s\t%v\n", k, s.Values[k])
			}
			for _, k := range s.ReadOnly {
				fmt.Fprintf(tw, "%s\t%v\t(read-only)\n", k, s.Values[k])
			}
			tw.Flush()
			if !s.Valid {
				return ExitConfig
			}
			return ExitOK
		}})

	var expect string
	var dry bool
	register(&command{name: "config set", summary: "Change settings safely (root): backup, validate, restart, roll back on failure",
		usage: "[--expect-sha256 HEX] [--dry-run] KEY=VALUE...",
		help: `Changes only the given settings in /etc/tidywipe-agent/config.yaml; comments, order and every other setting stay
as they are. Booleans are true/false, numbers decimal, lists a JSON array (e.g. 'remote_cleanup.allowed_categories=["logs"]').
The previous file is kept as config.yaml.bak-<time>. The result is validated before it is written; the installed helper
and timer units are regenerated when their sandbox depends on a changed setting; a running agent is restarted and must
stay active, otherwise the previous configuration is restored automatically. --expect-sha256 refuses the change if the
file changed since it was read (config get --json shows the SHA-256).`,
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&expect, "expect-sha256", "", "refuse unless the current file has this SHA-256")
			fs.BoolVar(&dry, "dry-run", false, "check the change without writing anything")
		},
		run: func(a *App, _ *flag.FlagSet, args []string) int {
			if a.configPath != "" {
				return a.handle(fail(ExitUsage, "config set always changes /etc/tidywipe-agent/config.yaml; --config isn't accepted"))
			}
			if len(args) == 0 {
				return a.handle(fail(ExitUsage, "usage: tidywipe config set [--expect-sha256 HEX] KEY=VALUE..."))
			}
			if expect != "" && !isHex64(expect) {
				return a.handle(fail(ExitUsage, "--expect-sha256 must be 64 hexadecimal characters"))
			}
			var edits []confedit.Edit
			for _, arg := range args {
				e, err := confedit.ParseAssignment(arg)
				if err != nil {
					return a.editFailure(&confedit.Error{Code: "usage", Message: err.Error()})
				}
				edits = append(edits, e)
			}
			res, err := confedit.Set(confedit.Env{}, expect, edits, dry)
			if err != nil {
				return a.editFailure(err)
			}
			return a.editResult(res, dry)
		}})

	var backup string
	register(&command{name: "config restore", summary: "Restore a configuration backup (root)",
		usage: "--backup config.yaml.bak-<time> [--expect-sha256 HEX]",
		help: `Replaces the configuration with one of its backups in /etc/tidywipe-agent (see config backups), after backing up
the current file. The backup must be a valid configuration. The agent is restarted and checked as with config set.`,
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&backup, "backup", "", "backup file name, e.g. config.yaml.bak-20261225T120000Z")
			fs.StringVar(&expect, "expect-sha256", "", "refuse unless the current file has this SHA-256")
		},
		run: func(a *App, _ *flag.FlagSet, args []string) int {
			if len(args) > 0 || backup == "" || a.configPath != "" {
				return a.handle(fail(ExitUsage, "usage: tidywipe config restore --backup config.yaml.bak-<time> [--expect-sha256 HEX]"))
			}
			if expect != "" && !isHex64(expect) {
				return a.handle(fail(ExitUsage, "--expect-sha256 must be 64 hexadecimal characters"))
			}
			res, err := confedit.Restore(confedit.Env{}, expect, backup)
			if err != nil {
				return a.editFailure(err)
			}
			return a.editResult(res, false)
		}})

	register(&command{name: "config backups", summary: "List configuration backups",
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			s, err := confedit.Read(confedit.Env{})
			if err != nil {
				return a.editFailure(err)
			}
			if a.jsonOut {
				return a.emit(s.Backups)
			}
			if len(s.Backups) == 0 {
				a.printf("no backups\n")
			}
			for _, b := range s.Backups {
				a.printf("%s  %s  %d bytes\n", b.Name, b.Time, b.Size)
			}
			return ExitOK
		}})
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	return strings.Trim(strings.ToLower(s), "0123456789abcdef") == ""
}

func (a *App) editResult(res *confedit.Result, dry bool) int {
	if a.jsonOut {
		return a.emit(res)
	}
	switch {
	case len(res.Changed) == 0:
		a.printf("nothing to change: the settings already have these values\n")
	case dry:
		a.printf("dry run: would change %s (nothing written)\n", strings.Join(res.Changed, ", "))
	default:
		a.printf("changed %s\nprevious file kept as %s\n", strings.Join(res.Changed, ", "), res.Backup)
		if len(res.UnitsUpdated) > 0 {
			a.printf("regenerated %s\n", strings.Join(res.UnitsUpdated, ", "))
		}
		if res.Restarted {
			a.printf("agent restarted: %s\n", res.Service)
		} else {
			a.printf("the agent service isn't running (%s); it will use the new settings when it starts\n", res.Service)
		}
	}
	return ExitOK
}

// editFailure reports a refusal or failure; with --json on stdout (ok:false, code, message), so a caller reading
// stdout always gets a parseable answer.
func (a *App) editFailure(err error) int {
	var e *confedit.Error
	if !errors.As(err, &e) {
		e = &confedit.Error{Code: "error", Message: err.Error()}
	}
	code := ExitError
	switch e.Code {
	case "not_root", "permission":
		code = ExitPermission
	case "busy":
		code = ExitBusy
	case "usage":
		code = ExitUsage
	case "invalid_current", "invalid_result", "bad_backup", "no_config":
		code = ExitConfig
	}
	if a.jsonOut {
		out := map[string]any{"ok": false, "code": e.Code, "message": e.Message}
		if len(e.Problems) > 0 {
			out["problems"] = e.Problems
		}
		if e.Result != nil {
			out["rolled_back"] = e.Result.RolledBack
			out["backup"] = e.Result.Backup
			out["service"] = e.Result.Service
			if e.Result.Snapshot != nil {
				out["snapshot"] = e.Result.Snapshot
			}
		}
		a.emit(out)
		return code
	}
	fmt.Fprintf(a.Err, "tidywipe: %s\n", e.Message)
	for _, p := range e.Problems {
		fmt.Fprintf(a.Err, "  - %s\n", p)
	}
	return code
}
