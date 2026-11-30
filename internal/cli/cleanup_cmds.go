package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
)

func init() {
	var scanAll bool
	var scanCats stringList
	register(&command{name: "scan", summary: "Find cleanup candidates and classify them (read-only)",
		usage: "[--category NAME ...] [--all] [--json]",
		help: "Classifications: SAFE_TO_CLEAN, REVIEW_REQUIRED, IN_USE, PROTECTED, UNKNOWN. Only SAFE_TO_CLEAN items can ever be\n" +
			"deleted, and only by 'tidywipe cleanup --safe' or '--interactive'. Run as root for complete results.",
		flags: func(fs *flag.FlagSet) {
			scanCats = nil
			fs.BoolVar(&scanAll, "all", false, "list every candidate (default: the 25 largest per category)")
			fs.Var(&scanCats, "category", "only show these categories")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			res, err := cleanup.NewScanner(cfg).Scan(a.ctx)
			if err != nil {
				return a.handle(err)
			}
			if len(scanCats) > 0 {
				keep := res.Candidates[:0]
				for _, c := range res.Candidates {
					for _, want := range scanCats {
						if c.Category == want {
							keep = append(keep, c)
						}
					}
				}
				res.Candidates = keep
			}
			if a.jsonOut {
				return a.emit(res)
			}
			printScan(a, res, scanAll)
			return ExitOK
		}})

	var dry, safe, interactive, yes, automatic bool
	var cats stringList
	register(&command{name: "cleanup", summary: "Delete SAFE_TO_CLEAN items (dry run unless --safe or --interactive)",
		usage: "[--dry-run | --safe | --interactive] [--category NAME ...] [--yes]",
		help: `Modes:
  --dry-run       show what would be deleted (default when cleanup.dry_run_by_default is true)
  --safe          delete every SAFE_TO_CLEAN item of the selected categories (asks for confirmation; --yes skips it)
  --interactive   ask for each item

Every item is checked again immediately before deletion (same inode, size and modification time, not a symlink,
not hard-linked, not open by any process, still on the same filesystem). Directories are never removed. Each
deletion is recorded in the local history ('tidywipe history'). Deleting system logs, the journal or the package
cache normally needs root.`,
		flags: func(fs *flag.FlagSet) {
			cats = nil
			fs.BoolVar(&dry, "dry-run", false, "only report what would be deleted")
			fs.BoolVar(&safe, "safe", false, "delete all SAFE_TO_CLEAN items of the selected categories")
			fs.BoolVar(&interactive, "interactive", false, "confirm each item")
			fs.BoolVar(&yes, "yes", false, "do not ask for confirmation in --safe mode")
			fs.BoolVar(&automatic, "automatic", false, "run as the scheduled automatic cleanup (used by tidywipe-cleanup.timer)")
			fs.Var(&cats, "category", "limit to these categories (repeatable or comma-separated)")
		},
		run: func(a *App, _ *flag.FlagSet, args []string) int {
			if len(args) > 0 {
				return a.handle(fail(ExitUsage, "unexpected argument %q (cleanup never takes paths; use --category)", args[0]))
			}
			n := 0
			for _, b := range []bool{dry, safe, interactive} {
				if b {
					n++
				}
			}
			if n > 1 {
				return a.handle(fail(ExitUsage, "choose one of --dry-run, --safe, --interactive"))
			}
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			mode := cleanup.ModeDryRun
			switch {
			case automatic:
				if interactive || dry {
					return a.handle(fail(ExitUsage, "--automatic cannot be combined with --dry-run or --interactive"))
				}
				mode = cleanup.ModeSafe
			case safe:
				mode = cleanup.ModeSafe
			case interactive:
				mode = cleanup.ModeInteractive
			case dry:
			default:
				if !cfg.Cleanup.DryRunByDefault {
					return a.handle(fail(ExitUsage, "choose a mode: --dry-run, --safe or --interactive"))
				}
			}
			store, err := a.openStore(cfg)
			if err != nil {
				return a.handle(err)
			}
			sc := cleanup.NewScanner(cfg)
			opt := cleanup.Options{Mode: mode, Automatic: automatic, Categories: cats}
			if automatic && !cfg.Cleanup.Automatic {
				// The timer may be installed while automatic cleanup is off: that is not an error.
				a.printf("automatic cleanup is disabled (cleanup.automatic: false); nothing to do\n")
				return ExitOK
			}

			if mode == cleanup.ModeSafe && !automatic && !yes {
				if !a.IsTTY() {
					return a.handle(fail(ExitUsage, "--safe needs confirmation: run it in a terminal or add --yes"))
				}
				preview, err := cleanup.NewScanner(cfg).Scan(a.ctx)
				if err != nil {
					return a.handle(err)
				}
				count, bytes := safeTotals(preview, cats)
				if count == 0 {
					a.printf("Nothing is SAFE_TO_CLEAN in the selected categories.\n")
					return ExitOK
				}
				printScan(a, preview, false)
				if !a.confirm(fmt.Sprintf("\nDelete %d SAFE_TO_CLEAN item(s), about %s? [y/N] ", count, human(bytes))) {
					a.printf("Cancelled; nothing was deleted.\n")
					return ExitOK
				}
			}
			if mode == cleanup.ModeInteractive {
				if !a.IsTTY() {
					return a.handle(fail(ExitUsage, "--interactive needs a terminal"))
				}
				in := bufio.NewReader(a.In)
				opt.Confirm = func(c *cleanup.Candidate) cleanup.Decision {
					for {
						a.printf("%s  %s  [%s, %d days] %s\n  delete? [y]es / [n]o / [q]uit: ", human(c.RecoverableBytes), c.Resource, c.Category, c.AgeDays, c.Reason)
						line, err := in.ReadString('\n')
						switch strings.ToLower(strings.TrimSpace(line)) {
						case "y", "yes":
							return cleanup.Yes
						case "n", "no", "":
							if err != nil {
								return cleanup.Quit
							}
							return cleanup.No
						case "q", "quit":
							return cleanup.Quit
						}
					}
				}
			}
			if !a.jsonOut && mode != cleanup.ModeDryRun {
				opt.Progress = func(o cleanup.Outcome) {
					if o.Action == cleanup.ActionDeleted || o.Action == cleanup.ActionCleaned || o.Action == cleanup.ActionFailed {
						a.printf("  %-8s %10s  %s %s\n", o.Action, human(o.Bytes), o.Resource, o.Detail)
					}
				}
			}
			run, err := cleanup.Run(a.ctx, sc, store, store.LockPath(), opt)
			if err != nil {
				if errors.Is(err, cleanup.ErrCleanupDisabled) || errors.Is(err, cleanup.ErrAutomaticDisabled) {
					return a.handle(fail(ExitConfig, "%v", err))
				}
				return a.handle(err)
			}
			code := ExitOK
			if run.Failed > 0 || run.Aborted != "" {
				code = ExitWarning
			}
			if a.jsonOut {
				a.emit(run)
				return code
			}
			if mode == cleanup.ModeDryRun {
				tw := a.table()
				for _, o := range run.Outcomes {
					fmt.Fprintf(tw, "  would delete\t%s\t%s\t%s\n", human(o.Bytes), o.Category, o.Resource)
				}
				tw.Flush()
				a.printf("\nDry run: %d item(s), about %s would be freed. Nothing was deleted.\n", len(run.Outcomes), human(run.WouldReclaimBytes))
				a.printf("Run 'tidywipe cleanup --safe' or '--interactive' to delete them.\n")
				return code
			}
			a.printf("\nFreed %s: %d deleted, %d skipped, %d failed (run %s).\n", human(run.ReclaimedBytes), run.Deleted, run.Skipped, run.Failed, run.ID)
			if run.Aborted != "" {
				a.printf("Stopped early: %s\n", run.Aborted)
			}
			if run.Skipped > 0 {
				reasons := map[string]int{}
				for _, o := range run.Outcomes {
					if o.Action == cleanup.ActionSkipped {
						reasons[o.Detail]++
					}
				}
				a.printf("Skipped:\n")
				for r, n := range reasons {
					a.printf("  %d × %s\n", n, r)
				}
			}
			return code
		}})

	var histLimit int
	var histItems bool
	register(&command{name: "history", summary: "Cleanup history (local audit trail)", usage: "[--limit N] [--items]",
		flags: func(fs *flag.FlagSet) {
			fs.IntVar(&histLimit, "limit", 20, "number of entries")
			fs.BoolVar(&histItems, "items", false, "show individual deleted files instead of runs")
		},
		run: func(a *App, _ *flag.FlagSet, _ []string) int {
			cfg, err := a.loadConfig()
			if err != nil {
				return a.handle(err)
			}
			store, err := a.openStore(cfg)
			if err != nil {
				return a.handle(err)
			}
			typ := "run"
			if histItems {
				typ = "item"
			}
			raws, err := store.History(typ, max(1, histLimit))
			if err != nil {
				return a.handle(err)
			}
			if a.jsonOut {
				if raws == nil {
					raws = []json.RawMessage{}
				}
				return a.emit(raws)
			}
			if len(raws) == 0 {
				a.printf("No cleanup history yet (state directory %s).\n", store.Dir)
				return ExitOK
			}
			tw := a.table()
			if histItems {
				fmt.Fprintln(tw, "TIME\tACTION\tSIZE\tCATEGORY\tRESOURCE")
				for _, r := range raws {
					var it cleanup.ItemRecord
					if json.Unmarshal(r, &it) == nil {
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", it.At.Local().Format("2006-01-02 15:04"), it.Action, human(it.Bytes), it.Category, it.Resource)
					}
				}
			} else {
				fmt.Fprintln(tw, "TIME\tMODE\tTRIGGER\tUSER\tDELETED\tFREED\tSKIPPED\tFAILED\tRUN")
				for _, r := range raws {
					var run cleanup.RunResult
					if json.Unmarshal(r, &run) == nil {
						freed := human(run.ReclaimedBytes)
						if run.Mode == string(cleanup.ModeDryRun) {
							freed = "(" + human(run.WouldReclaimBytes) + ")"
						}
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%d\t%d\t%s\n", run.StartedAt.Local().Format("2006-01-02 15:04"), run.Mode,
							run.Trigger, run.User, run.Deleted, freed, run.Skipped, run.Failed, run.ID)
					}
				}
			}
			tw.Flush()
			return ExitOK
		}})
}

func safeTotals(res *cleanup.ScanResult, cats []string) (int, int64) {
	n, b := 0, int64(0)
	for _, c := range res.Candidates {
		if c.Classification != cleanup.Safe || c.Category == "docker_logs" {
			continue
		}
		if len(cats) > 0 && !contains(cats, c.Category) {
			continue
		}
		n++
		b += c.RecoverableBytes
	}
	return n, b
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func printScan(a *App, res *cleanup.ScanResult, all bool) {
	tw := a.table()
	fmt.Fprintln(tw, "CATEGORY\tENABLED\tITEMS\tSIZE\tSAFE TO CLEAN\tREVIEW\tIN USE\tPROTECTED")
	for _, c := range res.Categories {
		en := "yes"
		if !c.Enabled {
			en = "no"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%d\t%d\t%d\n", c.Category, en, c.Candidates, human(c.SizeBytes), human(c.RecoverableBytes),
			c.ByClass[cleanup.Review], c.ByClass[cleanup.InUse], c.ByClass[cleanup.Protected])
	}
	tw.Flush()
	if len(res.Candidates) > 0 {
		a.printf("\n")
		tw = a.table()
		fmt.Fprintln(tw, "CLASS\tSIZE\tAGE\tCATEGORY\tRESOURCE\tREASON")
		perCat := map[string]int{}
		hidden := 0
		for _, c := range res.Candidates {
			perCat[c.Category]++
			if !all && perCat[c.Category] > 25 {
				hidden++
				continue
			}
			reason := c.Reason
			if len(c.Protection) > 0 {
				reason += " [" + strings.Join(c.Protection, ",") + "]"
			}
			fmt.Fprintf(tw, "%s\t%s\t%dd\t%s\t%s\t%s\n", c.Classification, human(c.SizeBytes), c.AgeDays, c.Category, c.Resource, reason)
		}
		tw.Flush()
		if hidden > 0 {
			a.printf("… %d more (use --all or --json)\n", hidden)
		}
	}
	a.printf("\nSafe to clean: %s (%d items). Needs review: %s (%d items). Nothing was deleted.\n",
		human(res.RecoverableBytes), res.Totals[cleanup.Safe], human(res.ReviewBytes), res.Totals[cleanup.Review])
	for _, w := range res.Warnings {
		a.printf("note: %s\n", w)
	}
	if res.Truncated {
		a.printf("note: the scan stopped at analysis.max_scan_entries; results are partial\n")
	}
	if res.Omitted > 0 {
		a.printf("note: %d candidate(s) are counted in the totals but not listed\n", res.Omitted)
	}
}
