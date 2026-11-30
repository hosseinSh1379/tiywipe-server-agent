// Package cli implements the `tidywipe` command line.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
)

// Exit codes (documented in docs/CLI.md).
const (
	ExitOK         = 0
	ExitWarning    = 1
	ExitCritical   = 2
	ExitError      = 3
	ExitUsage      = 4
	ExitConfig     = 5
	ExitPermission = 6
	ExitNetwork    = 7
	ExitBusy       = 8
)

// App carries the I/O streams and global options of one invocation.
type App struct {
	Out, Err io.Writer
	In       io.Reader
	// IsTTY reports whether stdin is an interactive terminal (replaceable in tests).
	IsTTY func() bool

	configPath string
	jsonOut    bool
	timeout    time.Duration
	ctx        context.Context
}

type command struct {
	name    string // "scan", "disk analyze", ...
	summary string
	usage   string // arguments after the name
	help    string
	run     func(a *App, fs *flag.FlagSet, args []string) int
	flags   func(fs *flag.FlagSet)
}

var commands []*command

func register(c *command) { commands = append(commands, c) }

// exitError carries an exit code with a message.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func fail(code int, format string, a ...any) error {
	return &exitError{code, fmt.Sprintf(format, a...)}
}

// Main runs the CLI and returns the exit code.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a := &App{Out: stdout, Err: stderr, In: stdin, IsTTY: stdinIsTTY}
	return a.Run(args)
}

func (a *App) Run(args []string) int {
	// Global flags may appear before the command.
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch {
		case args[0] == "-h" || args[0] == "--help":
			a.printHelp()
			return ExitOK
		case args[0] == "--version" || args[0] == "-v":
			args = []string{"version"}
		default:
			n, ok := a.globalFlag(args)
			if !ok {
				fmt.Fprintf(a.Err, "tidywipe: unknown option %s\nRun 'tidywipe help' for usage.\n", args[0])
				return ExitUsage
			}
			args = args[n:]
		}
	}
	if len(args) == 0 {
		a.printHelp()
		return ExitUsage
	}
	cmd, rest := lookup(args)
	if cmd == nil {
		if subs := subcommands(args[0]); len(subs) > 0 {
			// A command group ("disk", "agent", "config", ...) without a valid subcommand: list its subcommands.
			w := a.Err
			code := ExitUsage
			if len(args) == 1 || args[1] == "-h" || args[1] == "--help" || args[1] == "help" {
				w, code = a.Out, ExitOK
				if len(args) == 1 {
					w, code = a.Err, ExitUsage
				}
			} else {
				fmt.Fprintf(w, "tidywipe: unknown command %q\n", args[0]+" "+args[1])
			}
			fmt.Fprintf(w, "Usage: tidywipe %s <subcommand> [options]\n\nSubcommands:\n", args[0])
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			for _, c := range subs {
				fmt.Fprintf(tw, "  %s\t%s\n", c.name, c.summary)
			}
			tw.Flush()
			return code
		}
		fmt.Fprintf(a.Err, "tidywipe: unknown command %q\nRun 'tidywipe help' for the list of commands.\n", strings.Join(args[:min(2, len(args))], " "))
		return ExitUsage
	}
	fs := flag.NewFlagSet("tidywipe "+cmd.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.configPath, "config", a.configPath, "configuration file")
	fs.BoolVar(&a.jsonOut, "json", a.jsonOut, "JSON output")
	fs.DurationVar(&a.timeout, "timeout", a.timeout, "overall time limit, e.g. 30s or 5m")
	if cmd.flags != nil {
		cmd.flags(fs)
	}
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			a.printCommandHelp(cmd, fs)
			return ExitOK
		}
		fmt.Fprintf(a.Err, "tidywipe %s: %v\nRun 'tidywipe %s --help' for usage.\n", cmd.name, err, cmd.name)
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if a.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.timeout)
		defer cancel()
	}
	a.ctx = ctx
	return cmd.run(a, fs, fs.Args())
}

func (a *App) globalFlag(args []string) (int, bool) {
	name, val, hasVal := strings.Cut(strings.TrimLeft(args[0], "-"), "=")
	next := func() (string, int, bool) {
		if hasVal {
			return val, 1, true
		}
		if len(args) < 2 {
			return "", 0, false
		}
		return args[1], 2, true
	}
	switch name {
	case "json":
		a.jsonOut = true
		return 1, true
	case "config":
		v, n, ok := next()
		a.configPath = v
		return n, ok
	case "timeout":
		v, n, ok := next()
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, false
		}
		a.timeout = d
		return n, ok
	}
	return 0, false
}

// subcommands returns the commands of a group such as "disk" or "agent".
func subcommands(group string) []*command {
	var out []*command
	for _, c := range commands {
		if strings.HasPrefix(c.name, group+" ") {
			out = append(out, c)
		}
	}
	return out
}

func lookup(args []string) (*command, []string) {
	if len(args) >= 2 {
		for _, c := range commands {
			if c.name == args[0]+" "+args[1] {
				return c, args[2:]
			}
		}
	}
	for _, c := range commands {
		if c.name == args[0] {
			return c, args[1:]
		}
	}
	return nil, nil
}

// handle converts an error into output and an exit code.
func (a *App) handle(err error) int {
	if err == nil {
		return ExitOK
	}
	code := classify(err)
	if a.jsonOut {
		_ = json.NewEncoder(a.Out).Encode(map[string]any{"error": err.Error(), "exit_code": code})
	} else {
		fmt.Fprintf(a.Err, "tidywipe: %v\n", err)
	}
	return code
}

func classify(err error) int {
	var ee *exitError
	var ve *config.ValidationError
	switch {
	case errors.As(err, &ee):
		return ee.code
	case errors.As(err, &ve), errors.Is(err, config.ErrNotFound):
		return ExitConfig
	case errors.Is(err, safefs.ErrLocked):
		return ExitBusy
	case errors.Is(err, os.ErrPermission):
		return ExitPermission
	case errors.Is(err, context.DeadlineExceeded):
		return ExitError
	}
	return ExitError
}

func (a *App) loadConfig() (*config.Config, error) {
	cfg, err := config.Load(config.Resolve(a.configPath))
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (a *App) openStore(cfg *config.Config) (*state.Store, error) {
	return state.Open(state.ResolveDir(cfg.Agent.StateDir, config.DefaultStateDir))
}

// emit writes v as indented JSON.
func (a *App) emit(v any) int {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return ExitError
	}
	return ExitOK
}

func (a *App) table() *tabwriter.Writer { return tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0) }

func (a *App) printf(format string, args ...any) { fmt.Fprintf(a.Out, format, args...) }

func (a *App) confirm(prompt string) bool {
	fmt.Fprint(a.Out, prompt)
	line, _ := bufio.NewReader(a.In).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}

// stdinIsTTY reports whether stdin is a terminal (a character device such as /dev/null is not).
func stdinIsTTY() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	return err == nil
}

// ---- help -----------------------------------------------------------------------------------------------------

func (a *App) printHelp() {
	a.printf(`tidywipe — server monitoring and safe cleanup agent for Linux

Usage:
  tidywipe <command> [options]

Commands:
`)
	tw := a.table()
	for _, c := range commands {
		fmt.Fprintf(tw, "  %s\t%s\n", c.name, c.summary)
	}
	tw.Flush()
	a.printf(`
Global options:
  --config FILE     configuration file (default: $TIDYWIPE_CONFIG, then %s, then built-in defaults)
  --json            machine-readable JSON output
  --timeout DUR     overall time limit (e.g. 30s, 5m)

Nothing is deleted unless you run 'tidywipe cleanup --safe' or '--interactive' (or opt in to automatic cleanup).
Run 'tidywipe <command> --help' for details. Exit codes: 0 ok, 1 warning, 2 critical, 3 error, 4 usage,
5 configuration, 6 permission, 7 network, 8 another cleanup is running.
`, config.DefaultPath)
}

func (a *App) printCommandHelp(c *command, fs *flag.FlagSet) {
	a.printf("Usage: tidywipe %s %s\n\n%s\n", c.name, c.usage, c.summary)
	if c.help != "" {
		a.printf("\n%s\n", strings.TrimSpace(c.help))
	}
	a.printf("\nOptions:\n")
	var lines []string
	fs.VisitAll(func(f *flag.Flag) {
		name, usage := flag.UnquoteUsage(f)
		if name != "" {
			name = " " + name
		}
		lines = append(lines, fmt.Sprintf("  --%s%s\t%s", f.Name, name, usage))
	})
	sort.Strings(lines)
	tw := a.table()
	for _, l := range lines {
		fmt.Fprintln(tw, l)
	}
	tw.Flush()
}

func init() {
	register(&command{name: "help", summary: "Show help for a command", usage: "[command]",
		run: func(a *App, fs *flag.FlagSet, args []string) int {
			if len(args) == 0 {
				a.printHelp()
				return ExitOK
			}
			c, _ := lookup(args)
			if c == nil {
				fmt.Fprintf(a.Err, "tidywipe: unknown command %q\n", strings.Join(args, " "))
				return ExitUsage
			}
			f := flag.NewFlagSet(c.name, flag.ContinueOnError)
			f.String("config", "", "configuration file")
			f.Bool("json", false, "JSON output")
			f.Duration("timeout", 0, "overall time limit, e.g. 30s or 5m")
			if c.flags != nil {
				c.flags(f)
			}
			a.printCommandHelp(c, f)
			return ExitOK
		}})
}

// stringList is a repeatable, comma-separated flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 5; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < 0:
		return t.Local().Format("2006-01-02 15:04")
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1fh ago", d.Hours())
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func duration(sec int64) string {
	d := time.Duration(sec) * time.Second
	days := int(d.Hours()) / 24
	h := int(d.Hours()) % 24
	m := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, h, m)
	}
	return fmt.Sprintf("%dh %dm", h, m)
}
