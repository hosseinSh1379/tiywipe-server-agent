package confedit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/install"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/sysexec"
)

// Env is where and how changes are made. Production uses Root "/" and the real systemctl; tests use a temporary
// directory and a fake.
type Env struct {
	Root string
	// Systemctl runs systemctl with args and returns its output. Nil: the real systemctl (only when Root is "/").
	Systemctl func(args ...string) (string, error)
	Euid      func() int
	Now       func() time.Time
	Sleep     func(time.Duration)
	// HealthChecks is how many consecutive "active" answers prove the restarted agent is healthy (default 3, one
	// second apart); HealthTimeout bounds the wait (default 30 s).
	HealthChecks  int
	HealthTimeout time.Duration
	// SkipOwnerChecks disables the root-ownership checks (tests that don't run as root only).
	SkipOwnerChecks bool
}

func (e *Env) defaults() {
	if e.Root == "" {
		e.Root = "/"
	}
	if e.Euid == nil {
		e.Euid = os.Geteuid
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Sleep == nil {
		e.Sleep = time.Sleep
	}
	if e.HealthChecks <= 0 {
		e.HealthChecks = 3
	}
	if e.HealthTimeout <= 0 {
		e.HealthTimeout = 30 * time.Second
	}
	if e.Systemctl == nil {
		e.Systemctl = realSystemctl
	}
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func realSystemctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd, err := sysexec.CommandContext(ctx, "systemctl", args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Error is a refusal or failure with a stable code for the desktop. Codes: not_root, permission, unsafe, busy,
// no_config, conflict, invalid_current, invalid_result, cannot_edit, bad_backup, write_failed, restart_failed
// (rolled back), rollback_failed.
type Error struct {
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Problems []string `json:"problems,omitempty"`
	// Result is set when changes were made and then undone (restart_failed) or couldn't be undone (rollback_failed).
	Result *Result `json:"-"`
}

func (e *Error) Error() string { return e.Message }

func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Result describes an applied change.
type Result struct {
	OK           bool      `json:"ok"`
	Changed      []string  `json:"changed"`
	Backup       string    `json:"backup,omitempty"`
	Restarted    bool      `json:"restarted"`
	Service      string    `json:"service"`
	UnitsUpdated []string  `json:"units_updated"`
	RolledBack   bool      `json:"rolled_back"`
	SHA256       string    `json:"sha256"`
	Snapshot     *Snapshot `json:"snapshot,omitempty"`
}

// current is the configuration file as read, with what's needed to replace it safely.
type current struct {
	path string
	data []byte
	sum  string
	info os.FileInfo
	uid  int
	gid  int
	mode os.FileMode
}

const maxConfigBytes = 1 << 20

func (e *Env) checkDir() *Error {
	dir := e.path(install.ConfigDir)
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return fail("no_config", "%s doesn't exist: the agent isn't installed", install.ConfigDir)
	}
	if err != nil {
		return fail("permission", "%s: %v", install.ConfigDir, err)
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fail("unsafe", "%s isn't a plain directory (a symbolic link?); nothing was changed", install.ConfigDir)
	}
	if !e.SkipOwnerChecks {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return fail("unsafe", "%s must be owned by root and writable only by root; nothing was changed", install.ConfigDir)
		}
	}
	return nil
}

// readCurrent opens the configuration without following symbolic links and checks it is a root-owned regular file.
func (e *Env) readCurrent() (*current, *Error) {
	if err := e.checkDir(); err != nil {
		return nil, err
	}
	p := e.path(config.DefaultPath)
	f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fail("no_config", "%s doesn't exist", config.DefaultPath)
	}
	if errors.Is(err, unix.ELOOP) {
		return nil, fail("unsafe", "%s is a symbolic link; nothing was changed", config.DefaultPath)
	}
	if errors.Is(err, os.ErrPermission) {
		return nil, fail("permission", "reading %s needs administrator rights", config.DefaultPath)
	}
	if err != nil {
		return nil, fail("permission", "%s: %v", config.DefaultPath, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fail("permission", "%s: %v", config.DefaultPath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fail("unsafe", "%s isn't a regular file; nothing was changed", config.DefaultPath)
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	c := &current{path: p, info: fi, mode: fi.Mode().Perm(), uid: -1, gid: -1}
	if st != nil {
		c.uid, c.gid = int(st.Uid), int(st.Gid)
	}
	if !e.SkipOwnerChecks && (st == nil || st.Uid != 0 || st.Nlink != 1 || fi.Mode().Perm()&0o022 != 0) {
		return nil, fail("unsafe", "%s must be a single root-owned file writable only by root; nothing was changed", config.DefaultPath)
	}
	if fi.Size() > maxConfigBytes {
		return nil, fail("invalid_current", "%s is larger than 1 MiB", config.DefaultPath)
	}
	c.data, err = io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fail("permission", "%s: %v", config.DefaultPath, err)
	}
	c.sum = sum(c.data)
	return c, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// prepare checks root, takes the edit lock and reads the current file, verifying it is the one the caller saw.
func (e *Env) prepare(expectSHA string) (*current, func(), *Error) {
	e.defaults()
	if e.Euid() != 0 {
		return nil, nil, fail("not_root", "changing the agent's configuration needs root (run it with sudo)")
	}
	if err := e.checkDir(); err != nil {
		return nil, nil, err
	}
	lock, err := safefs.TryLock(e.path(install.ConfigDir + "/.config-edit.lock"))
	if errors.Is(err, safefs.ErrLocked) {
		return nil, nil, fail("busy", "another configuration change is in progress; try again in a moment")
	}
	if err != nil {
		return nil, nil, fail("write_failed", "lock: %v", err)
	}
	release := lock.Release
	cur, ferr := e.readCurrent()
	if ferr != nil {
		release()
		return nil, nil, ferr
	}
	if expectSHA != "" && !strings.EqualFold(expectSHA, cur.sum) {
		release()
		return nil, nil, fail("conflict", "the configuration was changed on the server after it was read (by someone else, or in another window); nothing was changed. Read it again and review your changes")
	}
	return cur, release, nil
}

// Set applies edits: backup, atomic write, validation, regenerated helper/timer units, agent restart and health
// check, with the previous configuration restored automatically when anything after the write fails. expectSHA is the
// SHA-256 of the file the caller read (protection against concurrent edits; "" skips the check).
func Set(env Env, expectSHA string, edits []Edit, dryRun bool) (*Result, error) {
	cur, release, ferr := env.prepare(expectSHA)
	if ferr != nil {
		return nil, ferr
	}
	defer release()
	out, changed, err := EditText(cur.data, edits)
	if err != nil {
		code := "cannot_edit"
		if _, perr := config.Parse(cur.data); perr != nil {
			code = "invalid_current"
		}
		return nil, fail(code, "%v", err)
	}
	if len(changed) == 0 {
		snap := env.snapshotFrom(cur)
		return &Result{OK: true, Changed: []string{}, UnitsUpdated: []string{}, Service: snap.Service, SHA256: cur.sum, Snapshot: snap}, nil
	}
	newCfg, perr := config.Parse(out)
	if perr == nil {
		perr = newCfg.Validate()
	}
	if perr != nil {
		return nil, invalidResult(perr)
	}
	if dryRun {
		return &Result{OK: true, Changed: changed, UnitsUpdated: []string{}, SHA256: sum(out)}, nil
	}
	return env.commit(cur, out, changed)
}

func invalidResult(err error) *Error {
	e := fail("invalid_result", "the new settings aren't valid; nothing was changed")
	var ve *config.ValidationError
	if errors.As(err, &ve) {
		e.Problems = ve.Problems
	} else {
		e.Problems = []string{err.Error()}
	}
	return e
}

var backupName = regexp.MustCompile(`^config\.yaml\.bak-[0-9]{8}T[0-9]{6}Z(-[0-9]{1,2})?$`)

// Restore replaces the configuration with one of its backups (config.yaml.bak-<time>), through the same steps as Set:
// the current file is backed up first and restored if the agent doesn't come back healthy.
func Restore(env Env, expectSHA, name string) (*Result, error) {
	if !backupName.MatchString(name) {
		return nil, fail("bad_backup", "%q isn't a configuration backup name (config.yaml.bak-<time>)", name)
	}
	cur, release, ferr := env.prepare(expectSHA)
	if ferr != nil {
		return nil, ferr
	}
	defer release()
	p := env.path(install.ConfigDir + "/" + name)
	f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fail("bad_backup", "backup %s can't be opened: %v", name, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxConfigBytes {
		return nil, fail("bad_backup", "backup %s isn't a regular file of at most 1 MiB", name)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !env.SkipOwnerChecks && (!ok || st.Uid != 0) {
		return nil, fail("bad_backup", "backup %s isn't owned by root", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fail("bad_backup", "backup %s: %v", name, err)
	}
	newCfg, perr := config.Parse(data)
	if perr == nil {
		perr = newCfg.Validate()
	}
	if perr != nil {
		e := invalidResult(perr)
		e.Code, e.Message = "bad_backup", "backup "+name+" isn't a valid configuration; nothing was changed"
		return nil, e
	}
	if sum(data) == cur.sum {
		snap := env.snapshotFrom(cur)
		return &Result{OK: true, Changed: []string{}, UnitsUpdated: []string{}, Service: snap.Service, SHA256: cur.sum, Snapshot: snap}, nil
	}
	var changed []string
	if old, err := config.Parse(cur.data); err == nil {
		for _, k := range append(append([]string{}, Editable...), ReadOnly...) {
			a, _ := Get(old, k)
			b, _ := Get(newCfg, k)
			if !reflect.DeepEqual(a, b) {
				changed = append(changed, k)
			}
		}
	}
	if changed == nil {
		changed = []string{}
	}
	return env.commit(cur, data, changed)
}

type unitChange struct {
	name     string
	old, new []byte
}

// commit writes data over the current file and makes the agent use it; on failure it puts everything back.
func (env *Env) commit(cur *current, data []byte, changed []string) (*Result, error) {
	newCfg, err := config.Parse(data)
	if err != nil {
		return nil, invalidResult(err)
	}
	oldCfg, _ := config.Parse(cur.data)
	if oldCfg != nil && newCfg.LocalAPI.AllowNonLoopback != oldCfg.LocalAPI.AllowNonLoopback {
		return nil, fail("cannot_edit", "local_api.allow_non_loopback differs; that change needs a reinstall on the server, not a settings change")
	}
	if newCfg.LocalAPI.AllowNonLoopback && oldCfg != nil && newCfg.LocalAPI.Enabled != oldCfg.LocalAPI.Enabled {
		return nil, fail("cannot_edit", "local_api.allow_non_loopback is true on this server, so turning the local API on or off changes the service's network rules; use Repair after editing it on the server")
	}
	units, uerr := env.unitChanges(newCfg)
	if uerr != nil {
		return nil, uerr
	}
	wasActive := env.state() == "active"
	res := &Result{Changed: changed, UnitsUpdated: []string{}}

	backup, err := env.writeBackup(cur)
	if err != nil {
		return nil, fail("write_failed", "backup of the configuration: %v; nothing was changed", err)
	}
	res.Backup = filepath.Base(backup)
	if err := env.replaceFile(cur, data); err != nil {
		return nil, fail("write_failed", "%v; nothing was changed (backup kept as %s)", err, res.Backup)
	}

	failed := func(stage string, cause error) (*Result, error) {
		rbErr := env.rollback(cur, units, wasActive)
		res.RolledBack = rbErr == nil
		res.Service = env.state()
		if rbErr != nil {
			e := fail("rollback_failed", "%s failed (%v), and restoring the previous configuration also failed (%v). Restore it with: sudo tidywipe config restore --backup %s",
				stage, cause, rbErr, res.Backup)
			e.Result = res
			return nil, e
		}
		res.Snapshot = env.snapshot()
		e := fail("restart_failed", "%s failed (%v); the previous configuration was restored and the agent restarted with it", stage, cause)
		e.Result = res
		return nil, e
	}

	// The file on disk is read back exactly as the agent will read it.
	check, err := config.Load(cur.path)
	if err != nil || !reflect.DeepEqual(stripPath(check), stripPath(newCfg)) {
		return failed("checking the written configuration", errOr(err, "it doesn't read back as written"))
	}
	for i := range units {
		if err := writeAtomic(env.path(install.UnitDir+"/"+units[i].name), units[i].new, 0o644, 0, 0, env.SkipOwnerChecks); err != nil {
			return failed("updating "+units[i].name, err)
		}
		res.UnitsUpdated = append(res.UnitsUpdated, units[i].name)
	}
	if len(units) > 0 {
		if out, err := env.Systemctl("daemon-reload"); err != nil {
			return failed("systemctl daemon-reload", errOr(err, out))
		}
	}
	if wasActive {
		if out, err := env.Systemctl("restart", install.ServiceName); err != nil {
			return failed("restarting the agent", errOr(err, out))
		}
		res.Restarted = true
		if err := env.healthy(); err != nil {
			return failed("the restarted agent", err)
		}
	}
	res.OK = true
	res.Service = env.state()
	res.SHA256 = sum(data)
	res.Snapshot = env.snapshot()
	return res, nil
}

func errOr(err error, msg string) error {
	if err != nil && msg != "" {
		return fmt.Errorf("%v: %s", err, firstLine(msg))
	}
	if err != nil {
		return err
	}
	return errors.New(msg)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func stripPath(c *config.Config) *config.Config {
	cp := *c
	cp.Path = ""
	return &cp
}

func (env *Env) state() string {
	out, _ := env.Systemctl("is-active", install.ServiceName)
	s := strings.TrimSpace(firstLine(out))
	if s == "" {
		return "unknown"
	}
	return s
}

// healthy waits until the agent reports active HealthChecks times in a row (a crash loop shows activating/failed).
func (env *Env) healthy() error {
	deadline := env.Now().Add(env.HealthTimeout)
	ok := 0
	last := ""
	for {
		last = env.state()
		switch last {
		case "active":
			ok++
			if ok >= env.HealthChecks {
				return nil
			}
		case "failed":
			return errors.New("the agent service failed to start")
		default:
			ok = 0
		}
		if !env.Now().Before(deadline) {
			return fmt.Errorf("the agent service didn't stay running (last state: %s)", last)
		}
		env.Sleep(time.Second)
	}
}

// unitChanges lists the installed units derived from the configuration whose content would change: the helper's
// sandbox (writable scopes from remote_cleanup) and the automatic cleanup units. Units that aren't installed are
// never created here.
func (env *Env) unitChanges(cfg *config.Config) ([]unitChange, *Error) {
	var out []unitChange
	add := func(name, want string) *Error {
		p := env.path(install.UnitDir + "/" + name)
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fail("write_failed", "%s: %v", name, err)
		}
		if !fi.Mode().IsRegular() {
			return fail("unsafe", "%s isn't a regular file; nothing was changed", p)
		}
		old, err := os.ReadFile(p)
		if err != nil {
			return fail("write_failed", "%s: %v", name, err)
		}
		if string(old) != want {
			out = append(out, unitChange{name, old, []byte(want)})
		}
		return nil
	}
	hs, hp := install.HelperUnits(cfg)
	if _, err := os.Lstat(env.path(install.UnitDir + "/" + install.HelperService)); err == nil {
		if e := add(install.HelperService, hs); e != nil {
			return nil, e
		}
		if e := add(install.HelperPath, hp); e != nil {
			return nil, e
		}
	}
	cs, ct := install.CleanupUnits(cfg)
	if _, err := os.Lstat(env.path(install.UnitDir + "/" + install.CleanupTimer)); err == nil {
		if e := add(install.CleanupService, cs); e != nil {
			return nil, e
		}
		if e := add(install.CleanupTimer, ct); e != nil {
			return nil, e
		}
	}
	return out, nil
}

func (env *Env) writeBackup(cur *current) (string, error) {
	base := cur.path + ".bak-" + env.Now().UTC().Format("20060102T150405Z")
	name := base
	for i := 2; ; i++ {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, cur.mode)
		if errors.Is(err, os.ErrExist) && i < 100 {
			name = fmt.Sprintf("%s-%d", base, i)
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := f.Write(cur.data); err != nil {
			f.Close()
			os.Remove(name)
			return "", err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			os.Remove(name)
			return "", err
		}
		if cur.uid >= 0 {
			_ = f.Chown(cur.uid, cur.gid)
		}
		_ = f.Chmod(cur.mode)
		if err := f.Close(); err != nil {
			return "", err
		}
		return name, nil
	}
}

// replaceFile atomically replaces the configuration, after checking it is still the file that was read.
func (env *Env) replaceFile(cur *current, data []byte) error {
	now, err := os.Lstat(cur.path)
	if err != nil || !os.SameFile(now, cur.info) || now.ModTime() != cur.info.ModTime() || now.Size() != cur.info.Size() {
		return errors.New("the configuration changed while it was being edited")
	}
	return writeAtomic(cur.path, data, cur.mode, cur.uid, cur.gid, env.SkipOwnerChecks)
}

// writeAtomic writes a new file next to path and renames it over path (same directory, so the rename is atomic),
// with the given mode and owner, and syncs file and directory.
func writeAtomic(path string, data []byte, mode os.FileMode, uid, gid int, skipOwner bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if uid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil && !skipOwner {
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func (env *Env) rollback(cur *current, units []unitChange, wasActive bool) error {
	var errs []string
	if err := writeAtomic(cur.path, cur.data, cur.mode, cur.uid, cur.gid, env.SkipOwnerChecks); err != nil {
		errs = append(errs, "configuration: "+err.Error())
	}
	for _, u := range units {
		if err := writeAtomic(env.path(install.UnitDir+"/"+u.name), u.old, 0o644, 0, 0, env.SkipOwnerChecks); err != nil {
			errs = append(errs, u.name+": "+err.Error())
		}
	}
	if len(units) > 0 {
		if out, err := env.Systemctl("daemon-reload"); err != nil {
			errs = append(errs, "daemon-reload: "+errOr(err, out).Error())
		}
	}
	if wasActive {
		if out, err := env.Systemctl("restart", install.ServiceName); err != nil {
			errs = append(errs, "restart: "+errOr(err, out).Error())
		} else if err := env.healthy(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ---- reading ------------------------------------------------------------------------------------------------------

// Snapshot is what `tidywipe config get --json` reports: the server's actual values, never assumed ones.
type Snapshot struct {
	Schema                    int             `json:"schema"`
	Path                      string          `json:"path"`
	SHA256                    string          `json:"sha256"`
	Valid                     bool            `json:"valid"`
	Error                     string          `json:"error,omitempty"`
	Problems                  []string        `json:"problems,omitempty"`
	Values                    map[string]any  `json:"values"`
	Present                   []string        `json:"present"`
	Editable                  []string        `json:"editable"`
	ReadOnly                  []string        `json:"read_only"`
	Kinds                     map[string]Kind `json:"kinds"`
	IgnoredLegacyKeys         []string        `json:"ignored_legacy_keys"`
	HelperInstalled           bool            `json:"helper_installed"`
	HelperSandboxCurrent      bool            `json:"helper_sandbox_current"`
	AutoCleanupTimerInstalled bool            `json:"auto_cleanup_timer_installed"`
	Service                   string          `json:"service"`
	Backups                   []Backup        `json:"backups"`
}

type Backup struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Time string `json:"time"`
}

// Get reads the configuration for display. It needs only read access to the file (root, or a member of its group).
func Read(env Env) (*Snapshot, error) {
	env.defaults()
	cur, err := env.readCurrent()
	if err != nil {
		return nil, err
	}
	return env.snapshotFrom(cur), nil
}

func (env *Env) snapshot() *Snapshot {
	cur, err := env.readCurrent()
	if err != nil {
		return nil
	}
	return env.snapshotFrom(cur)
}

func (env *Env) snapshotFrom(cur *current) *Snapshot {
	s := &Snapshot{Schema: 1, Path: config.DefaultPath, SHA256: cur.sum, Editable: Editable, ReadOnly: ReadOnly,
		Kinds: map[string]Kind{}, Present: []string{}, IgnoredLegacyKeys: []string{}, Backups: []Backup{}}
	for _, k := range append(append([]string{}, Editable...), ReadOnly...) {
		s.Kinds[k], _ = KindOf(k)
	}
	cfg, err := config.Parse(cur.data)
	if err != nil {
		s.Error = err.Error()
	} else {
		s.Values = map[string]any{}
		for k := range s.Kinds {
			s.Values[k], _ = Get(cfg, k)
		}
		s.IgnoredLegacyKeys = append(s.IgnoredLegacyKeys, cfg.Deprecated()...)
		if verr := cfg.Validate(); verr != nil {
			var ve *config.ValidationError
			if errors.As(verr, &ve) {
				s.Problems = ve.Problems
			} else {
				s.Problems = []string{verr.Error()}
			}
		} else {
			s.Valid = true
		}
		s.Present = presentKeys(cur.data, s.Kinds)
		if _, err := os.Lstat(env.path(install.UnitDir + "/" + install.HelperService)); err == nil {
			s.HelperInstalled = true
			s.HelperSandboxCurrent, _ = install.HelperSandboxCurrent(env.Root, cfg)
		}
	}
	if _, err := os.Lstat(env.path(install.UnitDir + "/" + install.CleanupTimer)); err == nil {
		s.AutoCleanupTimerInstalled = true
	}
	s.Service = env.state()
	if entries, err := os.ReadDir(env.path(install.ConfigDir)); err == nil {
		for _, e := range entries {
			if !backupName.MatchString(e.Name()) || !e.Type().IsRegular() {
				continue
			}
			if fi, err := e.Info(); err == nil {
				s.Backups = append(s.Backups, Backup{Name: e.Name(), Size: fi.Size(), Time: fi.ModTime().UTC().Format(time.RFC3339)})
			}
		}
		sort.Slice(s.Backups, func(i, j int) bool { return s.Backups[i].Name > s.Backups[j].Name })
		if len(s.Backups) > 20 {
			s.Backups = s.Backups[:20]
		}
	}
	return s
}

// presentKeys lists which known settings are written in the file (the others have their built-in defaults).
func presentKeys(data []byte, known map[string]Kind) []string {
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
		return []string{}
	}
	var out []string
	var walk func(n *yaml.Node, prefix string)
	walk = func(n *yaml.Node, prefix string) {
		if n.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := prefix + n.Content[i].Value
			if _, ok := known[key]; ok {
				out = append(out, key)
			}
			walk(n.Content[i+1], key+".")
		}
	}
	walk(doc.Content[0], "")
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}
