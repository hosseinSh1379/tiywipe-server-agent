package cli

import (
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/helper"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/install"
)

// helperRun processes the helper's queue once. As root it insists on the production layout: a root-owned
// configuration that is not writable by group or others, request files owned by the agent's user, output readable
// by the agent's group.
func (a *App) helperRun(dir string) int {
	cfgPath := config.Resolve(a.configPath)
	reqUID, outGID := -1, -1
	base := helper.DefaultBase
	// refuse holds a configuration problem: pending requests are then answered as failed (never executed) instead of
	// being left in the spool.
	var refuse error
	if os.Geteuid() == 0 {
		if dir != "" {
			return a.handle(fail(ExitUsage, "--helper-dir is for tests only and is refused as root"))
		}
		u, err := user.Lookup(install.ServiceUser)
		if err != nil {
			return a.handle(fail(ExitConfig, "user %s: %v", install.ServiceUser, err))
		}
		reqUID, _ = strconv.Atoi(u.Uid)
		outGID, _ = strconv.Atoi(u.Gid)
		if fi, err := os.Stat(cfgPath); err != nil {
			refuse = err
		} else if st, ok := statOwner(fi); !ok || st != 0 || fi.Mode().Perm()&0o022 != 0 {
			refuse = fail(ExitPermission, "%s must be owned by root and not writable by group or others", cfgPath)
		}
	} else {
		if dir == "" {
			return a.handle(fail(ExitPermission, "the remote cleanup helper runs as root (started by tidywipe-helper.path)"))
		}
		base = dir
		reqUID = os.Getuid()
	}
	var cfg *config.Config
	if refuse == nil {
		var err error
		if cfg, err = a.loadConfig(); err != nil {
			refuse = err
		}
	}
	if refuse == nil && os.Geteuid() == 0 {
		if ok, err := install.HelperSandboxCurrent("/", cfg); err != nil || !ok {
			refuse = fail(ExitConfig, "the remote_cleanup settings changed since the helper was installed, so its sandbox doesn't match them; "+
				"apply them with: sudo tidywipe agent install --enable-remote-cleanup (or Repair from the TidyWipe desktop)")
		}
	}
	dirs := helper.Dirs{Base: base}
	if err := helper.Init(dirs, outGID); err != nil {
		return a.handle(fmt.Errorf("helper directory: %w", err))
	}
	log := slog.New(slog.NewTextHandler(a.Err, nil))
	logf := func(format string, args ...any) { log.Info(fmt.Sprintf(format, args...)) }
	if refuse != nil {
		p := &helper.Processor{Dirs: dirs, RequestUID: reqUID, OutGID: outGID, Refuse: refuse.Error(), Logf: logf}
		n, _ := p.ProcessAll(a.ctx)
		log.Error("helper refused to run; pending requests answered as failed", "requests", n, "reason", refuse.Error())
		return a.handle(refuse)
	}
	store, err := a.openStore(cfg)
	if err != nil {
		return a.handle(err)
	}
	p := &helper.Processor{Dirs: dirs, Cfg: cfg, NewScanner: cleanup.NewScanner, Audit: store,
		LockPath: store.LockPath(), RequestUID: reqUID, OutGID: outGID, Logf: logf}
	n, err := p.ProcessAll(a.ctx)
	if err != nil {
		return a.handle(err)
	}
	log.Info("helper finished", "requests", n)
	return ExitOK
}

func statOwner(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
