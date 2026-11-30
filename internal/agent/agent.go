// Package agent is the long-running service (`tidywipe agent run`). It samples metrics into bounded local history,
// runs the periodic read-only cleanup scan and, when enabled, serves the local API to paired desktops. It makes no
// outbound network connections and never deletes anything itself: deletion only happens through `tidywipe cleanup`
// or the root helper.
package agent

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/helper"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/localapi"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/monitor"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/version"
)

type Agent struct {
	Cfg       *config.Config
	Store     *state.Store
	Collector *monitor.Collector
	Log       *slog.Logger
	Now       func() time.Time
	// Scan runs the periodic read-only cleanup scan (replaceable in tests).
	Scan func(ctx context.Context, cfg *config.Config) (*cleanup.ScanResult, error)
	// HelperDir is the privileged helper's directory (default /var/lib/tidywipe-helper).
	HelperDir string

	status state.Status
}

func New(cfg *config.Config, store *state.Store, log *slog.Logger) *Agent {
	a := &Agent{Cfg: cfg, Store: store, Collector: monitor.NewCollector(cfg.Services.Watch), Log: log, Now: time.Now}
	a.Scan = func(ctx context.Context, c *config.Config) (*cleanup.ScanResult, error) {
		sc := cleanup.NewScanner(c)
		sc.MaxKept = 1 // only totals are kept; bounded memory for any number of candidates
		return sc.Scan(ctx)
	}
	return a
}

// HelperClient returns the client for the root helper's spool.
func (a *Agent) HelperClient() *helper.Client {
	base := a.HelperDir
	if base == "" {
		base = helper.DefaultBase
	}
	return &helper.Client{Dirs: helper.Dirs{Base: base}, Now: a.Now}
}

// Run blocks until ctx is cancelled (SIGTERM/SIGINT), then saves its status and returns.
func (a *Agent) Run(ctx context.Context) error {
	prev, _ := a.Store.LoadStatus()
	a.status = state.Status{PID: os.Getpid(), Version: version.Version, StartedAt: a.Now().UTC()}
	if prev != nil {
		a.status.LastScanAt = prev.LastScanAt
		a.status.LastScanRecoverable = prev.LastScanRecoverable
	}
	if d := a.Cfg.Deprecated(); len(d) > 0 {
		a.Log.Warn("ignoring configuration keys from agent versions before 1.0 (this version never contacts a backend)", "keys", d)
	}
	a.Log.Info("agent started", "version", version.Version, "state_dir", a.Store.Dir,
		"monitoring_interval_s", a.Cfg.Agent.MonitoringIntervalSeconds, "local_api", a.Cfg.LocalAPI.Enabled)

	if a.Cfg.LocalAPI.Enabled {
		if err := a.startAPI(ctx); err != nil {
			// Monitoring keeps working; the owner sees the error in `tidywipe agent status` and the journal.
			a.status.LastError = "local API: " + err.Error()
			a.Log.Error("local API not started", "error", err)
		}
	}

	nextScan := a.Now().Add(5 * time.Minute)
	if !a.status.LastScanAt.IsZero() {
		if due := a.status.LastScanAt.Add(time.Duration(a.Cfg.Agent.ScanIntervalHours) * time.Hour); due.After(nextScan) {
			nextScan = due
		}
	}
	for {
		a.sample(ctx)
		if !a.Now().Before(nextScan) {
			a.scan(ctx)
			nextScan = a.Now().Add(time.Duration(a.Cfg.Agent.ScanIntervalHours) * time.Hour)
		}
		a.status.UpdatedAt = a.Now().UTC()
		if err := a.Store.SaveStatus(a.status); err != nil {
			a.Log.Warn("could not save status", "error", err)
		}
		select {
		case <-ctx.Done():
			a.Log.Info("agent stopping")
			a.status.UpdatedAt = time.Now().UTC()
			a.status.PID = 0
			a.status.LocalAPI = ""
			_ = a.Store.SaveStatus(a.status)
			return nil
		case <-time.After(time.Duration(a.Cfg.Agent.MonitoringIntervalSeconds) * time.Second):
		}
	}
}

func (a *Agent) startAPI(ctx context.Context) error {
	srv, err := localapi.New(a.Cfg, a.Store, a.Collector, a.HelperClient(), a.Log)
	if err != nil {
		return err
	}
	ln, err := localapi.Listen(a.Cfg)
	if err != nil {
		return err
	}
	a.status.LocalAPI = ln.Addr().String()
	a.Log.Info("local API listening (mutual TLS, paired desktops only)", "address", ln.Addr().String(),
		"server_fingerprint", srv.ServerFingerprint(), "cleanup_enabled", a.Cfg.RemoteCleanup.Enabled)
	go func() {
		if err := srv.Serve(ctx, ln); err != nil {
			a.Log.Error("local API stopped", "error", err)
		}
	}()
	return nil
}

// Sample converts a snapshot to the compact sample format (root filesystem for disk numbers).
func Sample(s *monitor.Snapshot) state.Sample {
	out := state.Sample{At: s.At, CPUPercent: s.CPU.Percent, Load1: s.CPU.Load1, MemUsedBytes: s.Memory.UsedBytes,
		MemTotalBytes: s.Memory.TotalBytes, SwapUsedBytes: s.Memory.SwapUsedBytes, SwapTotalBytes: s.Memory.SwapTotalBytes,
		NetRxBytes: s.Network.RxBytes, NetTxBytes: s.Network.TxBytes}
	if r := monitor.Root(s.Filesystems, "/"); r != nil {
		// Capacity is used + available (what df's Use% is based on; root-reserved blocks are excluded).
		out.DiskUsedBytes, out.DiskTotalBytes, out.InodesUsedPercent = r.UsedBytes, r.UsedBytes+r.FreeBytes, r.InodesUsedPercent
	}
	return out
}

func (a *Agent) sample(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	snap, err := a.Collector.Collect(cctx)
	if err != nil {
		a.status.LastError = "collect: " + err.Error()
		a.Log.Warn("metric collection failed", "error", err)
		return
	}
	if err := a.Store.AppendMetric(Sample(snap), a.Cfg.Agent.MetricHistorySize); err != nil {
		a.Log.Warn("could not store metric", "error", err)
	}
	a.status.LastSampleAt = snap.At
}

func (a *Agent) scan(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, time.Duration(a.Cfg.Cleanup.MaxDurationSeconds)*time.Second)
	defer cancel()
	res, err := a.Scan(cctx, a.Cfg)
	a.status.LastScanAt = a.Now().UTC()
	if err != nil || res == nil {
		a.Log.Warn("periodic scan failed", "error", err)
		return
	}
	total := 0
	for _, n := range res.Totals {
		total += n
	}
	a.status.LastScanRecoverable = res.RecoverableBytes
	a.Log.Info("periodic scan finished (read-only)", "candidates", total, "recoverable_bytes", res.RecoverableBytes)
}
