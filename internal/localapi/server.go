package localapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"

	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cleanup"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/helper"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/maintenance"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/monitor"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/sysexec"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/version"
)

// APIVersion is the local API's major version (the /v1 prefix). Additive changes keep it.
const APIVersion = 1

const (
	maxBody       = 4 << 10
	ratePerSecond = 10
	rateBurst     = 30
)

type ctxKey struct{}

// Server serves the local API. Create it with New.
type Server struct {
	Cfg       *config.Config
	Store     *state.Store
	Collector *monitor.Collector
	Helper    *helper.Client
	Clients   *Clients
	Log       *slog.Logger
	Now       func() time.Time
	// Run executes read-only system tools (log analysis, update check); replaceable in tests.
	Run cleanup.Runner

	identity  tls.Certificate
	heavy     chan struct{} // one expensive read-only analysis at a time
	jobMu     sync.Mutex
	jobs      map[string]time.Time // jobs submitted by this process (only these can be queried or cancelled)
	withdrawn map[string]bool      // jobs the helper never picked up, withdrawn from the spool (they can't run any more)
	limiter   *limiter
}

// New loads (or creates) the server identity from the state directory.
func New(cfg *config.Config, store *state.Store, collector *monitor.Collector, h *helper.Client, log *slog.Logger) (*Server, error) {
	id, err := LoadOrCreateIdentity(store.Dir, time.Now())
	if err != nil {
		return nil, err
	}
	return &Server{Cfg: cfg, Store: store, Collector: collector, Helper: h, Clients: &Clients{Path: cfg.LocalAPI.ClientsFile},
		Log: log, Now: time.Now, Run: cleanup.RunCommand, identity: id, heavy: make(chan struct{}, 1),
		jobs: map[string]time.Time{}, withdrawn: map[string]bool{}, limiter: newLimiter(ratePerSecond, rateBurst)}, nil
}

// ServerFingerprint is what the owner compares in the desktop when pairing.
func (s *Server) ServerFingerprint() string { return Fingerprint(s.identity.Certificate[0]) }

// TLSConfig: TLS 1.3 only, a client certificate is required and must be pinned in the clients file and currently valid.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.identity},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("client certificate required")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return errors.New("unreadable client certificate")
			}
			if now := s.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return errors.New("client certificate is not currently valid")
			}
			c, err := s.Clients.Lookup(Fingerprint(raw[0]))
			if err != nil {
				s.Log.Error("paired desktop list is unusable; refusing every client", "error", err)
				return errors.New("pairing list unavailable")
			}
			if c == nil {
				return errors.New("this desktop is not paired with the agent")
			}
			return nil
		},
	}
}

// Listen opens the configured address after validating it again (loopback unless explicitly allowed).
func Listen(cfg *config.Config) (net.Listener, error) {
	if err := config.ValidateListen(cfg.LocalAPI.Listen, cfg.LocalAPI.AllowNonLoopback); err != nil {
		return nil, err
	}
	return net.Listen("tcp", cfg.LocalAPI.Listen)
}

// Serve runs until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler: s.Handler(), TLSConfig: s.TLSConfig(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 10 * time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug), // handshake failures are noisy, keep them at debug
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Handler routes /v1. Every request must come from a currently paired desktop (checked again per request, so an
// unpaired desktop is refused even on a kept-alive connection).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", s.info)
	mux.HandleFunc("GET /v1/status", s.status)
	mux.HandleFunc("GET /v1/metrics", s.metrics)
	mux.HandleFunc("GET /v1/disk", s.disk)
	mux.HandleFunc("GET /v1/logs", s.logs)
	mux.HandleFunc("GET /v1/updates", s.updates)
	mux.HandleFunc("GET /v1/history", s.history)
	mux.HandleFunc("GET /v1/cleanup", s.cleanupInfo)
	mux.HandleFunc("POST /v1/cleanup/scan", s.cleanupScan)
	mux.HandleFunc("POST /v1/cleanup/run", s.cleanupRun)
	mux.HandleFunc("POST /v1/cleanup/rotate-logs/preview", s.rotatePreview)
	mux.HandleFunc("POST /v1/cleanup/rotate-logs", s.rotateLogs)
	mux.HandleFunc("GET /v1/jobs/{id}", s.job)
	mux.HandleFunc("POST /v1/jobs/{id}/cancel", s.cancelJob)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeErr(w, http.StatusUnauthorized, "client_certificate_required")
			return
		}
		c, err := s.Clients.Lookup(Fingerprint(r.TLS.PeerCertificates[0].Raw))
		if err != nil || c == nil {
			writeErr(w, http.StatusForbidden, "not_paired")
			return
		}
		if !s.limiter.allow(s.Now()) {
			writeErr(w, http.StatusTooManyRequests, "rate_limited")
			return
		}
		if r.Header.Get("Origin") != "" {
			writeErr(w, http.StatusForbidden, "browser_requests_refused") // no CORS: this API is not for web pages
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c.Name)))
	})
}

// ---- read-only ----------------------------------------------------------------------------------------------

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"api_version": APIVersion, "agent_version": version.Version, "server_fingerprint": s.ServerFingerprint(),
		"cleanup": s.cleanupState(),
	})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	snap, err := s.Collector.Collect(ctx)
	if err != nil && snap == nil {
		writeErr(w, http.StatusInternalServerError, "collect_failed")
		return
	}
	history, _ := s.Store.Metrics(0)
	findings := maintenance.Health(s.Cfg, snap, history)
	st, _ := s.Store.LoadStatus()
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": snap, "health": maintenance.Worst(findings), "findings": findings, "agent": st})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	limit, ok := intParam(r, "limit", 1440, 1, 20160)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_limit")
		return
	}
	m, err := s.Store.Metrics(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "metrics_unavailable")
		return
	}
	if m == nil {
		m = []state.Sample{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"samples": m})
}

// disk analyzes one directory tree (names and sizes only; file contents are never read).
func (s *Server) disk(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		path = "/"
	}
	if err := validateAnalysisPath(path); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_path")
		return
	}
	top, ok := intParam(r, "top", 20, 1, 200)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_top")
		return
	}
	s.withHeavy(w, r, 5*time.Minute, func(ctx context.Context) (any, error) {
		return maintenance.AnalyzeDir(ctx, path, s.Cfg.Analysis.MaxScanEntries, s.Cfg.Analysis.MaxDepth, top)
	})
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	s.withHeavy(w, r, 2*time.Minute, func(ctx context.Context) (any, error) { return maintenance.AnalyzeLogs(ctx, s.Cfg, s.Run) })
}

func (s *Server) updates(w http.ResponseWriter, r *http.Request) {
	s.withHeavy(w, r, 2*time.Minute, func(ctx context.Context) (any, error) {
		return maintenance.CheckUpdates(ctx, s.Run, sysexec.LookPath, "/var/run/reboot-required"), nil
	})
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	limit, ok := intParam(r, "limit", 20, 1, 200)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_limit")
		return
	}
	h, err := s.Store.History("run", limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "history_unavailable")
		return
	}
	if h == nil {
		h = []json.RawMessage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": h})
}

// ---- privileged (through the root helper; off unless remote_cleanup.enabled) -------------------------------------

type cleanupState struct {
	Enabled           bool     `json:"enabled"`
	HelperInstalled   bool     `json:"helper_installed"`
	AllowedCategories []string `json:"allowed_categories"`
	MaxScanAgeMinutes int      `json:"max_scan_age_minutes"`
	ManualSelection   bool     `json:"manual_selection"`
	LogRotation       bool     `json:"log_rotation"`
}

// Confirmation words of a cleanup request. confirm is always required; the other two only for REVIEW_REQUIRED
// items selected one by one (advanced manual cleanup).
const (
	confirmDelete   = "delete"
	confirmReview   = "delete-reviewed"
	confirmHighRisk = "delete-high-risk"
	confirmRotate   = "rotate-logs"
)

func (s *Server) cleanupState() cleanupState {
	rc := s.Cfg.RemoteCleanup
	st := cleanupState{Enabled: rc.Enabled && s.Cfg.Cleanup.Enabled, AllowedCategories: []string{}, MaxScanAgeMinutes: rc.MaxScanAgeMinutes}
	if st.Enabled {
		st.HelperInstalled = s.Helper != nil && s.Helper.Installed()
		st.AllowedCategories = slices.Clone(rc.AllowedCategories)
		st.ManualSelection = rc.AllowManualSelection
		st.LogRotation = rc.AllowLogRotation
	}
	return st
}

func (s *Server) cleanupInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.cleanupState())
}

func (s *Server) cleanupReady(w http.ResponseWriter) bool {
	st := s.cleanupState()
	if !st.Enabled {
		writeErr(w, http.StatusForbidden, "cleanup_disabled")
		return false
	}
	if !st.HelperInstalled {
		writeErr(w, http.StatusServiceUnavailable, "helper_not_installed")
		return false
	}
	return true
}

func (s *Server) cleanupScan(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) || !s.cleanupReady(w) {
		return
	}
	s.submit(w, r, &helper.Request{Version: 1, JobID: helper.NewJobID(), Op: helper.OpScan})
}

func (s *Server) cleanupRun(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ScanID          string   `json:"scan_id"`
		Categories      []string `json:"categories"`
		Confirm         string   `json:"confirm"`
		Items           []string `json:"items"`
		ConfirmReview   string   `json:"confirm_review"`
		ConfirmHighRisk string   `json:"confirm_high_risk"`
	}
	if !decode(w, r, &body) || !s.cleanupReady(w) {
		return
	}
	if body.Confirm != confirmDelete || (body.ConfirmReview != "" && body.ConfirmReview != confirmReview) ||
		(body.ConfirmHighRisk != "" && body.ConfirmHighRisk != confirmHighRisk) {
		writeErr(w, http.StatusBadRequest, "confirmation_required")
		return
	}
	if (body.ConfirmReview != "" || body.ConfirmHighRisk != "") && !s.Cfg.RemoteCleanup.AllowManualSelection {
		writeErr(w, http.StatusForbidden, "manual_selection_disabled")
		return
	}
	for _, c := range body.Categories {
		if !slices.Contains(s.Cfg.RemoteCleanup.AllowedCategories, c) {
			writeErr(w, http.StatusForbidden, "category_not_allowed")
			return
		}
	}
	req := &helper.Request{Version: 1, JobID: helper.NewJobID(), Op: helper.OpCleanup, ScanID: body.ScanID, Categories: body.Categories,
		Items: body.Items, ConfirmReview: body.ConfirmReview == confirmReview, ConfirmHighRisk: body.ConfirmHighRisk == confirmHighRisk}
	if err := req.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request")
		return
	}
	s.submit(w, r, req)
}

// rotatePreview queues the read-only "which service logs can be rotated" check (remote_cleanup.allow_log_rotation).
func (s *Server) rotatePreview(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) || !s.cleanupReady(w) {
		return
	}
	if !s.Cfg.RemoteCleanup.AllowLogRotation {
		writeErr(w, http.StatusForbidden, "log_rotation_disabled")
		return
	}
	s.submit(w, r, &helper.Request{Version: 1, JobID: helper.NewJobID(), Op: helper.OpRotatePreview})
}

// rotateLogs executes a stored rotation preview after the user's explicit confirmation.
func (s *Server) rotateLogs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PreviewID string `json:"preview_id"`
		Confirm   string `json:"confirm"`
	}
	if !decode(w, r, &body) || !s.cleanupReady(w) {
		return
	}
	if !s.Cfg.RemoteCleanup.AllowLogRotation {
		writeErr(w, http.StatusForbidden, "log_rotation_disabled")
		return
	}
	if body.Confirm != confirmRotate {
		writeErr(w, http.StatusBadRequest, "confirmation_required")
		return
	}
	req := &helper.Request{Version: 1, JobID: helper.NewJobID(), Op: helper.OpRotate, ScanID: body.PreviewID, ConfirmRotate: true}
	if err := req.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request")
		return
	}
	s.submit(w, r, req)
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request, req *helper.Request) {
	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	for id := range s.jobs {
		if s.withdrawn[id] {
			continue
		}
		if res, _ := s.Helper.Result(id); res == nil && s.Now().Sub(s.jobs[id]) < time.Duration(s.Cfg.Cleanup.MaxDurationSeconds)*time.Second+30*time.Minute {
			writeErr(w, http.StatusConflict, "job_running")
			return
		}
	}
	if err := s.Helper.Submit(req); err != nil {
		s.Log.Error("could not queue cleanup request", "error", err)
		writeErr(w, http.StatusServiceUnavailable, "helper_unavailable")
		return
	}
	s.jobs[req.JobID] = s.Now()
	s.Log.Info("cleanup request queued for the helper", "op", req.Op, "job", req.JobID, "categories", req.Categories,
		"desktop", r.Context().Value(ctxKey{}))
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": req.JobID})
}

func (s *Server) knownJob(w http.ResponseWriter, id string) bool {
	s.jobMu.Lock()
	_, ok := s.jobs[id]
	s.jobMu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown_job")
	}
	return ok
}

func (s *Server) job(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.knownJob(w, id) {
		return
	}
	res, err := s.Helper.Result(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "result_unreadable")
		return
	}
	if res != nil {
		writeJSON(w, http.StatusOK, map[string]any{"state": res.State, "result": res})
		return
	}
	pr, _ := s.Helper.Progress(id)
	if pr == nil && s.helperNeverStarted(id) {
		writeJSON(w, http.StatusOK, map[string]any{"state": helper.StateFailed, "result": &helper.Response{JobID: id, State: helper.StateFailed,
			Error: "the cleanup helper didn't start within " + helperStartTimeout.String() + ", so the request was withdrawn and nothing was changed; " +
				"check: sudo systemctl status tidywipe-helper.path tidywipe-helper.service"}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": "running", "progress": pr})
}

// helperStartTimeout is how long a queued request may wait for the helper to pick it up.
var helperStartTimeout = 2 * time.Minute

// helperNeverStarted withdraws a request the helper still hasn't taken after helperStartTimeout (systemd refused to
// start it, for example) and reports whether the job is, or now is, withdrawn.
func (s *Server) helperNeverStarted(id string) bool {
	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	if s.withdrawn[id] {
		return true
	}
	if s.Now().Sub(s.jobs[id]) < helperStartTimeout {
		return false
	}
	ok, err := s.Helper.Withdraw(id)
	if err != nil || !ok {
		return false // taken by the helper in the meantime: its result will appear
	}
	s.withdrawn[id] = true
	s.Log.Warn("the cleanup helper didn't pick up a request; withdrawn", "job", id)
	return true
}

func (s *Server) cancelJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct{}
	if !decode(w, r, &body) || !s.knownJob(w, id) {
		return
	}
	if err := s.Helper.Cancel(id); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "helper_unavailable")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": id})
}

// ---- helpers --------------------------------------------------------------------------------------------------

func (s *Server) withHeavy(w http.ResponseWriter, r *http.Request, limit time.Duration, f func(context.Context) (any, error)) {
	select {
	case s.heavy <- struct{}{}:
		defer func() { <-s.heavy }()
	default:
		writeErr(w, http.StatusTooManyRequests, "busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	v, err := f(ctx)
	if err != nil {
		s.Log.Warn("analysis failed", "path", r.URL.Path, "error", err)
		writeErr(w, http.StatusInternalServerError, "analysis_failed")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// validateAnalysisPath: absolute, already clean, no control characters, not a pseudo filesystem.
func validateAnalysisPath(p string) error {
	if len(p) > 4096 || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errors.New("invalid path")
	}
	for _, x := range []string{"/proc", "/sys", "/dev"} {
		if p == x || strings.HasPrefix(p, x+"/") {
			return errors.New("pseudo filesystem")
		}
	}
	return nil
}

func intParam(r *http.Request, name string, def, lo, hi int) (int, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= lo && n <= hi
}

// decode reads a small JSON body strictly (unknown fields and trailing data rejected). An empty body is {}.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return false
	}
	if len(bytes.TrimSpace(data)) == 0 {
		data = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		writeErr(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, reason string) {
	writeJSON(w, code, map[string]string{"error": reason})
}

// limiter is a token bucket shared by all clients (there is normally one desktop).
type limiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newLimiter(rate, burst int) *limiter {
	return &limiter{rate: float64(rate), burst: float64(burst), tokens: float64(burst)}
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	}
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// String is used in logs.
func (c Client) String() string { return fmt.Sprintf("%s (%s…)", c.Name, c.Fingerprint[:12]) }
