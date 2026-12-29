package localapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/helper"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/monitor"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/state"
)

type env struct {
	t       *testing.T
	srv     *Server
	addr    string
	clients string
	helper  string
	cancel  context.CancelFunc
}

func clientCert(t *testing.T, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "desktop"}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func validCert(t *testing.T) tls.Certificate {
	return clientCert(t, time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0))
}

func start(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.LocalAPI.Enabled = true
	cfg.LocalAPI.Listen = freePort(t)
	cfg.LocalAPI.ClientsFile = filepath.Join(dir, "api-clients.json")
	if mutate != nil {
		mutate(cfg)
	}
	store, err := state.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	hdir := filepath.Join(dir, "helper")
	if err := helper.Init(helper.Dirs{Base: hdir}, -1); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := New(cfg, store, monitor.NewCollector(nil), &helper.Client{Dirs: helper.Dirs{Base: hdir}}, log)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx, ln)
	e := &env{t: t, srv: srv, addr: ln.Addr().String(), clients: cfg.LocalAPI.ClientsFile, helper: hdir, cancel: cancel}
	t.Cleanup(cancel)
	return e
}

func (e *env) pair(c tls.Certificate) {
	e.t.Helper()
	if _, err := AddClient(e.clients, "desktop-"+Fingerprint(c.Certificate[0])[:6], Fingerprint(c.Certificate[0]), time.Now()); err != nil {
		e.t.Fatal(err)
	}
}

// client pins the server's fingerprint, exactly as the desktop does.
func (e *env) client(c *tls.Certificate, maxVersion uint16) *http.Client {
	want := e.srv.ServerFingerprint()
	cfg := &tls.Config{
		InsecureSkipVerify: true, // replaced by the fingerprint pin below (self-signed by design)
		MaxVersion:         maxVersion,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || Fingerprint(raw[0]) != want {
				return io.ErrUnexpectedEOF
			}
			return nil
		},
	}
	if c != nil {
		cfg.Certificates = []tls.Certificate{*c}
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func (e *env) do(cl *http.Client, method, path, body string) (int, map[string]any, error) {
	req, _ := http.NewRequest(method, "https://"+e.addr+path, strings.NewReader(body))
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, nil
}

func TestPairedDesktopIsServed(t *testing.T) {
	e := start(t, nil)
	c := validCert(t)
	e.pair(c)
	code, body, err := e.do(e.client(&c, 0), "GET", "/v1/info", "")
	if err != nil || code != 200 {
		t.Fatalf("info: %d %v", code, err)
	}
	if body["api_version"].(float64) != APIVersion || body["server_fingerprint"] != e.srv.ServerFingerprint() {
		t.Fatalf("info body: %v", body)
	}
	if cl := body["cleanup"].(map[string]any); cl["enabled"] != false {
		t.Fatalf("cleanup must be off by default: %v", cl)
	}
	for _, p := range []string{"/v1/status", "/v1/metrics?limit=5", "/v1/history", "/v1/cleanup"} {
		if code, _, err := e.do(e.client(&c, 0), "GET", p, ""); err != nil || code != 200 {
			t.Errorf("%s: %d %v", p, code, err)
		}
	}
}

func TestUnpairedOrMissingCertificatesAreRefusedAtTheHandshake(t *testing.T) {
	e := start(t, nil)
	paired := validCert(t)
	e.pair(paired)
	stranger := validCert(t)
	if _, _, err := e.do(e.client(&stranger, 0), "GET", "/v1/info", ""); err == nil {
		t.Fatal("an unpaired certificate was accepted")
	}
	if _, _, err := e.do(e.client(nil, 0), "GET", "/v1/info", ""); err == nil {
		t.Fatal("a connection without a client certificate was accepted")
	}
	expired := clientCert(t, time.Now().AddDate(-2, 0, 0), time.Now().AddDate(-1, 0, 0))
	e.pair(expired)
	if _, _, err := e.do(e.client(&expired, 0), "GET", "/v1/info", ""); err == nil {
		t.Fatal("an expired client certificate was accepted")
	}
	if _, _, err := e.do(e.client(&paired, tls.VersionTLS12), "GET", "/v1/info", ""); err == nil {
		t.Fatal("TLS 1.2 was accepted")
	}
}

func TestUnpairingTakesEffectOnAnOpenConnection(t *testing.T) {
	e := start(t, nil)
	c := validCert(t)
	e.pair(c)
	cl := e.client(&c, 0) // keeps the connection alive between requests
	if code, _, _ := e.do(cl, "GET", "/v1/info", ""); code != 200 {
		t.Fatal("paired desktop refused")
	}
	if ok, err := RemoveClient(e.clients, Fingerprint(c.Certificate[0])); !ok || err != nil {
		t.Fatal(ok, err)
	}
	code, body, err := e.do(cl, "GET", "/v1/info", "")
	if err == nil && (code != 403 || body["error"] != "not_paired") {
		t.Fatalf("removed desktop still served: %d %v", code, body)
	}
}

func TestInsecureClientsFileRefusesEveryone(t *testing.T) {
	e := start(t, nil)
	c := validCert(t)
	e.pair(c)
	if err := os.Chmod(e.clients, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.do(e.client(&c, 0), "GET", "/v1/info", ""); err == nil {
		t.Fatal("a world-writable pairing list was trusted")
	}
}

func TestCleanupIsOffByDefaultAndGatedByConfiguration(t *testing.T) {
	e := start(t, nil)
	c := validCert(t)
	e.pair(c)
	cl := e.client(&c, 0)
	for _, p := range []string{"/v1/cleanup/scan", "/v1/cleanup/run"} {
		code, body, _ := e.do(cl, "POST", p, `{}`)
		if code != 403 || body["error"] != "cleanup_disabled" {
			t.Errorf("%s with cleanup disabled: %d %v", p, code, body)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(e.helper, "requests")); len(entries) != 0 {
		t.Fatal("a request reached the helper although cleanup is disabled")
	}
}

func TestCleanupRequestsCarryOnlyAllowedCategoriesAndNeedConfirmation(t *testing.T) {
	e := start(t, func(c *config.Config) {
		c.RemoteCleanup.Enabled = true
		c.RemoteCleanup.AllowedCategories = []string{"logs"}
	})
	c := validCert(t)
	e.pair(c)
	cl := e.client(&c, 0)
	code, body, _ := e.do(cl, "POST", "/v1/cleanup/scan", ``)
	if code != 202 {
		t.Fatalf("scan: %d %v", code, body)
	}
	job := body["job_id"].(string)
	reqs, _ := os.ReadDir(filepath.Join(e.helper, "requests"))
	if len(reqs) != 1 {
		t.Fatalf("expected one queued request, got %d", len(reqs))
	}
	data, _ := os.ReadFile(filepath.Join(e.helper, "requests", reqs[0].Name()))
	var req helper.Request
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Op != helper.OpScan || req.JobID != job {
		t.Fatalf("queued request: %s (%v)", data, err)
	}
	if code, body, _ := e.do(cl, "POST", "/v1/cleanup/scan", ``); code != 409 {
		t.Fatalf("second job while one runs: %d %v", code, body)
	}
	if code, body, _ := e.do(cl, "GET", "/v1/jobs/"+job, ""); code != 200 || body["state"] != "running" {
		t.Fatalf("job: %d %v", code, body)
	}
	if code, _, _ := e.do(cl, "GET", "/v1/jobs/"+strings.Repeat("0", 32), ""); code != 404 {
		t.Fatal("a job this agent didn't submit was readable")
	}
	scan := strings.Repeat("a", 32)
	cases := map[string]string{
		`{"scan_id":"` + scan + `","categories":["logs"]}`:                                  "confirmation_required",
		`{"scan_id":"` + scan + `","categories":["journal"],"confirm":"delete"}`:            "category_not_allowed",
		`{"scan_id":"` + scan + `","categories":["logs"],"confirm":"delete","path":"/etc"}`: "invalid_json",
		`{"scan_id":"../x","categories":["logs"],"confirm":"delete"}`:                       "invalid_request",
	}
	for b, want := range cases {
		if _, body, _ := e.do(cl, "POST", "/v1/cleanup/run", b); body["error"] != want {
			t.Errorf("%s: %v, want %s", b, body, want)
		}
	}
	if code, _, _ := e.do(cl, "POST", "/v1/cleanup/run", `{"pad":"`+strings.Repeat("x", 8000)+`"}`); code != 413 && code != 400 {
		t.Errorf("oversized body: %d", code)
	}
}

func TestInputValidation(t *testing.T) {
	e := start(t, nil)
	c := validCert(t)
	e.pair(c)
	cl := e.client(&c, 0)
	for _, p := range []string{"/v1/disk?path=relative", "/v1/disk?path=/var/../etc", "/v1/disk?path=/proc", "/v1/disk?path=/sys/kernel",
		"/v1/metrics?limit=0", "/v1/metrics?limit=x", "/v1/history?limit=100000"} {
		if code, _, _ := e.do(cl, "GET", p, ""); code != 400 {
			t.Errorf("%s: %d", p, code)
		}
	}
	req, _ := http.NewRequest("GET", "https://"+e.addr+"/v1/info", nil)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := cl.Do(req)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("browser request: %v %v", resp, err)
	}
	if code, _, _ := e.do(cl, "DELETE", "/v1/info", ""); code != 405 {
		t.Errorf("wrong method: %d", code)
	}
}

func TestListenRefusesNonLoopbackUnlessExplicit(t *testing.T) {
	cfg := config.Defaults()
	cfg.LocalAPI.Listen = "0.0.0.0:7443"
	if ln, err := Listen(cfg); err == nil {
		ln.Close()
		t.Fatal("0.0.0.0 accepted without allow_non_loopback")
	}
	cfg.LocalAPI.Listen = "localhost:7443"
	if ln, err := Listen(cfg); err == nil {
		ln.Close()
		t.Fatal("a host name was accepted")
	}
}

func TestIdentityIsPrivateAndStable(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateIdentity(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := LoadOrCreateIdentity(dir, time.Now())
	if Fingerprint(a.Certificate[0]) != Fingerprint(b.Certificate[0]) {
		t.Fatal("identity regenerated")
	}
	fi, _ := os.Stat(filepath.Join(dir, serverKeyFile))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %o", fi.Mode().Perm())
	}
	os.Chmod(filepath.Join(dir, serverKeyFile), 0o644)
	if _, err := LoadOrCreateIdentity(dir, time.Now()); err == nil {
		t.Fatal("a world-readable key was used")
	}
	if a.Leaf == nil || a.Leaf.NotAfter.Before(time.Now().AddDate(9, 0, 0)) || !a.Leaf.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("certificate: %+v", a.Leaf)
	}
}

func TestFingerprintNormalization(t *testing.T) {
	want := strings.Repeat("0a", 32)
	for _, in := range []string{want, "SHA256:" + strings.ToUpper(want), "sha256:" + strings.Repeat("0A:", 31) + "0A"} {
		if got, err := NormalizeFingerprint(in); err != nil || got != want {
			t.Errorf("%q → %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "abc", strings.Repeat("zz", 32), want + "00"} {
		if _, err := NormalizeFingerprint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestManualSelectionNeedsTheConfigurationAndExactConfirmationWords(t *testing.T) {
	for _, allow := range []bool{false, true} {
		e := start(t, func(c *config.Config) {
			c.RemoteCleanup.Enabled = true
			c.RemoteCleanup.AllowedCategories = []string{"logs"}
			c.RemoteCleanup.AllowManualSelection = allow
		})
		c := validCert(t)
		e.pair(c)
		cl := e.client(&c, 0)
		if _, body, _ := e.do(cl, "GET", "/v1/cleanup", ""); body["manual_selection"] != allow {
			t.Fatalf("state: %v", body)
		}
		scan := strings.Repeat("a", 32)
		want := map[bool]string{false: "manual_selection_disabled", true: "invalid_request"}[allow]
		cases := map[string]string{
			`{"scan_id":"` + scan + `","categories":["logs"],"confirm":"delete","items":["0123456789ab"],"confirm_review":"yes"}`:                                      "confirmation_required",
			`{"scan_id":"` + scan + `","categories":["logs"],"confirm":"delete","items":["0123456789ab"],"confirm_review":"delete-reviewed","confirm_high_risk":"ok"}`: "confirmation_required",
			`{"scan_id":"` + scan + `","categories":["logs"],"confirm":"delete","items":["/etc/shadow"],"confirm_review":"delete-reviewed"}`:                           want,
		}
		for b, w := range cases {
			if _, body, _ := e.do(cl, "POST", "/v1/cleanup/run", b); body["error"] != w {
				t.Errorf("allow=%v %s: %v, want %s", allow, b, body, w)
			}
		}
		if allow {
			code, body, _ := e.do(cl, "POST", "/v1/cleanup/run", `{"scan_id":"`+scan+`","categories":["logs"],"confirm":"delete","items":["0123456789ab"],"confirm_review":"delete-reviewed"}`)
			if code != 202 {
				t.Fatalf("valid manual request: %d %v", code, body)
			}
			reqs, _ := os.ReadDir(filepath.Join(e.helper, "requests"))
			data, _ := os.ReadFile(filepath.Join(e.helper, "requests", reqs[len(reqs)-1].Name()))
			var req helper.Request
			if err := json.Unmarshal(data, &req); err != nil || !req.ConfirmReview || req.ConfirmHighRisk || len(req.Items) != 1 {
				t.Fatalf("queued: %s", data)
			}
		}
	}
}

func TestLogRotationNeedsTheConfigurationAndItsConfirmationWord(t *testing.T) {
	for _, allow := range []bool{false, true} {
		e := start(t, func(c *config.Config) {
			c.RemoteCleanup.Enabled = true
			c.RemoteCleanup.AllowedCategories = []string{"logs"}
			c.RemoteCleanup.AllowLogRotation = allow
		})
		c := validCert(t)
		e.pair(c)
		cl := e.client(&c, 0)
		if _, body, _ := e.do(cl, "GET", "/v1/cleanup", ""); body["log_rotation"] != allow {
			t.Fatalf("state: %v", body)
		}
		preview := strings.Repeat("b", 32)
		if !allow {
			for _, p := range []string{"/v1/cleanup/rotate-logs/preview", "/v1/cleanup/rotate-logs"} {
				if code, body, _ := e.do(cl, "POST", p, `{"preview_id":"`+preview+`","confirm":"rotate-logs"}`); p == "/v1/cleanup/rotate-logs/preview" && (code != 400 || body["error"] == nil) {
					t.Errorf("%s: %d %v", p, code, body) // unknown fields are rejected before the configuration is consulted
				} else if p == "/v1/cleanup/rotate-logs" && (code != 403 || body["error"] != "log_rotation_disabled") {
					t.Errorf("%s disabled: %d %v", p, code, body)
				}
			}
			if code, body, _ := e.do(cl, "POST", "/v1/cleanup/rotate-logs/preview", `{}`); code != 403 || body["error"] != "log_rotation_disabled" {
				t.Errorf("preview disabled: %d %v", code, body)
			}
			if entries, _ := os.ReadDir(filepath.Join(e.helper, "requests")); len(entries) != 0 {
				t.Fatal("a rotation request reached the helper although it is disabled")
			}
			continue
		}
		for b, w := range map[string]string{
			`{"preview_id":"` + preview + `"}`:                                           "confirmation_required",
			`{"preview_id":"` + preview + `","confirm":"delete"}`:                        "confirmation_required",
			`{"preview_id":"../../etc","confirm":"rotate-logs"}`:                         "invalid_request",
			`{"preview_id":"` + preview + `","confirm":"rotate-logs","path":"/var/log"}`: "invalid_json",
		} {
			if _, body, _ := e.do(cl, "POST", "/v1/cleanup/rotate-logs", b); body["error"] != w {
				t.Errorf("%s: %v, want %s", b, body, w)
			}
		}
		code, body, _ := e.do(cl, "POST", "/v1/cleanup/rotate-logs", `{"preview_id":"`+preview+`","confirm":"rotate-logs"}`)
		if code != 202 {
			t.Fatalf("valid rotation: %d %v", code, body)
		}
		reqs, _ := os.ReadDir(filepath.Join(e.helper, "requests"))
		data, _ := os.ReadFile(filepath.Join(e.helper, "requests", reqs[len(reqs)-1].Name()))
		var req helper.Request
		if err := json.Unmarshal(data, &req); err != nil || req.Op != helper.OpRotate || !req.ConfirmRotate || req.ScanID != preview || len(req.Categories) != 0 {
			t.Fatalf("queued: %s", data)
		}
	}
}

// Re-pairing the same certificate under the same name (a repair or update from the desktop) is reported as
// "already paired", not as a name clash with its own entry; a different certificate with that name is a clash.
func TestRepairingTheSameDesktopReportsAlreadyPaired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api-clients.json")
	fp := strings.Repeat("ab", 32)
	if _, err := AddClient(path, "laptop-abababab", fp, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, err := AddClient(path, "laptop-abababab", fp, time.Now())
	if err == nil || !strings.Contains(err.Error(), "already paired as") {
		t.Fatalf("same desktop: %v", err)
	}
	_, err = AddClient(path, "laptop-abababab", strings.Repeat("cd", 32), time.Now())
	if err == nil || !strings.Contains(err.Error(), "a desktop named") {
		t.Fatalf("other desktop, same name: %v", err)
	}
}

// The agent service and `sudo tidywipe api fingerprint` may create the identity at the same moment on a fresh
// installation: everyone must end up with the same pair, and no temporary files may stay behind.
func TestConcurrentIdentityCreationAgrees(t *testing.T) {
	for round := 0; round < 20; round++ {
		dir := t.TempDir()
		const n = 8
		fps := make(chan string, n)
		errs := make(chan error, n)
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			go func() {
				<-start
				c, err := LoadOrCreateIdentity(dir, time.Now())
				if err != nil {
					errs <- err
					return
				}
				fps <- Fingerprint(c.Certificate[0])
			}()
		}
		close(start)
		seen := map[string]bool{}
		for i := 0; i < n; i++ {
			select {
			case err := <-errs:
				t.Fatalf("round %d: %v", round, err)
			case fp := <-fps:
				seen[fp] = true
			}
		}
		if len(seen) != 1 {
			t.Fatalf("round %d: %d different identities", round, len(seen))
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 2 {
			names := []string{}
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("round %d: files left: %v", round, names)
		}
	}
}

// A key without its certificate (an interrupted creation) is reported, not silently replaced.
func TestIncompleteIdentityIsReported(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, serverKeyFile), []byte("x"), 0o600)
	old := identityWait
	identityWait = 200 * time.Millisecond
	defer func() { identityWait = old }()
	if _, err := LoadOrCreateIdentity(dir, time.Now()); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("err = %v", err)
	}
}

// A request the helper never picks up (systemd refused to start it) is withdrawn after helperStartTimeout: the job
// reports failed instead of running forever, the request is gone so it can never run later, and a new job is allowed.
func TestUnpickedRequestIsWithdrawnAndReportedFailed(t *testing.T) {
	now := time.Now()
	e := start(t, func(c *config.Config) {
		c.RemoteCleanup.Enabled = true
		c.RemoteCleanup.AllowedCategories = []string{"logs"}
	})
	e.srv.Now = func() time.Time { return now }
	c := validCert(t)
	e.pair(c)
	cl := e.client(&c, 0)
	code, body, _ := e.do(cl, "POST", "/v1/cleanup/scan", ``)
	if code != 202 {
		t.Fatalf("scan: %d %v", code, body)
	}
	job := body["job_id"].(string)
	if _, body, _ := e.do(cl, "GET", "/v1/jobs/"+job, ""); body["state"] != "running" {
		t.Fatalf("fresh job: %v", body)
	}
	now = now.Add(helperStartTimeout + time.Second)
	_, body, _ = e.do(cl, "GET", "/v1/jobs/"+job, "")
	if body["state"] != helper.StateFailed || !strings.Contains(fmt.Sprint(body["result"]), "didn't start") {
		t.Fatalf("stale job: %v", body)
	}
	if reqs, _ := os.ReadDir(filepath.Join(e.helper, "requests")); len(reqs) != 0 {
		t.Fatalf("request left in the spool: %v", reqs)
	}
	if code, body, _ := e.do(cl, "POST", "/v1/cleanup/scan", ``); code != 202 {
		t.Fatalf("new job after a withdrawn one: %d %v", code, body)
	}
}
