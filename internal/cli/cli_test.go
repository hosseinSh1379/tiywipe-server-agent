package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type run struct {
	code     int
	out, err string
}

func invoke(t *testing.T, cfgPath string, tty bool, stdin string, args ...string) run {
	t.Helper()
	var out, errb bytes.Buffer
	a := &App{Out: &out, Err: &errb, In: strings.NewReader(stdin), IsTTY: func() bool { return tty }, configPath: cfgPath}
	code := a.Run(args)
	return run{code, out.String(), errb.String()}
}

// fixture writes a configuration whose only scopes are synthetic temp directories.
func fixture(t *testing.T) (cfg, logs string) {
	t.Helper()
	root, _ := filepath.EvalSymlinks(t.TempDir())
	logs = filepath.Join(root, "logs")
	os.MkdirAll(logs, 0o755)
	cfg = filepath.Join(root, "config.yaml")
	os.WriteFile(cfg, []byte(`agent:
  state_dir: `+filepath.Join(root, "state")+`
cleanup:
  logs:
    directories: [`+logs+`]
  diagnostics:
    directories: []
  journal:
    enabled: false
  package_cache:
    enabled: false
  docker_logs:
    enabled: false
analysis:
  large_file_scopes: [`+logs+`]
`), 0o644)
	return cfg, logs
}

func oldFile(t *testing.T, p string) {
	os.WriteFile(p, []byte("rotated"), 0o644)
	old := time.Now().Add(-90 * 24 * time.Hour)
	os.Chtimes(p, old, old)
}

func TestHelpAndUsage(t *testing.T) {
	r := invoke(t, "", false, "", "help")
	for _, c := range helpOrder {
		if !strings.Contains(r.out, c) {
			t.Errorf("help lacks %q", c)
		}
	}
	if r := invoke(t, "", false, "", "nope"); r.code != ExitUsage {
		t.Errorf("unknown command exit %d", r.code)
	}
	if r := invoke(t, "", false, "", "scan", "--bogus"); r.code != ExitUsage {
		t.Errorf("unknown flag exit %d", r.code)
	}
	if r := invoke(t, "", false, "", "cleanup", "--help"); r.code != ExitOK || !strings.Contains(r.out, "--interactive") {
		t.Errorf("per-command help: %d %s", r.code, r.out)
	}
	r = invoke(t, "", false, "", "--json", "version")
	var v map[string]string
	if json.Unmarshal([]byte(r.out), &v) != nil || v["version"] == "" {
		t.Errorf("version json: %s", r.out)
	}
	for _, sh := range []string{"bash", "zsh", "fish"} {
		if r := invoke(t, "", false, "", "completion", sh); r.code != 0 || !strings.Contains(r.out, "tidywipe") {
			t.Errorf("completion %s", sh)
		}
	}
}

func TestConfigValidateExitCodes(t *testing.T) {
	cfg, _ := fixture(t)
	if r := invoke(t, cfg, false, "", "config", "validate"); r.code != ExitOK {
		t.Fatalf("valid config: %d %s", r.code, r.err)
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	os.WriteFile(bad, []byte("cleanup:\n  logs:\n    directories: [/etc]\n"), 0o644)
	if r := invoke(t, cfg, false, "", "config", "validate", "--file", bad); r.code != ExitConfig || !strings.Contains(r.err, "too broad") {
		t.Fatalf("invalid config: %d %s", r.code, r.err)
	}
	if r := invoke(t, bad, false, "", "scan"); r.code != ExitConfig {
		t.Fatalf("commands refuse an invalid config: %d", r.code)
	}
}

func TestScanAndDryRunNeverDelete(t *testing.T) {
	cfg, logs := fixture(t)
	f := filepath.Join(logs, "app.log.1")
	oldFile(t, f)
	r := invoke(t, cfg, false, "", "--json", "scan")
	if r.code != ExitOK || !strings.Contains(r.out, "SAFE_TO_CLEAN") {
		t.Fatalf("scan: %d %s %s", r.code, r.out, r.err)
	}
	r = invoke(t, cfg, false, "", "cleanup")
	if r.code != ExitOK || !strings.Contains(r.out, "Dry run") {
		t.Fatalf("default cleanup is not a dry run: %s", r.out)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("scan or dry run deleted a file")
	}
}

func TestSafeCleanupConfirmation(t *testing.T) {
	cfg, logs := fixture(t)
	f := filepath.Join(logs, "app.log.1")
	oldFile(t, f)
	if r := invoke(t, cfg, false, "", "cleanup", "--safe"); r.code != ExitUsage {
		t.Fatalf("--safe without a terminal or --yes: %d", r.code)
	}
	r := invoke(t, cfg, true, "n\n", "cleanup", "--safe")
	if !strings.Contains(r.out, "Cancelled") {
		t.Fatalf("declined confirmation: %s", r.out)
	}
	if r := invoke(t, cfg, false, "", "cleanup", "--interactive"); r.code != ExitUsage {
		t.Fatalf("--interactive without a terminal: %d", r.code)
	}
	if r := invoke(t, cfg, false, "", "cleanup", "--safe", "--dry-run"); r.code != ExitUsage {
		t.Fatal("conflicting modes accepted")
	}
	if r := invoke(t, cfg, false, "", "cleanup", "/etc"); r.code != ExitUsage {
		t.Fatal("cleanup accepted a path argument")
	}
	// --yes runs it. Without root the /proc index is incomplete, but the write-lease check right before unlinking sees
	// every process's open descriptors, so a file nobody has open is deleted either way.
	r = invoke(t, cfg, false, "", "--json", "cleanup", "--safe", "--yes")
	var res struct {
		Deleted, Skipped int
		Outcomes         []struct{ Detail string }
	}
	json.Unmarshal([]byte(r.out), &res)
	if _, err := os.Stat(f); err == nil || res.Deleted != 1 {
		t.Fatalf("safe cleanup of a file nobody has open: %s", r.out)
	}
	if r := invoke(t, cfg, false, "", "history"); !strings.Contains(r.out, "safe") {
		t.Fatalf("history: %s", r.out)
	}
}

func TestAutomaticRespectsConfig(t *testing.T) {
	cfg, logs := fixture(t)
	f := filepath.Join(logs, "app.log.1")
	oldFile(t, f)
	r := invoke(t, cfg, false, "", "cleanup", "--automatic")
	if r.code != ExitOK || !strings.Contains(r.out, "disabled") {
		t.Fatalf("automatic with automatic=false: %d %s", r.code, r.out)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("automatic cleanup ran although disabled")
	}
}

func TestRelayCommandsAreGone(t *testing.T) {
	cfg, _ := fixture(t)
	for _, c := range []string{"connect", "disconnect"} {
		if r := invoke(t, cfg, false, "", c); r.code != ExitUsage {
			t.Errorf("%s still exists: %d", c, r.code)
		}
	}
}

func TestPairingCommands(t *testing.T) {
	dir := t.TempDir()
	clients := filepath.Join(dir, "api-clients.json")
	cfg := filepath.Join(dir, "config.yaml")
	os.WriteFile(cfg, []byte("agent:\n  state_dir: "+filepath.Join(dir, "state")+"\nlocal_api:\n  clients_file: "+clients+"\n"), 0o600)
	fp := strings.Repeat("ab", 32)
	if r := invoke(t, cfg, false, "", "clients", "add", "--name", "laptop", "--fingerprint", "SHA256:"+strings.ToUpper(fp)); r.code != ExitOK {
		t.Fatalf("add: %d %s %s", r.code, r.out, r.err)
	}
	if r := invoke(t, cfg, false, "", "clients", "add", "--name", "other", "--fingerprint", fp); r.code != ExitUsage {
		t.Fatal("the same certificate was paired twice")
	}
	if r := invoke(t, cfg, false, "", "clients", "add", "--name", "x", "--fingerprint", "nothex"); r.code != ExitUsage {
		t.Fatal("invalid fingerprint accepted")
	}
	if fi, _ := os.Stat(clients); fi.Mode().Perm()&0o022 != 0 {
		t.Fatalf("clients file mode %o", fi.Mode().Perm())
	}
	if r := invoke(t, cfg, false, "", "clients", "list"); !strings.Contains(r.out, "laptop") || !strings.Contains(r.out, fp) {
		t.Fatalf("list: %s", r.out)
	}
	r := invoke(t, cfg, false, "", "api", "fingerprint")
	if r.code != ExitOK || !strings.Contains(r.out, "sha256:") {
		t.Fatalf("fingerprint: %d %s %s", r.code, r.out, r.err)
	}
	if again := invoke(t, cfg, false, "", "api", "fingerprint"); again.out != r.out {
		t.Fatal("the server identity changed between runs")
	}
	if r := invoke(t, cfg, false, "", "clients", "remove", "laptop"); r.code != ExitOK {
		t.Fatalf("remove: %d %s", r.code, r.err)
	}
	if r := invoke(t, cfg, false, "", "clients", "remove", "laptop"); r.code != ExitUsage {
		t.Fatal("removing twice succeeded")
	}
}

func TestGroupHelpListsSubcommands(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{{[]string{"disk", "--help"}, ExitOK}, {[]string{"agent", "help"}, ExitOK}, {[]string{"config"}, ExitUsage}, {[]string{"agent", "bogus"}, ExitUsage}} {
		var out, errb bytes.Buffer
		a := &App{Out: &out, Err: &errb}
		if code := a.Run(tc.args); code != tc.code {
			t.Fatalf("%v: exit %d, want %d", tc.args, code, tc.code)
		}
		if !strings.Contains(out.String()+errb.String(), "Subcommands:") {
			t.Fatalf("%v: no subcommand list: %s%s", tc.args, out.String(), errb.String())
		}
	}
}

func TestHelperRunBoundary(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("tests the non-root path")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	os.WriteFile(cfgPath, []byte("agent:\n  state_dir: "+filepath.Join(dir, "state")+"\n"), 0o600)
	// Without root and without the test directory it refuses.
	if r := invoke(t, cfgPath, false, "", "helper", "run"); r.code != ExitPermission {
		t.Fatalf("helper run as non-root: %d %s", r.code, r.err)
	}
	if r := invoke(t, cfgPath, false, "", "helper", "run", "/etc"); r.code != ExitUsage {
		t.Fatalf("helper run with an argument: %d", r.code)
	}
	// With a test directory it processes the queue; remote cleanup is disabled by default, so the scan is refused.
	hd := filepath.Join(dir, "helper")
	if r := invoke(t, cfgPath, false, "", "helper", "run", "--helper-dir", hd); r.code != ExitOK {
		t.Fatalf("empty queue: %d %s", r.code, r.err)
	}
	job := strings.Repeat("a", 32)
	os.WriteFile(filepath.Join(hd, "requests", "req-1-"+job+".json"), []byte(`{"version":1,"job_id":"`+job+`","op":"scan"}`), 0o600)
	if r := invoke(t, cfgPath, false, "", "helper", "run", "--helper-dir", hd); r.code != ExitOK {
		t.Fatalf("queue: %d %s", r.code, r.err)
	}
	b, err := os.ReadFile(filepath.Join(hd, "out", job+".json"))
	if err != nil || !strings.Contains(string(b), `"state":"failed"`) || !strings.Contains(string(b), "disabled") {
		t.Fatalf("result: %s %v", b, err)
	}
}

// A configuration the helper refuses (here: unreadable YAML) must answer pending requests as failed and empty the
// spool, instead of leaving them queued until the agent's timeout (staging finding, 2026-11-18).
func TestHelperRunAnswersRequestsWhenTheConfigIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("tests the non-root path")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	os.WriteFile(cfgPath, []byte("agent:\n  state_dir: "+filepath.Join(dir, "state")+"\nremote_cleanup: [not, a, map]\n"), 0o600)
	hd := filepath.Join(dir, "helper")
	invoke(t, cfgPath, false, "", "helper", "run", "--helper-dir", hd) // creates the directories
	job := strings.Repeat("b", 32)
	os.WriteFile(filepath.Join(hd, "requests", "req-1-"+job+".json"), []byte(`{"version":1,"job_id":"`+job+`","op":"scan"}`), 0o600)
	if r := invoke(t, cfgPath, false, "", "helper", "run", "--helper-dir", hd); r.code == ExitOK {
		t.Fatal("a refused configuration reported success")
	}
	b, err := os.ReadFile(filepath.Join(hd, "out", job+".json"))
	if err != nil || !strings.Contains(string(b), `"state":"failed"`) || !strings.Contains(string(b), "refused to run") {
		t.Fatalf("result: %s %v", b, err)
	}
	if left, _ := os.ReadDir(filepath.Join(hd, "requests")); len(left) != 0 {
		t.Fatalf("spool not emptied: %d entries", len(left))
	}
}
