package confedit

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/install"
)

func mustEdit(t *testing.T, data string, edits ...Edit) (string, []string) {
	t.Helper()
	out, changed, err := EditText([]byte(data), edits)
	if err != nil {
		t.Fatalf("EditText: %v", err)
	}
	return string(out), changed
}

// changedLines returns the lines that differ (same line count assumed).
func changedLines(a, b string) []string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	var d []string
	for i := 0; i < len(al) && i < len(bl); i++ {
		if al[i] != bl[i] {
			d = append(d, al[i]+" => "+bl[i])
		}
	}
	return d
}

func TestManualSelectionChangesOnlyThatLineAndKeepsTheComment(t *testing.T) {
	tpl := install.ConfigTemplate
	out, changed := mustEdit(t, tpl, Edit{"remote_cleanup.allow_manual_selection", true})
	if !reflect.DeepEqual(changed, []string{"remote_cleanup.allow_manual_selection"}) {
		t.Fatalf("changed = %v", changed)
	}
	d := changedLines(tpl, out)
	if len(d) != 1 || strings.Count(out, "\n") != strings.Count(tpl, "\n") {
		t.Fatalf("expected exactly one changed line, got %q", d)
	}
	want := "  allow_manual_selection: true      # true lets the desktop's"
	if !strings.Contains(out, want) {
		t.Fatalf("comment column not kept: %q", d[0])
	}
	cfg, _ := config.Parse([]byte(out))
	if !cfg.RemoteCleanup.AllowManualSelection {
		t.Fatal("not set")
	}
}

func TestEveryEditableSettingCanBeChangedInTheTemplate(t *testing.T) {
	base, _ := config.Parse([]byte(install.ConfigTemplate))
	for _, key := range Editable {
		kind, err := KindOf(key)
		if err != nil {
			t.Fatal(err)
		}
		old, _ := Get(base, key)
		var v any
		switch kind {
		case Bool:
			v = !old.(bool)
		case Int:
			v = old.(int) + 1
		case String:
			v = old.(string) + "x-edited"
		case List:
			v = []string{"/var/tmp/tw-edit", "a b"}
		}
		out, changed, err := EditText([]byte(install.ConfigTemplate), []Edit{{key, v}})
		if err != nil {
			t.Errorf("%s: %v", key, err)
			continue
		}
		if len(changed) != 1 {
			t.Errorf("%s: changed %v", key, changed)
		}
		if d := changedLines(install.ConfigTemplate, string(out)); len(d) != 1 {
			t.Errorf("%s: %d lines changed: %q", key, len(d), d)
		}
	}
}

func TestMissingKeysAreInsertedUnderTheirSection(t *testing.T) {
	// An agent 1.0.0 configuration: remote_cleanup without allow_manual_selection, a section without a key.
	old := strings.Replace(install.ConfigTemplate, "  allow_manual_selection: false     # true lets the desktop's Advanced Manual Cleanup delete REVIEW_REQUIRED files its\n                                    # user selects one by one (ids from a stored scan, verified again; never paths)\n", "", 1)
	// Agent 1.1.0 keys after it are missing from a 1.0.0 file too.
	old = strings.Replace(old, "  allow_log_rotation: false         # true allows the desktop's \"Safely rotate and clean logs\" (cleanup.service_logs)\n", "", 1)
	if strings.Contains(old, "allow_manual_selection") || strings.Contains(old, "  allow_log_rotation:") {
		t.Fatal("fixture")
	}
	out, _ := mustEdit(t, old, Edit{"remote_cleanup.allow_manual_selection", true})
	if !strings.HasSuffix(out, "  max_scan_age_minutes: 30          # a cleanup must follow a scan that is at most this old\n  allow_manual_selection: true\n") {
		t.Fatalf("not inserted under remote_cleanup:\n%s", out[len(out)-300:])
	}
	if !strings.HasPrefix(out, old[:len(old)-1]) {
		t.Fatal("existing text changed")
	}

	// A whole section missing: appended at the end.
	noSection := "agent:\n  log_level: debug   # mine\n"
	out, _ = mustEdit(t, noSection, Edit{"remote_cleanup.allow_manual_selection", true}, Edit{"cleanup.journal.max_size_mb", 64})
	cfg, _ := config.Parse([]byte(out))
	if !cfg.RemoteCleanup.AllowManualSelection || cfg.Cleanup.Journal.MaxSizeMB != 64 || cfg.Agent.LogLevel != "debug" {
		t.Fatalf("values: %+v\n%s", cfg.RemoteCleanup, out)
	}
	if !strings.HasPrefix(out, noSection) {
		t.Fatalf("existing text changed:\n%s", out)
	}

	// A nested section missing inside an existing one.
	out, _ = mustEdit(t, "cleanup:\n  enabled: true\n  logs:\n    enabled: true\nanalysis:\n  max_depth: 8\n", Edit{"cleanup.journal.retention_days", 9})
	if !strings.Contains(out, "    enabled: true\n  journal:\n    retention_days: 9\nanalysis:") {
		t.Fatalf("nested insert:\n%s", out)
	}

	// An empty file means all defaults.
	out, _ = mustEdit(t, "", Edit{"local_api.enabled", true})
	if out != "local_api:\n  enabled: true\n" {
		t.Fatalf("empty file: %q", out)
	}
}

func TestBlockListsQuotedStringsAndLegacyKeysAreHandled(t *testing.T) {
	in := `# my server
agent:
  name: 'web 1'   # label
  log_level: "info"
services:
  watch:          # important ones
    - nginx.service
    # the database
    - postgresql.service
api:              # left over from agent 0.x, ignored
  url: https://old.example
remote_cleanup:
  enabled: false
`
	out, changed := mustEdit(t, in,
		Edit{"services.watch", []string{"nginx.service", "redis.service"}},
		Edit{"agent.name", "web #1: \"prod\""},
		Edit{"agent.log_level", "debug"},
		Edit{"remote_cleanup.enabled", true})
	if len(changed) != 4 {
		t.Fatalf("changed %v", changed)
	}
	cfg, err := config.Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Services.Watch, []string{"nginx.service", "redis.service"}) || cfg.Agent.Name != `web #1: "prod"` || cfg.Agent.LogLevel != "debug" {
		t.Fatalf("values: %+v %+v", cfg.Services, cfg.Agent)
	}
	for _, keep := range []string{"# my server\n", "# label\n", "watch: [nginx.service, redis.service]  # important ones\n", "api:              # left over from agent 0.x, ignored\n  url: https://old.example\n"} {
		if !strings.Contains(out, keep) {
			t.Errorf("missing %q in:\n%s", keep, out)
		}
	}
	if !reflect.DeepEqual(cfg.Deprecated(), []string{"api"}) {
		t.Errorf("legacy key not kept: %v", cfg.Deprecated())
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]struct {
		in    string
		edits []Edit
	}{
		"unknown key in the file": {"agent:\n  enabled: true\n  colour: blue\n", []Edit{{"agent.log_level", "debug"}}},
		"malformed YAML":          {"agent:\n  enabled: [true\n", []Edit{{"agent.log_level", "debug"}}},
		"flow-style section":      {"agent: {enabled: true, log_level: info}\n", []Edit{{"agent.log_level", "debug"}}},
		"block scalar":            {"agent:\n  name: |\n    a\n    b\n", []Edit{{"agent.name", "c"}}},
		"anchor":                  {"agent:\n  name: &n web\n  log_level: info\n", []Edit{{"agent.name", "c"}}},
		"duplicate edit":          {"agent:\n  enabled: true\n", []Edit{{"agent.enabled", false}, {"agent.enabled", true}}},
		"wrong type":              {"agent:\n  enabled: true\n", []Edit{{"agent.enabled", "no"}}},
		"not a setting":           {"agent:\n  enabled: true\n", []Edit{{"agent.colour", "x"}}},
	}
	for name, c := range cases {
		if out, _, err := EditText([]byte(c.in), c.edits); err == nil {
			t.Errorf("%s: accepted:\n%s", name, out)
		}
	}
}

func TestNoChangeLeavesTheTextAlone(t *testing.T) {
	out, changed := mustEdit(t, install.ConfigTemplate, Edit{"agent.log_level", "info"}, Edit{"remote_cleanup.enabled", false})
	if out != install.ConfigTemplate || len(changed) != 0 {
		t.Fatalf("changed=%v", changed)
	}
}

func TestStringsThatNeedQuotesRoundTrip(t *testing.T) {
	for _, s := range []string{"yes", "no", "null", "true", "123", "a: b", "#x", "-x", "[x]", "x, y", "it's", `back\slash`, "ünïcode", "*", "&a", "!tag", "%"} {
		out, _, err := EditText([]byte("agent:\n  name: old\n"), []Edit{{"agent.name", s}})
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		cfg, _ := config.Parse(out)
		if cfg.Agent.Name != s {
			t.Errorf("%q came back as %q", s, cfg.Agent.Name)
		}
	}
}

func TestParseAssignment(t *testing.T) {
	ok := map[string]any{
		"remote_cleanup.allow_manual_selection=true":   true,
		"agent.monitoring_interval_seconds=120":        120,
		`remote_cleanup.allowed_categories=["logs"]`:   []string{"logs"},
		`remote_cleanup.allowed_categories=[]`:         []string{},
		"agent.name=web 1":                             "web 1",
		"agent.name=":                                  "",
		"cleanup.docker_logs.root=/var/lib/docker/ctr": "/var/lib/docker/ctr",
	}
	for arg, want := range ok {
		e, err := ParseAssignment(arg)
		if err != nil || !reflect.DeepEqual(e.Value, want) {
			t.Errorf("%s -> %v, %v", arg, e.Value, err)
		}
	}
	for _, arg := range []string{
		"remote_cleanup.allow_manual_selection=yes", "agent.monitoring_interval_seconds=1e3", "agent.name=a\nb",
		"local_api.listen=0.0.0.0:7443", "local_api.allow_non_loopback=true", "agent.state_dir=/tmp", "nope=1",
		`remote_cleanup.allowed_categories=logs`, `services.watch=[""]`, "noequals", "=x",
	} {
		if _, err := ParseAssignment(arg); err == nil {
			t.Errorf("%q accepted", arg)
		}
	}
}
