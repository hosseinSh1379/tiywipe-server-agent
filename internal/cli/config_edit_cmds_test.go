package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// The settings commands refuse bad input before touching anything, and with --json always answer on stdout.
func TestConfigSetRefusesBadInputWithAJSONAnswer(t *testing.T) {
	cases := map[string][]string{
		"read-only setting":  {"--json", "config", "set", "local_api.allow_non_loopback=true"},
		"unknown setting":    {"--json", "config", "set", "agent.colour=blue"},
		"wrong type":         {"--json", "config", "set", "remote_cleanup.allow_manual_selection=yes"},
		"control character":  {"--json", "config", "set", "agent.name=a\nb"},
		"list not JSON":      {"--json", "config", "set", "remote_cleanup.allowed_categories=logs"},
		"state dir (moving)": {"--json", "config", "set", "agent.state_dir=/tmp/x"},
	}
	for name, args := range cases {
		r := invoke(t, "", false, "", args...)
		var out map[string]any
		if err := json.Unmarshal([]byte(r.out), &out); err != nil {
			t.Errorf("%s: not JSON on stdout: %q (stderr %q)", name, r.out, r.err)
			continue
		}
		if r.code != ExitUsage || out["ok"] != false || out["code"] != "usage" || out["message"] == "" {
			t.Errorf("%s: code %d, %v", name, r.code, out)
		}
	}
	for name, args := range map[string][]string{
		"no assignments":     {"config", "set"},
		"bad expected hash":  {"config", "set", "--expect-sha256", "abc", "agent.log_level=debug"},
		"another file":       {"--config", "/tmp/x.yaml", "config", "set", "agent.log_level=debug"},
		"restore without":    {"config", "restore"},
		"restore extra args": {"config", "restore", "--backup", "config.yaml.bak-20261225T120000Z", "x"},
	} {
		if r := invoke(t, "", false, "", args...); r.code != ExitUsage {
			t.Errorf("%s: exit %d (%s)", name, r.code, r.err)
		}
	}
}

func TestConfigGroupListsTheSettingsCommands(t *testing.T) {
	r := invoke(t, "", false, "", "config", "--help")
	for _, sub := range []string{"config get", "config set", "config restore", "config backups"} {
		if !strings.Contains(r.out, sub) {
			t.Errorf("%q missing from:\n%s", sub, r.out)
		}
	}
}
