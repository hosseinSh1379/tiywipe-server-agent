// Package confedit changes the agent's configuration file on behalf of a root administrator: the TidyWipe desktop
// runs `sudo tidywipe config set` over its verified SSH connection. It is never reachable through the local API.
//
// Only the settings listed in Editable can be changed. An edit rewrites just the text of the selected values (comments,
// order, formatting and every other setting stay as they are) and is checked against the decoded configuration: the
// result must equal the previous configuration with exactly the requested values changed.
package confedit

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

// Kind is how a setting's value is written on the command line and in YAML.
type Kind string

const (
	Bool   Kind = "bool"
	Int    Kind = "int"
	String Kind = "string"
	List   Kind = "list" // a list of strings
)

// Editable are the settings an administrator may change through `tidywipe config set`. Not listed, deliberately:
// agent.state_dir (moving the state breaks history and pairing), local_api.listen (the desktop's SSH forward and pin
// depend on it), local_api.clients_file and local_api.allow_non_loopback (exposing the API beyond loopback stays a
// decision made on the server itself).
var Editable = []string{
	"agent.enabled", "agent.name", "agent.log_level", "agent.monitoring_interval_seconds", "agent.scan_interval_hours",
	"agent.metric_history_size",
	"local_api.enabled",
	"disk.warning_percent", "disk.critical_percent", "disk.inode_warning_percent", "disk.inode_critical_percent",
	"memory.warning_percent", "memory.critical_percent",
	"services.watch",
	"cleanup.enabled", "cleanup.dry_run_by_default", "cleanup.automatic", "cleanup.automatic_categories",
	"cleanup.max_duration_seconds", "cleanup.max_deletions_per_run", "cleanup.protected_paths",
	"cleanup.logs.enabled", "cleanup.logs.directories", "cleanup.logs.retention_days",
	"cleanup.temporary_files.enabled", "cleanup.temporary_files.directories", "cleanup.temporary_files.minimum_age_days",
	"cleanup.journal.enabled", "cleanup.journal.retention_days", "cleanup.journal.max_size_mb",
	"cleanup.package_cache.enabled",
	"cleanup.diagnostics.enabled", "cleanup.diagnostics.directories", "cleanup.diagnostics.retention_days",
	"cleanup.application_caches.enabled", "cleanup.application_caches.directories", "cleanup.application_caches.minimum_age_days",
	"cleanup.docker_logs.enabled", "cleanup.docker_logs.root", "cleanup.docker_logs.warn_size_mb",
	"cleanup.service_logs.enabled", "cleanup.service_logs.nginx_directories", "cleanup.service_logs.postgresql_directories",
	"cleanup.service_logs.retention_days", "cleanup.service_logs.min_rotate_mb",
	"analysis.max_scan_entries", "analysis.max_depth", "analysis.large_file_mb", "analysis.large_file_scopes",
	"remote_cleanup.enabled", "remote_cleanup.allowed_categories", "remote_cleanup.max_scan_age_minutes",
	"remote_cleanup.allow_manual_selection", "remote_cleanup.allow_log_rotation",
}

// ReadOnly are shown (so the desktop displays the server's real values) but can't be changed with `config set`.
var ReadOnly = []string{"agent.state_dir", "local_api.listen", "local_api.clients_file", "local_api.allow_non_loopback"}

// Edit is one requested change: a setting and its new value (bool, int, string or []string, matching the setting).
type Edit struct {
	Key   string
	Value any
}

// field finds the struct field for a dotted key by its yaml tags.
func field(c *config.Config, key string) (reflect.Value, error) {
	v := reflect.ValueOf(c).Elem()
	for _, part := range strings.Split(key, ".") {
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, fmt.Errorf("unknown setting %q", key)
		}
		found := false
		for i := 0; i < v.NumField(); i++ {
			tag := strings.Split(v.Type().Field(i).Tag.Get("yaml"), ",")[0]
			if tag == part && tag != "" && tag != "-" {
				v, found = v.Field(i), true
				break
			}
		}
		if !found {
			return reflect.Value{}, fmt.Errorf("unknown setting %q", key)
		}
	}
	return v, nil
}

// KindOf returns the kind of an editable or read-only setting.
func KindOf(key string) (Kind, error) {
	if !slices.Contains(Editable, key) && !slices.Contains(ReadOnly, key) {
		return "", fmt.Errorf("%q is not a setting that can be managed (see `tidywipe config get`)", key)
	}
	f, err := field(config.Defaults(), key)
	if err != nil {
		return "", err
	}
	switch f.Kind() {
	case reflect.Bool:
		return Bool, nil
	case reflect.Int:
		return Int, nil
	case reflect.String:
		return String, nil
	case reflect.Slice:
		if f.Type().Elem().Kind() == reflect.String {
			return List, nil
		}
	}
	return "", fmt.Errorf("internal error: %q has an unsupported type", key)
}

// Get returns a setting's value from a decoded configuration.
func Get(c *config.Config, key string) (any, error) {
	f, err := field(c, key)
	if err != nil {
		return nil, err
	}
	if f.Kind() == reflect.Slice && f.IsNil() {
		return []string{}, nil
	}
	return f.Interface(), nil
}

// set changes a setting in a decoded configuration (the expected result of an edit).
func set(c *config.Config, e Edit) error {
	f, err := field(c, e.Key)
	if err != nil {
		return err
	}
	v := reflect.ValueOf(e.Value)
	if !v.Type().AssignableTo(f.Type()) {
		return fmt.Errorf("%s: wrong value type", e.Key)
	}
	f.Set(v)
	return nil
}

// ParseAssignment reads one KEY=VALUE argument. Booleans are true/false, integers decimal, lists a JSON array of
// strings, strings as given. Strings may not contain control characters.
func ParseAssignment(arg string) (Edit, error) {
	key, raw, ok := strings.Cut(arg, "=")
	if !ok || key == "" {
		return Edit{}, fmt.Errorf("%q: expected KEY=VALUE", arg)
	}
	if !slices.Contains(Editable, key) {
		if slices.Contains(ReadOnly, key) {
			return Edit{}, fmt.Errorf("%s can't be changed with config set (it is shown for information only)", key)
		}
		return Edit{}, fmt.Errorf("%q is not a setting that can be changed", key)
	}
	kind, err := KindOf(key)
	if err != nil {
		return Edit{}, err
	}
	switch kind {
	case Bool:
		switch raw {
		case "true":
			return Edit{key, true}, nil
		case "false":
			return Edit{key, false}, nil
		}
		return Edit{}, fmt.Errorf("%s must be true or false", key)
	case Int:
		n, err := strconv.Atoi(raw)
		if err != nil || len(raw) > 10 {
			return Edit{}, fmt.Errorf("%s must be a whole number", key)
		}
		return Edit{key, n}, nil
	case String:
		if err := plainText(raw); err != nil {
			return Edit{}, fmt.Errorf("%s: %v", key, err)
		}
		return Edit{key, raw}, nil
	case List:
		var list []string
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return Edit{}, fmt.Errorf("%s must be a JSON list of strings, e.g. [\"a\", \"b\"]", key)
		}
		if len(list) > 100 {
			return Edit{}, fmt.Errorf("%s lists more than 100 entries", key)
		}
		for _, s := range list {
			if err := plainText(s); err != nil || s == "" {
				return Edit{}, fmt.Errorf("%s: entries must be non-empty text without control characters", key)
			}
		}
		if list == nil {
			list = []string{}
		}
		return Edit{key, list}, nil
	}
	return Edit{}, fmt.Errorf("internal error: %s", key)
}

func plainText(s string) error {
	if len(s) > 4096 {
		return fmt.Errorf("value is too long")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			return fmt.Errorf("value contains a control character")
		}
	}
	return nil
}
