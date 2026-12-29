package install

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

// EnableLocalAPIInConfig returns an existing configuration with local_api.enabled set to true. It changes only that
// value's text: comments, order, formatting and every other setting stay exactly as they are. A configuration without a
// local_api section gets one appended (`local_api:` / `enabled: true`; the other local_api settings keep their
// defaults). changed is false when the API is already on.
//
// It refuses (and nothing should be written) when the file isn't a valid configuration, when it can't make the change
// in place (flow-style YAML, a local_api section without an enabled key, an unusual spelling of false), or when the
// result would differ from the original in anything but local_api.enabled.
func EnableLocalAPIInConfig(data []byte) (out []byte, changed bool, err error) {
	before, err := config.Parse(data)
	if err != nil {
		return nil, false, fmt.Errorf("the current configuration can't be read (%v); fix it first", err)
	}
	if before.LocalAPI.Enabled {
		return data, false, nil
	}
	if out, err = editLocalAPIEnabled(data); err != nil {
		return nil, false, err
	}
	after, err := config.Parse(out)
	if err != nil {
		return nil, false, fmt.Errorf("internal error: the edited configuration doesn't parse: %v", err)
	}
	want := *before
	want.LocalAPI.Enabled = true
	if !after.LocalAPI.Enabled || !reflect.DeepEqual(&want, after) {
		return nil, false, errors.New("internal error: the edit would change more than local_api.enabled")
	}
	return out, true, nil
}

func editLocalAPIEnabled(data []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	appendSection := func() []byte {
		out := bytes.Clone(data)
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		return append(out, []byte("\n# local_api.enabled was set by `tidywipe agent install --enable-local-api-in-config`.\nlocal_api:\n  enabled: true\n")...)
	}
	if len(doc.Content) == 0 { // empty file: all defaults
		return appendSection(), nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || root.Style&yaml.FlowStyle != 0 {
		return nil, errors.New("the configuration isn't a block-style YAML mapping; set local_api.enabled: true by hand")
	}
	section := mappingValue(root, "local_api")
	if section == nil {
		return appendSection(), nil
	}
	if section.Kind != yaml.MappingNode {
		return nil, errors.New("local_api in the configuration isn't a mapping; set local_api.enabled: true by hand")
	}
	v := mappingValue(section, "enabled")
	if v == nil {
		return nil, errors.New("local_api has no enabled key in the configuration; add `enabled: true` under local_api by hand")
	}
	if v.Kind != yaml.ScalarNode || v.Style != 0 || v.Value != "false" {
		return nil, fmt.Errorf("local_api.enabled is written as %q; change it to true by hand", v.Value)
	}
	off, ok := offsetOf(data, v.Line, v.Column)
	if !ok || !bytes.HasPrefix(data[off:], []byte("false")) {
		return nil, errors.New("internal error: local_api.enabled wasn't found where the parser reported it")
	}
	replacement := "true"
	if end := off + len("false"); end < len(data) && (data[end] == ' ' || data[end] == '\t') {
		replacement = "true " // keeps a trailing comment in its column
	}
	out := make([]byte, 0, len(data))
	out = append(out, data[:off]...)
	out = append(out, replacement...)
	return append(out, data[off+len("false"):]...), nil
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	var found *yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		if k := m.Content[i]; k.Kind == yaml.ScalarNode && k.Value == key {
			if found != nil {
				return nil // a duplicate key is rejected by the decoder anyway
			}
			found = m.Content[i+1]
		}
	}
	return found
}

// offsetOf converts the parser's 1-based line and column (in characters) to a byte offset.
func offsetOf(data []byte, line, column int) (int, bool) {
	if line < 1 || column < 1 {
		return 0, false
	}
	off := 0
	for l := 1; l < line; l++ {
		i := bytes.IndexByte(data[off:], '\n')
		if i < 0 {
			return 0, false
		}
		off += i + 1
	}
	for c := 1; c < column; c++ {
		if off >= len(data) || data[off] == '\n' {
			return 0, false
		}
		_, n := utf8.DecodeRune(data[off:])
		off += n
	}
	return off, off < len(data)
}
