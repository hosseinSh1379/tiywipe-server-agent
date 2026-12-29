package confedit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

// EditText returns the configuration text with the edits applied, and the keys whose value actually changed (an
// edit to the current value changes nothing). Only the text of the changed values is rewritten; a setting missing from
// the file is added under its section (and a missing section at the end). It refuses — returning an error, so nothing
// should be written — when the current text isn't a valid configuration file, when a value can't be changed in place
// (flow-style sections, block scalars, aliases), or when the decoded result differs from the current configuration in
// anything but the requested values.
func EditText(data []byte, edits []Edit) ([]byte, []string, error) {
	before, err := config.Parse(data)
	if err != nil {
		return nil, nil, fmt.Errorf("the current configuration can't be read: %v", err)
	}
	want, _ := config.Parse(data)
	var changed []string
	seen := map[string]bool{}
	for _, e := range edits {
		if seen[e.Key] {
			return nil, nil, fmt.Errorf("%s is listed twice", e.Key)
		}
		seen[e.Key] = true
		old, err := Get(before, e.Key)
		if err != nil {
			return nil, nil, err
		}
		if err := set(want, e); err != nil {
			return nil, nil, err
		}
		if !reflect.DeepEqual(old, e.Value) {
			changed = append(changed, e.Key)
		}
	}
	out := data
	for _, e := range edits {
		if !slicesContains(changed, e.Key) {
			continue
		}
		if out, err = editOne(out, e.Key, render(e.Value)); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", e.Key, err)
		}
	}
	after, err := config.Parse(out)
	if err != nil {
		return nil, nil, fmt.Errorf("internal error: the edited configuration doesn't parse (%v); nothing was changed", err)
	}
	if !reflect.DeepEqual(want, after) {
		return nil, nil, errors.New("internal error: the edit would change more than the selected settings; nothing was changed")
	}
	return out, changed, nil
}

func slicesContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

var plainSafe = regexp.MustCompile(`^[A-Za-z_/][A-Za-z0-9_./@+-]*$`)

// render writes a value as YAML: plain when unambiguous, otherwise double-quoted (JSON string syntax is valid YAML).
func render(v any) string {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case string:
		switch strings.ToLower(x) {
		case "true", "false", "null", "yes", "no", "on", "off", "y", "n":
		default:
			if plainSafe.MatchString(x) {
				return x
			}
		}
		b, _ := json.Marshal(x)
		return string(b)
	case []string:
		parts := make([]string, len(x))
		for i, s := range x {
			parts[i] = render(s)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	panic(fmt.Sprintf("render: unsupported %T", v))
}

func editOne(data []byte, key string, text string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	parts := strings.Split(key, ".")
	if len(doc.Content) == 0 { // an empty file means "all defaults"
		return insertAtEnd(data, parts, 0, text), nil
	}
	node := doc.Content[0]
	for i, part := range parts {
		if node.Kind != yaml.MappingNode || node.Style&yaml.FlowStyle != 0 {
			return nil, errors.New("its section isn't a block-style mapping, so it can't be changed in place")
		}
		k, v, err := entry(node, part)
		if err != nil {
			return nil, err
		}
		if v == nil {
			if node == doc.Content[0] {
				indent := 0
				if len(node.Content) > 0 {
					indent = node.Content[0].Column - 1
				}
				return insertAtEnd(data, parts[i:], indent, text), nil
			}
			return insertInto(data, node, parts[i:], text)
		}
		if i == len(parts)-1 {
			return replace(data, k, v, text)
		}
		node = v
	}
	return nil, errors.New("internal error: no value")
}

func entry(m *yaml.Node, key string) (k, v *yaml.Node, err error) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			if k != nil {
				return nil, nil, fmt.Errorf("%q appears twice in its section", key)
			}
			k, v = m.Content[i], m.Content[i+1]
		}
	}
	if v != nil && (v.Kind == yaml.AliasNode || v.Anchor != "") {
		return nil, nil, errors.New("it uses a YAML anchor or alias, so it can't be changed in place")
	}
	return k, v, nil
}

// replace rewrites the text of the value node v (of key k).
func replace(data []byte, k, v *yaml.Node, text string) ([]byte, error) {
	switch v.Kind {
	case yaml.ScalarNode:
		if v.Tag == "!!null" && v.Value == "" { // "key:" with nothing after it
			at, err := afterColon(data, k)
			if err != nil {
				return nil, err
			}
			return splice(data, at, at, " "+text), nil
		}
		start, ok := offsetOf(data, v.Line, v.Column)
		if !ok {
			return nil, errors.New("internal error: the value wasn't found where the parser reported it")
		}
		end, err := scalarEnd(data, start, v)
		if err != nil {
			return nil, err
		}
		return spliceKeepComment(data, start, end, text), nil
	case yaml.SequenceNode:
		if v.Style&yaml.FlowStyle != 0 {
			start, ok := offsetOf(data, v.Line, v.Column)
			if !ok || data[start] != '[' {
				return nil, errors.New("internal error: the list wasn't found where the parser reported it")
			}
			end, err := flowEnd(data, start)
			if err != nil {
				return nil, err
			}
			return spliceKeepComment(data, start, end, text), nil
		}
		// A block list ("key:" then "- item" lines): replaced by a flow list after the colon. A comment on the key's
		// line is kept; comments between the items go with them.
		at, err := afterColon(data, k)
		if err != nil {
			return nil, err
		}
		keyLineEnd := lineEnd(data, at)
		comment := strings.TrimSpace(string(data[at:keyLineEnd]))
		if comment != "" && !strings.HasPrefix(comment, "#") {
			return nil, errors.New("unexpected text after the key")
		}
		last, err := lastLine(v)
		if err != nil {
			return nil, err
		}
		lineStart, ok := offsetOf(data, last, 1)
		if !ok {
			return nil, errors.New("internal error: the list's end wasn't found")
		}
		repl := " " + text
		if comment != "" {
			repl += "  " + comment
		}
		return splice(data, at, lineEnd(data, lineStart), repl), nil
	}
	return nil, errors.New("it isn't a simple value, so it can't be changed in place")
}

// scalarEnd finds where the scalar token starting at start ends.
func scalarEnd(data []byte, start int, v *yaml.Node) (int, error) {
	switch {
	case v.Style == 0: // plain
		end := start
		for end < len(data) && data[end] != '\n' && data[end] != '\r' {
			if (data[end] == ' ' || data[end] == '\t') && end+1 < len(data) && data[end+1] == '#' {
				break
			}
			end++
		}
		for end > start && (data[end-1] == ' ' || data[end-1] == '\t') {
			end--
		}
		if string(data[start:end]) != v.Value {
			return 0, errors.New("its value spans several lines or has an unusual form, so it can't be changed in place")
		}
		return end, nil
	case v.Style&yaml.DoubleQuotedStyle != 0:
		for i := start + 1; i < len(data); i++ {
			switch data[i] {
			case '\\':
				i++
			case '"':
				return i + 1, nil
			case '\n':
				return 0, errors.New("its quoted value spans several lines, so it can't be changed in place")
			}
		}
	case v.Style&yaml.SingleQuotedStyle != 0:
		for i := start + 1; i < len(data); i++ {
			switch data[i] {
			case '\'':
				if i+1 < len(data) && data[i+1] == '\'' {
					i++
					continue
				}
				return i + 1, nil
			case '\n':
				return 0, errors.New("its quoted value spans several lines, so it can't be changed in place")
			}
		}
	default:
		return 0, errors.New("it is written as a block scalar (| or >), so it can't be changed in place")
	}
	return 0, errors.New("internal error: unterminated value")
}

// flowEnd finds the end of a flow collection starting at start ('[' or '{'), respecting quotes and nesting.
func flowEnd(data []byte, start int) (int, error) {
	depth := 0
	for i := start; i < len(data); i++ {
		switch c := data[i]; c {
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth == 0 {
				return i + 1, nil
			}
		case '"':
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
		case '\'':
			for i++; i < len(data); i++ {
				if data[i] == '\'' {
					if i+1 < len(data) && data[i+1] == '\'' {
						i++
						continue
					}
					break
				}
			}
		case '#':
			if i > start && (data[i-1] == ' ' || data[i-1] == '\t') {
				return 0, errors.New("the list contains a comment, so it can't be changed in place")
			}
		}
	}
	return 0, errors.New("internal error: unterminated list")
}

// afterColon returns the offset just after the ':' that follows the key token k.
func afterColon(data []byte, k *yaml.Node) (int, error) {
	at, ok := offsetOf(data, k.Line, k.Column)
	if !ok || k.Style != 0 || !bytes.HasPrefix(data[at:], []byte(k.Value)) {
		return 0, errors.New("internal error: the key wasn't found where the parser reported it")
	}
	at += len(k.Value)
	for at < len(data) && (data[at] == ' ' || data[at] == '\t') {
		at++
	}
	if at >= len(data) || data[at] != ':' {
		return 0, errors.New("internal error: no ':' after the key")
	}
	return at + 1, nil
}

// lastLine is the last line used by a node and its children.
func lastLine(n *yaml.Node) (int, error) {
	if n.Kind == yaml.ScalarNode && n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return 0, errors.New("its section contains a block scalar (| or >), so nothing can be added to it in place")
	}
	if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "\n") {
		return 0, errors.New("its section contains a value spanning several lines, so nothing can be added to it in place")
	}
	last := n.Line
	for _, c := range n.Content {
		l, err := lastLine(c)
		if err != nil {
			return 0, err
		}
		last = max(last, l)
	}
	return last, nil
}

// insertInto adds parts (the missing rest of the key path) as the last entries of the block mapping m.
func insertInto(data []byte, m *yaml.Node, parts []string, text string) ([]byte, error) {
	if len(m.Content) == 0 {
		return nil, errors.New("its section is empty and written in flow style, so it can't be changed in place")
	}
	indent := m.Content[0].Column - 1
	last, err := lastLine(m)
	if err != nil {
		return nil, err
	}
	lineStart, ok := offsetOf(data, last, 1)
	if !ok {
		return nil, errors.New("internal error: the section's end wasn't found")
	}
	at := lineEnd(data, lineStart)
	block := strings.TrimSuffix(lines(parts, indent, text), "\n")
	return splice(data, at, at, "\n"+block), nil
}

func insertAtEnd(data []byte, parts []string, indent int, text string) []byte {
	out := bytes.Clone(data)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	if len(parts) > 1 && len(out) > 0 {
		out = append(out, '\n')
	}
	return append(out, lines(parts, indent, text)...)
}

func lines(parts []string, indent int, text string) string {
	var b strings.Builder
	for i, p := range parts {
		b.WriteString(strings.Repeat(" ", indent+2*i))
		b.WriteString(p)
		b.WriteString(":")
		if i == len(parts)-1 {
			b.WriteString(" " + text)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func lineEnd(data []byte, from int) int {
	if i := bytes.IndexByte(data[from:], '\n'); i >= 0 {
		end := from + i
		if end > from && data[end-1] == '\r' {
			end--
		}
		return end
	}
	return len(data)
}

func splice(data []byte, start, end int, repl string) []byte {
	out := make([]byte, 0, len(data)+len(repl))
	out = append(out, data[:start]...)
	out = append(out, repl...)
	return append(out, data[end:]...)
}

// spliceKeepComment replaces data[start:end] and keeps a trailing comment on the same line in its column when possible.
func spliceKeepComment(data []byte, start, end int, text string) []byte {
	i := end
	for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	if i < len(data) && data[i] == '#' && i > end {
		pad := (i - start) - utf8.RuneCountInString(text)
		if pad < 1 {
			pad = 1
		}
		return splice(data, start, i, text+strings.Repeat(" ", pad))
	}
	return splice(data, start, end, text)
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
	return off, off <= len(data)
}
