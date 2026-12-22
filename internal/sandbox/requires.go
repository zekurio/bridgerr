package sandbox

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Requires is what an adapter says it needs from its service's YAML.
type Requires struct {
	// Connections maps an alias (`ctx.conn.<alias>`) to the types it accepts.
	Connections map[string][]string
	Settings    map[string]SettingSpec
	Keys        []string
}

// SettingSpec declares one entry of the YAML `settings:` block.
type SettingSpec struct {
	// Type is one of SettingTypes.
	Type string
	// Default is nil when the adapter declares none.
	Default     any
	Optional    bool
	Description string
}

// Required reports whether the YAML must set it.
func (s SettingSpec) Required() bool { return !s.Optional && s.Default == nil }

// SettingTypes are the types a setting can have.
var SettingTypes = []string{"string", "number", "boolean", "string[]", "object"}

var connectionTypes = []string{"postgres", "sqlite", "http"}

// requiredNameRe is what the config accepts as an alias or key name: a name
// it would refuse in the YAML can never be bound.
var requiredNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

// parseRequires reads the `requires` export. A nil Requires means the adapter
// declares nothing, so nothing can be checked.
func parseRequires(raw json.RawMessage) (*Requires, []string) {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil || v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, []string{"requires must be an object"}
	}
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	// section returns the object under key, or nil.
	section := func(of map[string]any, path, key string) map[string]any {
		switch x := of[key].(type) {
		case nil:
		case map[string]any:
			return x
		default:
			bad("%s.%s must be an object", path, key)
		}
		return nil
	}
	unknown := func(of map[string]any, path string, known ...string) {
		for _, p := range UnknownKeys(sortedKeys(of), known...) {
			bad("%s: %s", path, p)
		}
	}

	unknown(m, "requires", "connections", "settings", "keys")
	r := &Requires{Connections: map[string][]string{}, Settings: map[string]SettingSpec{}, Keys: []string{}}

	conns := section(m, "requires", "connections")
	for _, alias := range sortedKeys(conns) {
		p := "requires.connections." + alias
		if !requiredNameRe.MatchString(alias) {
			bad("%s: the name must be an identifier", p)
			continue
		}
		list, ok := conns[alias].([]any)
		if !ok {
			list = []any{conns[alias]}
		}
		var types []string
		for _, t := range list {
			if s, ok := t.(string); ok && slices.Contains(connectionTypes, s) {
				types = append(types, s)
				continue
			}
			types = nil
			break
		}
		if types == nil {
			bad(`%s must be "postgres", "sqlite", "http" or an array of these`, p)
			continue
		}
		r.Connections[alias] = types
	}

	settings := section(m, "requires", "settings")
	for _, name := range sortedKeys(settings) {
		p := "requires.settings." + name
		def, ok := settings[name].(map[string]any)
		if !ok {
			bad(`%s must be an object such as { type: "string" }`, p)
			continue
		}
		unknown(def, p, "type", "default", "optional", "description")
		spec := SettingSpec{Default: def["default"]}
		if spec.Type, _ = def["type"].(string); !slices.Contains(SettingTypes, spec.Type) {
			bad("%s.type must be one of %s", p, strings.Join(SettingTypes, ", "))
			continue
		}
		if spec.Default != nil && !isSetting(spec.Type, spec.Default) {
			bad("%s.default must be %s, not %s", p, settingNoun(spec.Type), describeSetting(spec.Default))
		}
		if v := def["optional"]; v != nil {
			if spec.Optional, ok = v.(bool); !ok {
				bad("%s.optional must be true or false", p)
			}
		}
		if v := def["description"]; v != nil {
			if spec.Description, ok = v.(string); !ok {
				bad("%s.description must be a string", p)
			}
		}
		r.Settings[name] = spec
	}

	if v := m["keys"]; v != nil {
		list, ok := v.([]any)
		if !ok {
			bad(`requires.keys must be an array of names such as ["hmac"]`)
		}
		for i, k := range list {
			name, _ := k.(string)
			if !requiredNameRe.MatchString(name) {
				bad("requires.keys[%d] must be an identifier", i)
				continue
			}
			if !slices.Contains(r.Keys, name) {
				r.Keys = append(r.Keys, name)
			}
		}
	}
	if len(problems) > 0 {
		return nil, problems
	}
	return r, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Bindings is what a service's YAML gives an adapter.
type Bindings struct {
	// Path is where the service is in the YAML, e.g. "services.myapp".
	Path string
	// Connections maps an alias to its connection's type, "" when unknown.
	Connections map[string]string
	Settings    map[string]any
	Keys        []string
}

// CheckBindings compares what the adapter requires with what the YAML gives
// it. Each problem names the YAML key to add or change. Warnings are settings
// the adapter does not declare, most often a misspelled one.
func (a *Adapter) CheckBindings(b Bindings) (problems, warnings []string) {
	if a == nil || a.Requires == nil {
		return nil, nil
	}
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	for _, alias := range sortedKeys(a.Requires.Connections) {
		want := strings.Join(a.Requires.Connections[alias], " or ")
		got, ok := b.Connections[alias]
		switch {
		case !ok:
			bad("%s.connections.%s is missing: the adapter needs a connection of type %s under that name", b.Path, alias, want)
		case got != "" && !slices.Contains(a.Requires.Connections[alias], got):
			bad("%s.connections.%s is a connection of type %s: the adapter needs %s", b.Path, alias, got, want)
		}
	}

	for _, name := range sortedKeys(a.Requires.Settings) {
		spec := a.Requires.Settings[name]
		v := b.Settings[name]
		switch {
		case v == nil && spec.Required():
			about := ""
			if spec.Description != "" {
				about = " (" + strings.TrimSuffix(spec.Description, ".") + ")"
			}
			bad("%s.settings.%s is missing: the adapter needs %s%s", b.Path, name, settingNoun(spec.Type), about)
		case v != nil && !isSetting(spec.Type, v):
			bad("%s.settings.%s must be %s, not %s", b.Path, name, settingNoun(spec.Type), describeSetting(v))
		}
	}
	for _, name := range sortedKeys(b.Settings) {
		if _, ok := a.Requires.Settings[name]; !ok {
			known := "it declares none"
			if len(a.Requires.Settings) > 0 {
				known = "it declares " + strings.Join(sortedKeys(a.Requires.Settings), ", ")
			}
			warnings = append(warnings, fmt.Sprintf("%s.settings.%s is not a setting of this adapter (%s)", b.Path, name, known))
		}
	}

	for _, name := range a.Requires.Keys {
		if !slices.Contains(b.Keys, name) {
			bad("%s.keys.%s is missing: the adapter signs with a key of that name, e.g. keys: { %s: { file: /path/to/secret } }", b.Path, name, name)
		}
	}
	return problems, warnings
}

// isSetting accepts values as YAML and as JSON decode them.
func isSetting(typ string, v any) bool {
	switch typ {
	case "string":
		_, ok := v.(string)
		return ok
	case "number":
		return isNumber(v)
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string[]":
		list, ok := v.([]any)
		for _, x := range list {
			if _, isString := x.(string); !isString {
				return false
			}
		}
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	}
	return false
}

func isNumber(v any) bool {
	switch x := v.(type) {
	case int, int64, uint64:
		return true
	case float64:
		return !math.IsNaN(x) && !math.IsInf(x, 0) // YAML has .nan and .inf
	}
	return false
}

func settingNoun(typ string) string {
	switch typ {
	case "string[]":
		return "a list of strings"
	case "object":
		return "a mapping"
	}
	return "a " + typ
}

// describeSetting names a value's type without repeating the value, which may
// be something that should not be in a log.
func describeSetting(v any) string {
	switch x := v.(type) {
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case []any:
		if len(x) > 0 && isSetting("string[]", v) {
			return "a list of strings"
		}
		return "a list"
	case map[string]any:
		return "a mapping"
	}
	if isNumber(v) {
		return "a number"
	}
	return "something else"
}
