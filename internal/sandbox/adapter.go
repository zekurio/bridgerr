package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SelectOption is one choice of a "select" input.
type SelectOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// InputField describes one form field of a custom action. The JSON tags are
// the HTTP API's shape.
type InputField struct {
	Name        string         `json:"name"`
	Label       string         `json:"label"`
	Type        string         `json:"type"`
	Description *string        `json:"description"`
	Placeholder *string        `json:"placeholder"`
	Required    bool           `json:"required"`
	Default     any            `json:"default"`
	Options     []SelectOption `json:"options"`
	MinLength   *int           `json:"min_length"`
	MaxLength   *int           `json:"max_length"`
	Pattern     *string        `json:"pattern"`
	Min         *float64       `json:"min"`
	Max         *float64       `json:"max"`

	pattern *regexp.Regexp
}

// ActionDef is the UI-facing definition of a custom action.
type ActionDef struct {
	ID          string       `json:"id"`
	Label       string       `json:"label"`
	Description *string      `json:"description"`
	Confirm     *string      `json:"confirm"`
	Dangerous   bool         `json:"dangerous"`
	Inputs      []InputField `json:"inputs"`
}

// Adapter is a loaded script together with what it exports.
type Adapter struct {
	// Path is where the script was read from; Name its base name.
	Path    string
	Name    string
	Source  string
	Hooks   []string
	Actions []ActionDef
	// Requires is nil when the script does not declare what it needs.
	Requires *Requires
}

// Has reports whether the script exports the hook.
func (a *Adapter) Has(hook string) bool {
	if a == nil {
		return false
	}
	for _, h := range a.Hooks {
		if h == hook {
			return true
		}
	}
	return false
}

// Action returns the definition of a custom action.
func (a *Adapter) Action(id string) *ActionDef {
	if a == nil {
		return nil
	}
	for i := range a.Actions {
		if a.Actions[i].ID == id {
			return &a.Actions[i]
		}
	}
	return nil
}

// LoadError reports why a script cannot be used. It carries every problem
// found, not just the first.
type LoadError struct {
	Path string
	// Problems are sentences for the operator. One about a line of the script
	// ends in its location and continues with the code frame on the lines
	// below.
	Problems []string
	// Frame is that line, when there is one.
	Frame *Frame
}

func (e *LoadError) Error() string { return strings.Join(e.Problems, "\n") }

// Summary is the error on a single line, for the server log.
func (e *LoadError) Summary() string {
	short := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		short[i], _, _ = strings.Cut(p, "\n")
	}
	return strings.Join(short, "; ")
}

var (
	actionIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	inputNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	inputTypes  = map[string]bool{"text": true, "password": true, "email": true, "number": true, "textarea": true, "select": true, "checkbox": true}
)

// LoadAdapter reads a script, evaluates it in the sandbox (without any
// connection) and validates what it exports.
func (rt *Runtime) LoadAdapter(ctx context.Context, path string) (*Adapter, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, &LoadError{Path: path, Problems: []string{err.Error()}}
	}
	return rt.ParseAdapter(ctx, path, string(src))
}

// ParseAdapter is LoadAdapter for source already in memory.
func (rt *Runtime) ParseAdapter(ctx context.Context, path, src string) (*Adapter, error) {
	a := &Adapter{Path: path, Name: filepath.Base(path), Source: src}
	if !utf8.ValidString(src) {
		return nil, &LoadError{Path: path, Problems: []string{"script is not valid UTF-8"}}
	}
	out := rt.Run(ctx, &Invocation{ScriptName: a.Name, Source: src, Hook: HookDescribe})
	if out.Err != nil {
		msg := out.Err.Error()
		if f := out.Err.Frame; f != nil {
			msg += " (" + f.Location() + ")\n" + f.Excerpt()
		}
		for c := out.Err.Cause; c != nil; c = c.Cause {
			msg += "\ncaused by " + c.Error()
		}
		return nil, &LoadError{Path: path, Problems: []string{msg}, Frame: out.Err.Frame}
	}

	var d struct {
		Keys     []string `json:"keys"`
		Hooks    []string `json:"hooks"`
		Problems []string `json:"problems"`
		Actions  []struct {
			ID          string   `json:"id"`
			Keys        []string `json:"keys"`
			Label       any      `json:"label"`
			Description any      `json:"description"`
			Confirm     any      `json:"confirm"`
			Dangerous   any      `json:"dangerous"`
			Inputs      any      `json:"inputs"`
			HasRun      bool     `json:"hasRun"`
		} `json:"actions"`
		Requires json.RawMessage `json:"requires"`
	}
	if err := json.Unmarshal(out.Result, &d); err != nil {
		return nil, &LoadError{Path: path, Problems: []string{"cannot inspect script exports"}}
	}
	problems := append([]string(nil), d.Problems...)
	for _, p := range UnknownKeys(d.Keys, "requires", "actions", HookOptions, HookFind, HookRegister, HookUpdate, HookSuspend, HookResume, HookDelete, HookStatus) {
		problems = append(problems, "the adapter has an "+p)
	}
	a.Hooks = d.Hooks
	if !a.Has(HookRegister) {
		problems = append(problems, "script must export a register(ctx) function")
	}
	requires, errs := parseRequires(d.Requires)
	a.Requires, problems = requires, append(problems, errs...)

	for _, ra := range d.Actions {
		p := "actions." + ra.ID
		if !actionIDRe.MatchString(ra.ID) {
			problems = append(problems, fmt.Sprintf("%s: action ids must match [a-z0-9][a-z0-9_-]*", p))
			continue
		}
		for _, e := range UnknownKeys(ra.Keys, "label", "description", "confirm", "dangerous", "inputs", "run") {
			problems = append(problems, p+": "+e)
		}
		def := ActionDef{ID: ra.ID, Inputs: []InputField{}}
		label, ok := ra.Label.(string)
		if !ok || strings.TrimSpace(label) == "" {
			problems = append(problems, p+".label must be a non-empty string")
		}
		def.Label = label
		if !ra.HasRun {
			problems = append(problems, p+".run must be a function")
		}
		var perr error
		if def.Description, perr = optString(ra.Description); perr != nil {
			problems = append(problems, p+".description must be a string")
		}
		if def.Confirm, perr = optString(ra.Confirm); perr != nil {
			problems = append(problems, p+".confirm must be a string")
		}
		switch v := ra.Dangerous.(type) {
		case nil:
		case bool:
			def.Dangerous = v
		default:
			problems = append(problems, p+".dangerous must be a boolean")
		}
		if ra.Inputs != nil {
			list, ok := ra.Inputs.([]any)
			if !ok {
				problems = append(problems, p+".inputs must be an array")
			}
			seen := map[string]bool{}
			for i, raw := range list {
				f, errs := parseInput(raw)
				for _, e := range errs {
					problems = append(problems, fmt.Sprintf("%s.inputs[%d]: %s", p, i, e))
				}
				if f == nil {
					continue
				}
				if seen[f.Name] {
					problems = append(problems, fmt.Sprintf("%s.inputs[%d]: duplicate input name %q", p, i, f.Name))
					continue
				}
				seen[f.Name] = true
				def.Inputs = append(def.Inputs, *f)
			}
		}
		a.Actions = append(a.Actions, def)
	}
	if a.Actions == nil {
		a.Actions = []ActionDef{}
	}
	if len(problems) > 0 {
		return nil, &LoadError{Path: path, Problems: problems}
	}
	return a, nil
}

func optString(v any) (*string, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		if x == "" {
			return nil, nil
		}
		return &x, nil
	}
	return nil, errors.New("not a string")
}

func parseInput(raw any) (*InputField, []string) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, []string{"must be an object"}
	}
	errs := UnknownKeys(sortedKeys(m), "name", "label", "type", "description", "placeholder", "required", "default", "options",
		"minLength", "maxLength", "pattern", "min", "max")
	f := &InputField{Type: "text"}
	name, _ := m["name"].(string)
	if !inputNameRe.MatchString(name) {
		return nil, append(errs, "name must be an identifier ([A-Za-z_][A-Za-z0-9_]*)")
	}
	f.Name = name
	if label, ok := m["label"].(string); ok && strings.TrimSpace(label) != "" {
		f.Label = label
	} else {
		errs = append(errs, "label must be a non-empty string")
	}
	if t, ok := m["type"]; ok && t != nil {
		ts, _ := t.(string)
		if !inputTypes[ts] {
			errs = append(errs, fmt.Sprintf("unknown type %v (text, password, email, number, textarea, select, checkbox)", t))
		} else {
			f.Type = ts
		}
	}
	var err error
	if f.Description, err = optString(m["description"]); err != nil {
		errs = append(errs, "description must be a string")
	}
	if f.Placeholder, err = optString(m["placeholder"]); err != nil {
		errs = append(errs, "placeholder must be a string")
	}
	if v, ok := m["required"]; ok && v != nil {
		b, ok := v.(bool)
		if !ok {
			errs = append(errs, "required must be a boolean")
		}
		f.Required = b
	}
	intOpt := func(key string) *int {
		v, ok := m[key]
		if !ok || v == nil {
			return nil
		}
		n, ok := v.(float64)
		if !ok || n < 0 || n != math.Trunc(n) {
			errs = append(errs, key+" must be a non-negative integer")
			return nil
		}
		i := int(n)
		return &i
	}
	numOpt := func(key string) *float64 {
		v, ok := m[key]
		if !ok || v == nil {
			return nil
		}
		n, ok := v.(float64)
		if !ok {
			errs = append(errs, key+" must be a number")
			return nil
		}
		return &n
	}
	f.MinLength, f.MaxLength = intOpt("minLength"), intOpt("maxLength")
	f.Min, f.Max = numOpt("min"), numOpt("max")
	if v, ok := m["pattern"]; ok && v != nil {
		ps, ok := v.(string)
		if !ok {
			errs = append(errs, "pattern must be a string")
		} else if ps != "" {
			re, err := regexp.Compile(`^(?:` + ps + `)$`)
			if err != nil {
				errs = append(errs, "pattern is not a valid regular expression (RE2 syntax): "+err.Error())
			} else {
				f.Pattern, f.pattern = &ps, re
			}
		}
	}
	if v, ok := m["options"]; ok && v != nil {
		list, ok := v.([]any)
		if !ok {
			errs = append(errs, "options must be an array")
		}
		for _, o := range list {
			switch x := o.(type) {
			case string:
				f.Options = append(f.Options, SelectOption{Value: x, Label: x})
			case map[string]any:
				for _, e := range UnknownKeys(sortedKeys(x), "value", "label") {
					errs = append(errs, "options[]: "+e)
				}
				val, ok := x["value"].(string)
				if !ok {
					errs = append(errs, "options[].value must be a string")
					continue
				}
				label, _ := x["label"].(string)
				if label == "" {
					label = val
				}
				f.Options = append(f.Options, SelectOption{Value: val, Label: label})
			default:
				errs = append(errs, "options must contain strings or { value, label }")
			}
		}
	}
	if f.Type == "select" && len(f.Options) == 0 {
		errs = append(errs, "a select input needs options")
	}
	if v, ok := m["default"]; ok && v != nil {
		switch v.(type) {
		case string, float64, bool:
			f.Default = v
		default:
			errs = append(errs, "default must be a string, number or boolean")
		}
	}
	return f, errs
}

// InputError is a validation failure of an action's form input.
type InputError struct {
	Field   string
	Message string
}

func (e *InputError) Error() string { return e.Message }

// ValidateInput checks submitted values against the action's inputs and
// returns the cleaned map handed to the script as ctx.input. Every declared
// input is present in the result (null when optional and empty).
func (a *ActionDef) ValidateInput(in map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(a.Inputs))
	known := map[string]bool{}
	for i := range a.Inputs {
		f := &a.Inputs[i]
		known[f.Name] = true
		v, present := in[f.Name]
		if !present || v == nil {
			v = f.Default
		}
		clean, err := f.validate(v)
		if err != nil {
			return nil, &InputError{Field: f.Name, Message: f.Label + ": " + err.Error()}
		}
		out[f.Name] = clean
	}
	for k := range in {
		if !known[k] {
			return nil, &InputError{Field: k, Message: fmt.Sprintf("unknown input %q", k)}
		}
	}
	return out, nil
}

func (f *InputField) validate(v any) (any, error) {
	switch f.Type {
	case "checkbox":
		switch x := v.(type) {
		case nil:
			if f.Required {
				return nil, errors.New("must be checked")
			}
			return false, nil
		case bool:
			if f.Required && !x {
				return nil, errors.New("must be checked")
			}
			return x, nil
		}
		return nil, errors.New("must be true or false")

	case "number":
		var n float64
		switch x := v.(type) {
		case nil:
			if f.Required {
				return nil, errors.New("is required")
			}
			return nil, nil
		case float64:
			n = x
		case json.Number:
			var err error
			if n, err = x.Float64(); err != nil {
				return nil, errors.New("must be a number")
			}
		case string:
			s := strings.TrimSpace(x)
			if s == "" {
				if f.Required {
					return nil, errors.New("is required")
				}
				return nil, nil
			}
			var err error
			if n, err = strconv.ParseFloat(s, 64); err != nil {
				return nil, errors.New("must be a number")
			}
		default:
			return nil, errors.New("must be a number")
		}
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, errors.New("must be a finite number")
		}
		if f.Min != nil && n < *f.Min {
			return nil, fmt.Errorf("must be at least %v", *f.Min)
		}
		if f.Max != nil && n > *f.Max {
			return nil, fmt.Errorf("must be at most %v", *f.Max)
		}
		return n, nil
	}

	// text-like and select
	var s string
	switch x := v.(type) {
	case nil:
	case string:
		s = x
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		s = strconv.FormatBool(x)
	default:
		return nil, errors.New("must be text")
	}
	if f.Type != "password" && f.Type != "textarea" {
		s = strings.TrimSpace(s)
	}
	if s == "" {
		if f.Required {
			return nil, errors.New("is required")
		}
		return nil, nil
	}
	if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return nil, errors.New("contains invalid characters")
	}
	if len(s) > 64*1024 {
		return nil, errors.New("is too long")
	}
	n := utf8.RuneCountInString(s)
	if f.MinLength != nil && n < *f.MinLength {
		return nil, fmt.Errorf("must be at least %d characters", *f.MinLength)
	}
	if f.MaxLength != nil && n > *f.MaxLength {
		return nil, fmt.Errorf("must be at most %d characters", *f.MaxLength)
	}
	switch f.Type {
	case "select":
		for _, o := range f.Options {
			if o.Value == s {
				return s, nil
			}
		}
		return nil, errors.New("is not one of the allowed options")
	case "email":
		at := strings.LastIndex(s, "@")
		if at <= 0 || at == len(s)-1 || strings.ContainsAny(s, " \t\r\n") {
			return nil, errors.New("must be an email address")
		}
	}
	if f.pattern != nil && !f.pattern.MatchString(s) {
		return nil, errors.New("has an invalid format")
	}
	return s, nil
}
