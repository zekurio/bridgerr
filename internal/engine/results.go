package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// Limits on what a hook may hand back for storage or display.
const (
	maxExternalID  = 512
	maxStateBytes  = 64 << 10
	maxInfoItems   = 24
	maxInfoLabel   = 64
	maxInfoValue   = 512
	maxSecrets     = sandbox.MaxSecrets
	maxSecretBytes = 16 << 10
	maxMessage     = 500
	minSecretScan  = 6
)

// hookResult is the validated return value of a hook.
type hookResult struct {
	ExternalID    string
	HasExternalID bool
	State         map[string]any
	HasState      bool
	Info          []store.InfoItem
	HasInfo       bool
	Secrets       []Secret
	Message       string
	Exists        *bool
	// Warnings are problems that were repaired rather than rejected.
	Warnings []string
}

// resultKeys lists what each hook can return.
var resultKeys = map[string][]string{
	sandbox.HookFind:     {"externalId", "state", "info"},
	sandbox.HookRegister: {"externalId", "state", "info", "secrets"},
	sandbox.HookUpdate:   {"externalId", "state", "info"},
	sandbox.HookSuspend:  {"externalId", "state", "info"},
	sandbox.HookResume:   {"message", "externalId", "state", "info", "secrets"},
	sandbox.HookDelete:   {},
	sandbox.HookStatus:   {"exists", "info"},
	sandbox.HookAction:   {"message", "externalId", "state", "info", "secrets"},
}

// unknownKey is an error that reads as the end of "register() returned …".
type unknownKey string

func (e unknownKey) Error() string { return string(e) }

// checkKeys reports the first key of obj that means nothing.
func checkKeys[V any](obj map[string]V, known ...string) error {
	if p := sandbox.UnknownKeys(slices.Collect(maps.Keys(obj)), known...); len(p) > 0 {
		return unknownKey(p[0])
	}
	return nil
}

var errSecretInID = errors.New("externalId contains a value that was also returned as a secret; secrets are never stored")

// parseResult validates the JSON a hook returned. A hook returning nothing
// yields an empty result.
func parseResult(hook string, raw json.RawMessage) (*hookResult, error) {
	res := &hookResult{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return res, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, errors.New("the hook must return an object (or nothing)")
	}
	if err := checkKeys(obj, resultKeys[hook]...); err != nil {
		return nil, err
	}

	if v, ok := obj["externalId"]; ok && !isNull(v) {
		var id any
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.UseNumber()
		_ = dec.Decode(&id)
		switch x := id.(type) {
		case string:
			res.ExternalID = x
		case json.Number:
			res.ExternalID = x.String()
		default:
			return nil, errors.New("externalId must be a string or a number")
		}
		if strings.TrimSpace(res.ExternalID) == "" {
			return nil, errors.New("externalId must not be empty")
		}
		if len(res.ExternalID) > maxExternalID {
			return nil, fmt.Errorf("externalId is longer than %d bytes", maxExternalID)
		}
		res.HasExternalID = true
	}

	if v, ok := obj["state"]; ok && !isNull(v) {
		if len(v) > maxStateBytes {
			return nil, fmt.Errorf("state is larger than %d KiB", maxStateBytes>>10)
		}
		if err := json.Unmarshal(v, &res.State); err != nil {
			return nil, errors.New("state must be an object")
		}
		res.HasState = true
	}

	if v, ok := obj["info"]; ok && !isNull(v) {
		info, err := parseInfo(v)
		if err != nil {
			return nil, err
		}
		res.Info, res.HasInfo = info, true
	}

	if v, ok := obj["secrets"]; ok && !isNull(v) {
		var list []map[string]any
		if err := json.Unmarshal(v, &list); err != nil {
			return nil, errors.New("secrets must be an array of { label, value }")
		}
		if len(list) > maxSecrets {
			return nil, fmt.Errorf("at most %d secrets can be returned", maxSecrets)
		}
		for i, s := range list {
			if err := checkKeys(s, "label", "value", "description"); err != nil {
				return nil, fmt.Errorf("secrets[%d] has an %w", i, err)
			}
			label, _ := s["label"].(string)
			value, okv := s["value"].(string)
			if strings.TrimSpace(label) == "" || !okv || value == "" {
				return nil, fmt.Errorf("secrets[%d] needs a non-empty string label and value", i)
			}
			if len(value) > maxSecretBytes {
				return nil, fmt.Errorf("secrets[%d].value is too large", i)
			}
			sec := Secret{Label: truncate(label, maxInfoLabel), Value: value}
			if d, ok := s["description"].(string); ok && d != "" {
				d = truncate(d, maxMessage)
				sec.Description = &d
			}
			res.Secrets = append(res.Secrets, sec)
		}
	}

	if v, ok := obj["message"]; ok && !isNull(v) {
		var msg string
		if err := json.Unmarshal(v, &msg); err != nil {
			return nil, errors.New("message must be a string")
		}
		res.Message = truncate(strings.TrimSpace(msg), maxMessage)
	}

	if v, ok := obj["exists"]; ok && !isNull(v) {
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			return nil, errors.New("exists must be a boolean")
		}
		res.Exists = &b
	}

	res.guardSecrets()
	if res.HasExternalID {
		for _, s := range res.Secrets {
			if len(s.Value) >= minSecretScan && strings.Contains(res.ExternalID, s.Value) {
				return nil, errSecretInID
			}
		}
	}
	return res, nil
}

func isNull(v json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(v), []byte("null")) }

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// parseInfo accepts `{ Label: value, … }` (key order is preserved) or
// `[{ label, value }, …]`. Values are scalars; nulls are dropped.
func parseInfo(raw json.RawMessage) ([]store.InfoItem, error) {
	raw = bytes.TrimSpace(raw)
	items := []store.InfoItem{}
	add := func(label string, v any) error {
		var value string
		switch x := v.(type) {
		case nil:
			return nil
		case string:
			value = x
		case json.Number:
			value = x.String()
		case bool:
			value = strconv.FormatBool(x)
		default:
			return fmt.Errorf("info.%s must be a string, number, boolean or null", label)
		}
		label = strings.TrimSpace(label)
		if label == "" {
			return nil
		}
		if len(items) >= maxInfoItems {
			return fmt.Errorf("info has more than %d entries", maxInfoItems)
		}
		items = append(items, store.InfoItem{Label: truncate(label, maxInfoLabel), Value: truncate(value, maxInfoValue)})
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("info must be an object")
	}
	switch tok {
	case json.Delim('{'):
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, errors.New("info must be an object")
			}
			key, _ := kt.(string)
			var v any
			if err := dec.Decode(&v); err != nil {
				return nil, errors.New("info must be an object")
			}
			if err := add(key, v); err != nil {
				return nil, err
			}
		}
	case json.Delim('['):
		for i := 0; dec.More(); i++ {
			var entry map[string]any
			err := dec.Decode(&entry)
			label, ok := entry["label"].(string)
			if err != nil || !ok {
				return nil, errors.New("info must be an object or an array of { label, value }")
			}
			if err := checkKeys(entry, "label", "value"); err != nil {
				return nil, fmt.Errorf("info[%d] has an %w", i, err)
			}
			if err := add(label, entry["value"]); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("info must be an object")
	}
	return items, nil
}

// guardSecrets enforces that a value returned as a one-time secret is not
// also persisted through state or info. Offending fields are dropped (the
// account already exists in the app, so failing here would orphan it).
func (r *hookResult) guardSecrets() {
	var values []string
	for _, s := range r.Secrets {
		if len(s.Value) >= minSecretScan {
			values = append(values, s.Value)
		}
	}
	if len(values) == 0 {
		return
	}
	contains := func(v any) bool {
		b, _ := json.Marshal(v)
		var decoded string
		for _, s := range values {
			if bytes.Contains(b, []byte(s)) {
				return true
			}
			// also catch values that JSON escaped (quotes, backslashes, …)
			if enc, _ := json.Marshal(s); len(enc) > 2 {
				decoded = string(enc[1 : len(enc)-1])
				if decoded != s && bytes.Contains(b, []byte(decoded)) {
					return true
				}
			}
		}
		return false
	}
	if r.HasState && contains(r.State) {
		r.State, r.HasState = nil, false
		r.Warnings = append(r.Warnings, "state contained a value that was also returned as a secret; state was not stored")
	}
	if r.HasInfo && contains(r.Info) {
		r.Info, r.HasInfo = nil, false
		r.Warnings = append(r.Warnings, "info contained a value that was also returned as a secret; info was not stored")
	}
}

// apply writes a hook result onto a link. replaceState selects register
// semantics (state replaced) over update/action semantics (state merged).
func (r *hookResult) apply(l *store.Link, replaceState bool) {
	if r.HasExternalID {
		l.ExternalID = r.ExternalID
	}
	if r.HasState {
		if replaceState || l.State == nil {
			l.State = r.State
		} else {
			for k, v := range r.State {
				l.State[k] = v
			}
		}
	}
	if r.HasInfo {
		l.Info = r.Info
	}
}

// DiffEntry is one top-level difference between two option objects.
type DiffEntry struct {
	Key string `json:"key"`
	Old any    `json:"old"`
	New any    `json:"new"`
}

// DiffOptions lists the top-level keys whose values differ.
func DiffOptions(old, new json.RawMessage) []DiffEntry {
	var a, b map[string]any
	_ = json.Unmarshal(old, &a)
	_ = json.Unmarshal(new, &b)
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	out := []DiffEntry{}
	for k := range keys {
		av, bv := a[k], b[k]
		aj, _ := json.Marshal(av)
		bj, _ := json.Marshal(bv)
		if !bytes.Equal(aj, bj) {
			out = append(out, DiffEntry{Key: k, Old: av, New: bv})
		}
	}
	sortDiff(out)
	return out
}

func sortDiff(d []DiffEntry) {
	for i := 1; i < len(d); i++ {
		for j := i; j > 0 && d[j].Key < d[j-1].Key; j-- {
			d[j], d[j-1] = d[j-1], d[j]
		}
	}
}

// changedKeys summarises a diff for the audit log without leaking values.
func changedKeys(old, new json.RawMessage) string {
	d := DiffOptions(old, new)
	if len(d) == 0 {
		return ""
	}
	keys := make([]string, len(d))
	for i, e := range d {
		keys[i] = e.Key
	}
	return strings.Join(keys, ", ")
}

// ResultSummary is a validated hook result, for tooling such as
// `bridgerr test`.
type ResultSummary struct {
	ExternalID string
	State      map[string]any
	Info       []store.InfoItem
	Secrets    []Secret
	Message    string
	Exists     *bool
	// Warnings are problems bridgerr repairs instead of rejecting, e.g. a
	// secret that also appeared in state.
	Warnings []string

	hook string
	res  *hookResult
}

// Apply writes the result onto a link by the rules the engine follows:
// register replaces the stored state, every other hook merges into it.
func (r *ResultSummary) Apply(l *store.Link) { r.res.apply(l, r.hook == sandbox.HookRegister) }

// CheckResult validates what a hook returned by the rules of the engine. The
// engine is more forgiving in one place, see salvageResult.
func CheckResult(hook string, raw json.RawMessage) (*ResultSummary, error) {
	hr, err := checkResult(hook, raw)
	if err != nil {
		return nil, err
	}
	return &ResultSummary{
		ExternalID: hr.ExternalID, State: hr.State, Info: hr.Info, Secrets: hr.Secrets,
		Message: hr.Message, Exists: hr.Exists, Warnings: hr.Warnings,
		hook: hook, res: hr,
	}, nil
}

func checkResult(hook string, raw json.RawMessage) (*hookResult, error) {
	hr, err := parseResult(hook, raw)
	if err != nil {
		return nil, err
	}
	switch hook {
	case sandbox.HookRegister:
		if !hr.HasExternalID {
			return nil, errors.New("externalId is required")
		}
	case sandbox.HookStatus:
		if hr.Exists == nil {
			return nil, errors.New("exists (boolean) is required")
		}
	case sandbox.HookFind:
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && !isNull(trimmed) && !hr.HasExternalID {
			return nil, errors.New("externalId is required (return null when there is no match)")
		}
	}
	return hr, nil
}

// salvageResult keeps the usable parts of a register result that was
// rejected. It returns nil when the account cannot be identified, or when its
// identifier contains a secret and must not be stored.
func salvageResult(raw json.RawMessage) *hookResult {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	parse := func(fields map[string]json.RawMessage) (*hookResult, error) {
		b, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		return checkResult(sandbox.HookRegister, b)
	}
	keep := map[string]json.RawMessage{"externalId": obj["externalId"]}
	if _, err := parse(keep); err != nil {
		return nil
	}
	dropped := sandbox.UnknownKeys(slices.Collect(maps.Keys(obj)), resultKeys[sandbox.HookRegister]...)
	for _, field := range []string{"secrets", "state", "info"} {
		if _, ok := obj[field]; !ok {
			continue
		}
		keep[field] = obj[field]
		if _, err := parse(keep); err != nil {
			if errors.Is(err, errSecretInID) {
				return nil
			}
			delete(keep, field)
			dropped = append(dropped, field+" was not stored: "+err.Error())
		}
	}
	hr, err := parse(keep)
	if err != nil {
		return nil
	}
	hr.Warnings = append(hr.Warnings, dropped...)
	return hr
}
