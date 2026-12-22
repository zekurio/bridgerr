package scenario

import (
	"encoding/json"

	"github.com/zekurio/bridgerr/internal/connector"
	"github.com/zekurio/bridgerr/internal/engine"
	"github.com/zekurio/bridgerr/internal/sandbox"
	"github.com/zekurio/bridgerr/internal/store"
)

// Report is the outcome of one scenario file.
type Report struct {
	File        string            `json:"file"`
	Name        string            `json:"name,omitempty"`
	Script      string            `json:"script,omitempty"`
	OK          bool              `json:"ok"`
	Problems    []string          `json:"problems"`
	Warnings    []string          `json:"warnings"`
	Connections map[string]string `json:"connections"`
	Steps       []*StepReport     `json:"steps"`
	DurationMS  int64             `json:"duration_ms"`
}

// StepReport is the outcome of one step.
type StepReport struct {
	Run  string `json:"run"`
	Name string `json:"name,omitempty"`
	OK   bool   `json:"ok"`
	// Skipped says why the step did not run; such a step is not a failure of
	// its own.
	Skipped string `json:"skipped,omitempty"`
	// Problem is a reason the step could not run or cannot count.
	Problem  string    `json:"problem,omitempty"`
	Failures []Failure `json:"failures,omitempty"`
	Error    *Error    `json:"error,omitempty"`

	User        *sandbox.UserData `json:"user,omitempty"`
	Options     json.RawMessage   `json:"options,omitempty"`
	PrevOptions json.RawMessage   `json:"prev_options,omitempty"`
	// Link is the link after the step; null when there is none.
	Link       *LinkReport          `json:"link"`
	Message    string               `json:"message,omitempty"`
	Secrets    []engine.Secret      `json:"secrets,omitempty"`
	Warnings   []string             `json:"warnings,omitempty"`
	Logs       []sandbox.LogLine    `json:"logs,omitempty"`
	Calls      []connector.MockCall `json:"calls,omitempty"`
	DurationMS int64                `json:"duration_ms"`
}

// LinkReport is the link as it stands after a step.
type LinkReport struct {
	ExternalID string           `json:"external_id"`
	Status     string           `json:"status"`
	State      map[string]any   `json:"state"`
	Info       []store.InfoItem `json:"info"`
}

// Error is a failed hook in a report.
type Error struct {
	*sandbox.Error
	// UserSees is what the portal would show the end user.
	UserSees string
	// Expected marks a refusal the step asked for.
	Expected bool
}

type errorJSON struct {
	Kind        string         `json:"kind"`
	Name        string         `json:"name,omitempty"`
	Message     string         `json:"message"`
	Code        string         `json:"code,omitempty"`
	Frame       *sandbox.Frame `json:"frame,omitempty"`
	Stack       string         `json:"stack,omitempty"`
	Cause       *errorJSON     `json:"cause,omitempty"`
	UserMessage string         `json:"user_message,omitempty"`
	Expected    bool           `json:"expected,omitempty"`
}

func toErrorJSON(e *sandbox.Error) *errorJSON {
	if e == nil {
		return nil
	}
	return &errorJSON{Kind: e.Kind, Name: e.Name, Message: e.Message, Code: e.Code, Frame: e.Frame, Stack: e.Stack, Cause: toErrorJSON(e.Cause)}
}

func (e *Error) MarshalJSON() ([]byte, error) {
	out := toErrorJSON(e.Error)
	out.UserMessage, out.Expected = e.UserSees, e.Expected
	return json.Marshal(out)
}

// NewError wraps a hook's error for a report; nil stays nil.
func NewError(e *sandbox.Error) *Error {
	if e == nil {
		return nil
	}
	return &Error{Error: e, UserSees: e.UserMessage()}
}

func reportLink(l *store.Link) *LinkReport {
	if l == nil {
		return nil
	}
	state := make(map[string]any, len(l.State))
	for k, v := range l.State {
		state[k] = v
	}
	return &LinkReport{ExternalID: l.ExternalID, Status: l.Status, State: state, Info: append([]store.InfoItem{}, l.Info...)}
}

// RedactCall removes values the outcome tracks as secret from a call.
func RedactCall(c connector.MockCall, out *sandbox.Outcome) connector.MockCall {
	raw, err := json.Marshal(c)
	if err != nil {
		return c
	}
	// Text by text: the JSON around them would hide a password with quotes.
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return c
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			return out.Redact(x)
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case map[string]any:
			for k := range x {
				x[k] = walk(x[k])
			}
		}
		return v
	}
	var clean connector.MockCall
	if raw, err = json.Marshal(walk(v)); err != nil || json.Unmarshal(raw, &clean) != nil {
		return c
	}
	return clean
}

const hidden = "[hidden]"

func maskSecrets(in []engine.Secret, show bool) []engine.Secret {
	out := append([]engine.Secret(nil), in...)
	for i := range out {
		if !show {
			out[i].Value = hidden
		}
	}
	return out
}
