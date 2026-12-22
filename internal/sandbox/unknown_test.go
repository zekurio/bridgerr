package sandbox

import (
	"strings"
	"testing"
)

func TestUnknownKeys(t *testing.T) {
	known := []string{"externalId", "state", "info", "secrets"}
	for key, want := range map[string]string{
		"id":         `unknown key "id" (known: externalId, state, info, secrets)`,
		"secret":     `unknown key "secret" (known: externalId, state, info, secrets). Did you mean "secrets"?`,
		"externalID": `unknown key "externalID" (known: externalId, state, info, secrets). Did you mean "externalId"?`,
		"sttae":      `unknown key "sttae" (known: externalId, state, info, secrets). Did you mean "state"?`,
		"imfo":       `unknown key "imfo" (known: externalId, state, info, secrets). Did you mean "info"?`,
		"infoo":      `unknown key "infoo" (known: externalId, state, info, secrets). Did you mean "info"?`,
		"":           `unknown key "" (known: externalId, state, info, secrets)`,
	} {
		if got := strings.Join(UnknownKeys([]string{key, "info"}, known...), "; "); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	if got := UnknownKeys([]string{"b", "a"}); len(got) != 2 || got[0] != `unknown key "a" (known: none)` {
		t.Errorf("got %q", got)
	}
	if got := UnknownKeys([]string{"info", "state"}, known...); got != nil {
		t.Errorf("got %q", got)
	}
}
