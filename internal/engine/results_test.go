package engine

import (
	"encoding/json"
	"testing"

	"github.com/zekurio/bridgerr/internal/sandbox"
)

// A key nobody reads is a mistake, whichever hook returned it.
func TestUnknownKeysInResults(t *testing.T) {
	for _, tc := range []struct{ hook, result, want string }{
		{sandbox.HookFind, `{"externalId":1,"secrets":[]}`, `unknown key "secrets" (known: externalId, state, info)`},
		{sandbox.HookRegister, `{"id":7}`, `unknown key "id" (known: externalId, state, info, secrets)`},
		{sandbox.HookRegister, `{"externalId":1,"message":"Hello"}`, `unknown key "message" (known: externalId, state, info, secrets)`},
		{sandbox.HookUpdate, `{"infos":{}}`, `unknown key "infos" (known: externalId, state, info). Did you mean "info"?`},
		{sandbox.HookSuspend, `{"secrets":[]}`, `unknown key "secrets" (known: externalId, state, info)`},
		{sandbox.HookResume, `{"exists":true}`, `unknown key "exists" (known: message, externalId, state, info, secrets)`},
		{sandbox.HookDelete, `{"rowsAffected":1}`, `unknown key "rowsAffected" (known: none)`},
		{sandbox.HookStatus, `{"exist":true}`, `unknown key "exist" (known: exists, info). Did you mean "exists"?`},
		{sandbox.HookAction, `{"text":"Done."}`, `unknown key "text" (known: message, externalId, state, info, secrets)`},
		{sandbox.HookAction, `{"secrets":[{"label":"Password","value":"x","hint":"y"}]}`, `secrets[0] has an unknown key "hint" (known: label, value, description)`},
		{sandbox.HookAction, `{"info":[{"label":"a","value":"b"},{"label":"a","text":"b"}]}`, `info[1] has an unknown key "text" (known: label, value)`},
		{sandbox.HookAction, `{"info":[{"name":"a","value":"b"}]}`, `info must be an object or an array of { label, value }`},
		{sandbox.HookResume, `{"message":"Hi","externalId":"a","state":{"any":1},"info":{"Any":1},"secrets":[{"label":"a","value":"b","description":"c"}]}`, ""},
		{sandbox.HookStatus, `{"exists":true,"info":[{"label":"2024","value":1}]}`, ""},
		{sandbox.HookDelete, `null`, ""},
		{sandbox.HookSuspend, `{}`, ""},
	} {
		got := ""
		if _, err := CheckResult(tc.hook, json.RawMessage(tc.result)); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%s returned %s:\ngot  %s\nwant %s", tc.hook, tc.result, got, tc.want)
		}
	}
}
