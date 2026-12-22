package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zekurio/bridgerr/internal/store"
)

type obj = map[string]any

func patchOps(ops ...obj) obj {
	return obj{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": ops}
}

// wantOut checks that nothing of eve's access is left.
func (f *fixture) wantOut(eve *browser) {
	f.t.Helper()
	f.srv.Queue.Flush()
	if u := f.user("eve-sub"); u.Active || u.SCIM == nil || u.SCIM.Active || u.Username != "eve" {
		f.t.Errorf("eve: %+v, SCIM %+v", u, u.SCIM)
	}
	if !f.appRow("accounts", "eve").disabled {
		f.t.Error("the account stayed on")
	}
	eve.want(eve.get("/api/v1/me"), 401)
}

func (f *fixture) wantIn(eve *browser) {
	f.t.Helper()
	f.srv.Queue.Flush()
	if u := f.user("eve-sub"); !u.Active || f.appRow("accounts", "eve").disabled {
		f.t.Errorf("eve lost access: %+v", u)
	}
	eve.want(eve.get("/api/v1/me"), 200)
}

// Taking active away says nothing about the person. PUT without it keeps what
// is there, and so does PATCH.
func TestPatchWithoutAnActiveValue(t *testing.T) {
	gone := map[string]obj{
		"remove":        {"op": "remove", "path": "active"},
		"null":          {"op": "replace", "path": "active", "value": nil},
		"null, no path": {"op": "replace", "value": obj{"active": nil}},
	}
	for name, op := range gone {
		t.Run(name, func(t *testing.T) {
			f, eve := scimEve(t)
			f.scim("PATCH", "/Users/eve-sub", patchOps(op), 200)
			f.wantIn(eve)
			f.scim("PATCH", "/Users/eve-sub", patchActive(false), 200)
			f.scim("PATCH", "/Users/eve-sub", patchOps(op), 200)
			f.wantOut(eve) // and it does not let anybody back in
		})
	}
}

// Whatever else is wrong with a push, somebody it says is inactive is out.
func TestRefusedPushStillDeactivates(t *testing.T) {
	off := obj{"op": "Replace", "path": "Active", "value": false}
	put := func(key string, v any) obj {
		m := scimUser("eve-sub", "eve", false)
		m[key] = v
		return m
	}
	for name, tt := range map[string]struct {
		method, path string
		body         any
		status       int
	}{
		"PUT other externalId":      {"PUT", "/Users/eve-sub", put("externalId", "eve-new"), 400},
		"PUT other id":              {"PUT", "/Users/eve-sub", put("id", "eve-new"), 400},
		"PUT empty userName":        {"PUT", "/Users/eve-sub", put("userName", ""), 400},
		"PUT invalid userName":      {"PUT", "/Users/eve-sub", put("userName", "a\x01"), 400},
		"PUT unreadable name":       {"PUT", "/Users/eve-sub", put("displayName", 5), 400},
		"PUT unreadable email":      {"PUT", "/Users/eve-sub", put("emails", 5), 400},
		"PATCH unknown op":          {"PATCH", "/Users/eve-sub", patchOps(off, obj{"op": "frob", "path": "x"}), 400},
		"PATCH bad path":            {"PATCH", "/Users/eve-sub", patchOps(off, obj{"op": "replace", "path": "emails[type eq", "value": "x"}), 400},
		"PATCH bad op first":        {"PATCH", "/Users/eve-sub", patchOps(obj{"op": "frob"}, off), 400},
		"PATCH empty userName":      {"PATCH", "/Users/eve-sub", patchOps(off, obj{"op": "replace", "path": "userName", "value": ""}), 400},
		"PATCH other externalId":    {"PATCH", "/Users/eve-sub", patchOps(off, obj{"op": "replace", "path": "externalId", "value": "other"}), 400},
		"PATCH invalid userName":    {"PATCH", "/Users/eve-sub", patchOps(off, obj{"op": "replace", "path": "userName", "value": "a\x00b"}), 400},
		"PATCH unreadable email":    {"PATCH", "/Users/eve-sub", patchOps(off, obj{"op": "replace", "path": "emails", "value": 5}), 400},
		"PATCH object, full name":   {"PATCH", "/Users/eve-sub", patchOps(obj{"op": "add", "value": obj{"urn:ietf:params:scim:schemas:core:2.0:User:active": "False"}}, obj{"op": "frob"}), 400},
		"PATCH single operation":    {"PATCH", "/Users/eve-sub", obj{"Operations": off}, 400},
		"PATCH on, then off":        {"PATCH", "/Users/eve-sub", patchOps(obj{"op": "replace", "path": "active", "value": true}, off, obj{"op": "frob"}), 400},
		"PATCH off, then nonsense":  {"PATCH", "/Users/eve-sub", patchOps(off, obj{"op": "replace", "path": "active", "value": "maybe"}), 400},
		"POST for somebody we know": {"POST", "/Users", scimUser("eve-sub", "eve", false), 409},
		"POST unreadable name":      {"POST", "/Users", put("displayName", 5), 400},
	} {
		t.Run(name, func(t *testing.T) {
			f, eve := scimEve(t)
			got := f.scim(tt.method, tt.path, tt.body, tt.status)
			f.wantOut(eve)
			if detail, _ := got["detail"].(string); !strings.HasSuffix(detail, "the user is inactive now") {
				t.Errorf("the answer does not say so: %v", got)
			}
			event := "scim.user.update"
			if tt.method == "POST" {
				event = "scim.user.create"
			}
			if got := f.refusals(event); len(got) != 1 || !strings.Contains(got[0], "refused") {
				t.Errorf("audit log: %q", got)
			}
			// A sign-in does not undo it.
			if code := f.browser().tryLogin(claimsOf("eve-sub", "eve", "users")); code == "" {
				t.Error("eve can sign in")
			}
		})
	}
}

func TestRefusedPushThatDoesNotDeactivate(t *testing.T) {
	bad := obj{"op": "frob"}
	set := func(v any) obj { return obj{"op": "replace", "path": "active", "value": v} }
	for name, tt := range map[string]struct {
		method string
		body   any
		status int
		header string
	}{
		"active":            {"PATCH", patchOps(set(true), bad), 400, ""},
		"off, then on":      {"PATCH", patchOps(set(false), set(true), bad), 400, ""},
		"off, then removed": {"PATCH", patchOps(set(false), obj{"op": "remove", "path": "active"}, bad), 400, ""},
		"unreadable":        {"PATCH", patchOps(set(0)), 400, ""},
		"another attribute": {"PATCH", patchOps(obj{"op": "replace", "path": "urn:example:2.0:User:active", "value": false}, bad), 400, ""},
		"PUT unreadable":    {"PUT", obj{"userName": "eve", "active": 0}, 400, ""},
		// The client asked for all or nothing, and it has read an older state.
		"If-Match":           {"PUT", scimUser("eve-sub", "eve", false), 412, `W/"old"`},
		"If-Match, unusable": {"PATCH", patchOps(set(false), bad), 400, `W/"old"`},
	} {
		t.Run(name, func(t *testing.T) {
			f, eve := scimEve(t)
			if tt.header != "" {
				if status, raw := f.scimIfMatch(tt.method, "/Users/eve-sub", tt.body, tt.header); status != tt.status {
					t.Fatalf("%d %s", status, raw)
				}
			} else if got := f.scim(tt.method, "/Users/eve-sub", tt.body, tt.status); strings.Contains(got["detail"].(string), "inactive") {
				t.Errorf("answer: %v", got)
			}
			f.wantIn(eve)
			if got := f.refusals("scim.user.update"); len(got) != 1 {
				t.Errorf("audit log: %q", got)
			}
		})
	}
}

func TestRefusedPushForTheCurrentVersion(t *testing.T) {
	f, eve := scimEve(t)
	off := patchOps(obj{"op": "replace", "path": "active", "value": false}, obj{"op": "frob"})
	version := f.scim("GET", "/Users/eve-sub", nil, 200)["meta"].(obj)["version"].(string)
	if status, raw := f.scimIfMatch("PATCH", "/Users/eve-sub", off, version); status != 400 {
		t.Fatalf("%d %s", status, raw)
	}
	f.wantOut(eve)
}

// Only a push of a user says that a user is inactive.
func TestRefusedGroupWithTheIDOfAPerson(t *testing.T) {
	f, eve := scimEve(t)
	g := scimGroup("eve-sub", "x")
	g["active"] = false
	f.scim("PUT", "/Groups/eve-sub", g, 404)
	f.wantIn(eve)
}

func (f *fixture) scimIfMatch(method, path string, body any, etag string) (int, string) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, f.base+"/scim/v2"+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+scimToken)
	req.Header.Set("If-Match", etag)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ = io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

func TestEveryRefusedPushIsAuditedOnce(t *testing.T) {
	f, _ := scimEve(t)
	count := func() map[string]int {
		t.Helper()
		out := map[string]int{}
		for _, k := range []string{"user", "group"} {
			for _, a := range []string{"create", "update", "delete"} {
				if n := len(f.refusals("scim." + k + "." + a)); n > 0 {
					out[k+" "+a] = n
				}
			}
		}
		return out
	}
	pushes := []struct {
		method, path string
		body         any
		status       int
	}{
		{"POST", "/Users", scimUser("eve2-sub", "eve", true), 409},
		{"POST", "/Users", obj{"userName": "x"}, 400},
		{"POST", "/Users", []string{}, 400},
		{"PUT", "/Users/nobody", scimUser("nobody", "x", true), 404},
		{"PATCH", "/Users/eve-sub", obj{}, 400},
		{"DELETE", "/Users/nobody", nil, 404},
		{"POST", "/Groups", scimGroup("g2", "users"), 409},
		{"POST", "/Groups", obj{}, 400},
		{"PUT", "/Groups/g", scimGroup("g", "", "eve-sub"), 400},
		{"PATCH", "/Groups/g", patchOps(obj{"op": "add", "path": "members", "value": []obj{{"value": "nobody"}}}), 400},
		{"DELETE", "/Groups/none", nil, 404},
	}
	all := func() {
		t.Helper()
		for _, p := range pushes {
			f.scim(p.method, p.path, p.body, p.status)
		}
	}
	want := map[string]int{"user create": 3, "user update": 2, "user delete": 1, "group create": 2, "group update": 2, "group delete": 1}
	check := func(when string, factor int) {
		t.Helper()
		got := count()
		for k, n := range want {
			if got[k] != factor*n {
				t.Errorf("%s: %d entries for %s, want %d", when, got[k], k, factor*n)
			}
		}
	}
	all()
	check("at first", 1)
	for range 3 { // the identity provider tries again every minute
		all()
	}
	check("repeated", 1)
	f.srv.Store.SetClock(func() time.Time { return time.Now().Add(25 * time.Hour) })
	all()
	check("a day later", 2)

	// After it worked once, the same refusal is news.
	want = map[string]int{"user update": 5}
	f.scim("PATCH", "/Users/eve-sub", patchActive(true), 200)
	f.scim("PATCH", "/Users/eve-sub", obj{}, 400)
	check("after a success", 1)

	// Strangers do not write to the audit log.
	res, err := http.Post(f.base+"/scim/v2/Users", "application/scim+json", strings.NewReader("{}"))
	if err != nil || res.StatusCode != 401 {
		t.Fatalf("%v %v", res, err)
	}
	res.Body.Close()
	entries, err := f.srv.Store.ListAudit(t.Context(), store.AuditFilter{Outcome: "error", Limit: 1})
	if err != nil || len(entries) != 1 || entries[0].Event != "scim.user.update" || entries[0].UserSub != "eve-sub" {
		t.Errorf("the last entry: %+v %v", entries[0], err)
	}
}

// A name of a megabyte is not worth keeping.
func TestRefusalsAreShort(t *testing.T) {
	f, _ := scimEve(t)
	long := strings.Repeat("ü", 200_000)
	f.scim("POST", "/Users", obj{"externalId": long, "userName": long, "active": true}, 400)
	f.scim("POST", "/Groups", scimGroup("g9", "x", long), 400)
	for _, e := range []string{"scim.user.create", "scim.group.create"} {
		if got := f.refusals(e); len(got) != 1 || len(got[0]) > 1000 {
			t.Errorf("%s: %d entries, the first has %d bytes", e, len(got), len(got[0]))
		}
	}
}
