package config

import (
	"slices"
	"strings"
	"testing"
)

func loadConn(t *testing.T, yaml string) (*Connection, Problems) {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "secrets/pw", "s3cret & more\n")
	cfg, err := Load(write(t, dir, "config.yaml", `
server: { base_url: https://a.example }
oidc: { issuer: https://id.example, client_id: x }
connections:
  api:
    type: http
    base_url: http://127.0.0.1:4533
`+yaml))
	if err != nil {
		t.Fatal(err)
	}
	var ps Problems
	for _, p := range cfg.Validate() {
		if strings.HasPrefix(p.Path, "connections.api") && !strings.Contains(p.Message, "not used by any service") {
			ps = append(ps, p)
		}
	}
	return cfg.Connections["api"], ps
}

func TestLoginBody(t *testing.T) {
	for _, tc := range []struct{ body, want, contentType string }{
		{`json: { username: admin, password: { file: secrets/pw }, remember: true, otp: "", id: 5, on: 2024-01-02, at: { file: a, name: b }, list: [{ file: secrets/pw }] }`,
			`{"at":{"file":"a","name":"b"},"id":5,"list":["s3cret \u0026 more"],"on":"2024-01-02","otp":"","password":"s3cret \u0026 more","remember":true,"username":"admin"}`, "application/json"},
		{`form: { username: admin, password: { file: secrets/pw }, id: 5 }`, "id=5&password=s3cret+%26+more&username=admin", "application/x-www-form-urlencoded"},
	} {
		c, ps := loadConn(t, "    login: { path: /auth/login, token: token, "+tc.body+" }\n")
		if len(ps) != 0 {
			t.Errorf("%s: %v", tc.body, ps)
		}
		body, contentType, err := c.Login.Request()
		if err != nil || string(body) != tc.want || contentType != tc.contentType {
			t.Errorf("%s:\ngot  %s %s %v\nwant %s", tc.body, body, contentType, err, tc.want)
		}
	}
}

func TestLoginInlineSecret(t *testing.T) {
	for body, want := range map[string]string{
		"json: { user: a, pin: { value: hunter2 } }": `{"pin":"hunter2","user":"a"}`,
		"form: { user: a, pin: { value: hunter2 } }": "pin=hunter2&user=a",
	} {
		c, _ := loadConn(t, "    login: { path: /in, token: t, "+body+" }\n")
		got, _, err := c.Login.Request()
		if err != nil || string(got) != want || !slices.Equal(c.Login.Secrets(), []string{"hunter2"}) {
			t.Errorf("%s: %s, %v, secrets %q", body, got, err, c.Login.Secrets())
		}
	}
}

func TestLoginProblems(t *testing.T) {
	const ok = "json: { user: a, password: { file: secrets/pw } }"
	for yaml, want := range map[string]string{
		"login: { path: /in, token: t }":                                                                 "error login: needs the fields to log in with, as either json or form",
		"login: { path: /in, token: t, form: { a: 1 }, " + ok + " }":                                     "error login: needs the fields to log in with, as either json or form",
		"login: { token: t, " + ok + " }":                                                                "error login.path: is required",
		"login: { path: 'https://evil.example/in', token: t, " + ok + " }":                               "error login.path: must be a path below base_url",
		"login: { path: //evil.example/in, token: t, " + ok + " }":                                       "error login.path: must be a path below base_url",
		"login: { path: /a/../in, token: t, " + ok + " }":                                                "error login.path: must not contain",
		"login: { path: /in, " + ok + " }":                                                               "error login: needs either token",
		"login: { path: /in, token: t, cookies: true, " + ok + " }":                                      "error login: needs either token",
		"login: { path: /in, cookies: true, header: X-A, " + ok + " }":                                   "error login: header and prefix belong to token",
		"login: { path: /in, token: a..b, " + ok + " }":                                                  "error login.token: must name fields",
		"login: { path: /in, token: t, header: 'X A', " + ok + " }":                                      "error login.header: is not a header name",
		"login: { path: /in, token: t, form: { a: [1] } }":                                               "error login.form.a: must be a single value",
		"login: { path: /in, token: t, json: { user: a, password: hunter2 } }":                           "warning login.json.password: secret is written inline",
		"login: { path: /in, token: t, json: { user: a, pin: { value: hunter2 } } }":                     "warning login.json.pin: secret is written inline",
		"login: { path: /in, token: t, form: { user: a, pin: { value: hunter2 } } }":                     "warning login.form.pin: secret is written inline",
		"login: { path: /in, token: t, json: { a: { b: [{ file: nope }] } } }":                           "error login.json.a.b[0]: read secret file",
		"login: { path: /in, token: t, " + ok + " }\n    bearer_token: { file: secrets/pw }":             "error : set only one of bearer_token, basic_auth and login",
		"login: { path: /in, cookies: true, " + ok + " }\n    headers: { cookie: { file: secrets/pw } }": "error login: sends its credentials as the header Cookie",
		"check: api/me":                        "error check: must be a path below base_url",
		"headers: { X-Api-Token: abc }":        "warning headers.X-Api-Token: secret is written inline",
		"headers: { authorization: abc }":      "warning headers.authorization: secret is written inline",
		"headers: { X-Remote-User: bridgerr }": "",
		"check: /api/me?full=1":                "",
	} {
		_, ps := loadConn(t, "    "+yaml+"\n")
		var got []string
		for _, p := range ps {
			got = append(got, p.Level+" "+strings.TrimPrefix(strings.TrimPrefix(p.Path, "connections.api"), ".")+": "+p.Message)
			if strings.Contains(p.Message, "hunter2") || strings.Contains(p.Message, "s3cret") {
				t.Errorf("finding reveals the value: %s", p)
			}
		}
		if text := strings.Join(got, "\n"); want == "" && text != "" || !strings.Contains(text, want) || strings.Count(text, "\n") > 0 {
			t.Errorf("%s:\ngot  %s\nwant %s", yaml, text, want)
		}
	}
}
