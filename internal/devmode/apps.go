package devmode

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

// apps stands in for the two demo apps that are reached over HTTP.
type apps struct {
	// token is what Burrowfile expects as bearer token.
	token string
	// gullwireDown makes the chat server answer 503 to everything.
	gullwireDown atomic.Bool

	mu    sync.Mutex
	next  int
	users map[string]*fileUser
	chat  map[string]map[string]any
}

type fileUser struct {
	ID        string `json:"id"`
	Login     string `json:"login"`
	Email     string `json:"email"`
	QuotaGB   int    `json:"quota_gb"`
	UsedGB    int    `json:"used_gb"`
	Suspended bool   `json:"suspended"`
}

func newApps(token string) *apps {
	a := &apps{token: token, next: 40, users: map[string]*fileUser{}, chat: map[string]map[string]any{}}
	// From before bridgerr: find() matches it by address.
	a.users["bf-17"] = &fileUser{ID: "bf-17", Login: "otis.old", Email: "otis@hollowoak.example", QuotaGB: 50, UsedGB: 31}
	return a
}

func (a *apps) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/burrowfile/api/", a.burrowfile)
	mux.HandleFunc("/gullwire/", a.gullwire)
	return mux
}

func (a *apps) burrowfile(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, msg string) { writeJSON(w, status, map[string]string{"error": msg}) }
	if r.Header.Get("Authorization") != "Bearer "+a.token {
		fail(http.StatusUnauthorized, "bad token")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/burrowfile/api"), "/")
	if path == "" {
		writeJSON(w, http.StatusOK, map[string]string{"app": "Burrowfile", "version": "3.4.1"})
		return
	}
	parts := strings.Split(path, "/")
	if parts[0] != "users" || len(parts) > 3 {
		fail(http.StatusNotFound, "no such route")
		return
	}
	var in struct {
		Login   string `json:"login"`
		Email   string `json:"email"`
		QuotaGB int    `json:"quota_gb"`
		Name    string `json:"name"`
		System  string `json:"system"`
	}
	if r.Method != http.MethodGet && r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			fail(http.StatusBadRequest, "bad JSON")
			return
		}
	}
	taken := func(except string) bool {
		for _, u := range a.users {
			if u.Login == in.Login && u.ID != except {
				return true
			}
		}
		return false
	}

	if len(parts) == 1 {
		if r.Method != http.MethodPost {
			found := []*fileUser{}
			for _, u := range a.users {
				if u.Email == r.URL.Query().Get("email") {
					found = append(found, u)
				}
			}
			writeJSON(w, http.StatusOK, found)
			return
		}
		if taken("") {
			fail(http.StatusConflict, "login is taken")
			return
		}
		a.next++
		u := &fileUser{ID: fmt.Sprintf("bf-%d", a.next), Login: in.Login, Email: in.Email, QuotaGB: in.QuotaGB, UsedGB: a.next * 7 % 90}
		a.users[u.ID] = u
		writeJSON(w, http.StatusCreated, struct {
			*fileUser
			Password     string `json:"password"`
			RecoveryCode string `json:"recovery_code"`
		}{u, randomString()[:20], recoveryCode()})
		return
	}

	u := a.users[parts[1]]
	if u == nil {
		fail(http.StatusNotFound, "no such user")
		return
	}
	op := r.Method
	if len(parts) == 3 {
		op += " " + parts[2]
	}
	switch op {
	case "GET":
		writeJSON(w, http.StatusOK, u)
	case "PATCH":
		if taken(u.ID) {
			fail(http.StatusConflict, "login is taken")
			return
		}
		u.Login, u.Email = in.Login, in.Email
		writeJSON(w, http.StatusOK, u)
	case "DELETE":
		delete(a.users, u.ID)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	case "POST suspend", "POST resume":
		u.Suspended = parts[2] == "suspend"
		writeJSON(w, http.StatusOK, u)
	case "POST password":
		writeJSON(w, http.StatusOK, map[string]string{"password": randomString()[:20]})
	case "POST devices":
		writeJSON(w, http.StatusOK, map[string]string{"profile": fmt.Sprintf(
			"[device]\nname = %s\nsystem = %s\nowner = %s\n\n[sync]\nserver = files.home.example:7443\nkey = %s\nfolders = Photos, Documents\n",
			in.Name, in.System, u.Login, randomString())})
	case "DELETE trash":
		writeJSON(w, http.StatusOK, map[string]int{"freed_gb": 3})
	default:
		fail(http.StatusNotFound, "no such route")
	}
}

func recoveryCode() string {
	s := strings.ToLower(strings.NewReplacer("-", "x", "_", "y").Replace(randomString()))
	return s[:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:20]
}

func (a *apps) gullwire(w http.ResponseWriter, r *http.Request) {
	if a.gullwireDown.Load() {
		http.Error(w, "upstream chat server is not responding", http.StatusServiceUnavailable)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/gullwire/members"), "/")
	in := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&in)
	switch {
	case r.Method == http.MethodPost:
		a.next++
		id = fmt.Sprintf("gw%d", a.next)
		a.chat[id] = map[string]any{"id": id, "nick": in["nick"]}
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "nick": in["nick"], "invite": randomString()[:12]})
	case r.Method == http.MethodGet && id == "":
		found := []any{}
		for _, m := range a.chat {
			if m["nick"] == r.URL.Query().Get("nick") {
				found = append(found, m)
			}
		}
		writeJSON(w, http.StatusOK, found)
	case a.chat[id] == nil:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such member"})
	case r.Method == http.MethodPut:
		a.chat[id]["nick"] = in["nick"]
		fallthrough
	default:
		writeJSON(w, http.StatusOK, a.chat[id])
	}
}
