package connector

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/zekurio/bridgerr/internal/config"
)

// Effect is what a call did to the data of an app, as far as anybody knows.
type Effect int

const (
	// NoEffect: it only reads, it never left, or the app refused it.
	NoEffect Effect = iota
	// Changed: the app did what it was asked to.
	Changed
	// Unknown: it left, and no usable answer says what came of it.
	Unknown
)

// lostError is the error of a call that may have changed something although
// its answer never arrived.
type lostError struct{ error }

func (e lostError) Unwrap() error { return e.error }

// Effect tells what the answer says about the request. For Unknown, lost says
// which request it was and what happened.
func (r HTTPRequest) Effect(resp *HTTPResponse, err error) (effect Effect, lost string) {
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	path, _, _ := strings.Cut(r.Path, "?")
	switch {
	case method == http.MethodGet, method == http.MethodHead, method == http.MethodOptions:
	case err != nil:
		return failed(method+" "+path, err)
	case resp.Status == http.StatusBadGateway, resp.Status == http.StatusServiceUnavailable, resp.Status == http.StatusGatewayTimeout:
		// A proxy says this when the app did not answer in time, too.
		return Unknown, fmt.Sprintf("%s %s answered %d", method, path, resp.Status)
	case resp.Status < 400:
		return Changed, ""
	}
	return NoEffect, ""
}

// StatementEffect does the same for a statement that ran outside a transaction
// on a database of that type, or for a COMMIT.
func StatementEffect(dbType, sql string, err error) (effect Effect, lost string) {
	switch {
	case onlyReads(dbType, sql):
		return NoEffect, ""
	case err != nil:
		if sql = normSQL(sql); len(sql) > 60 {
			sql = strings.ToValidUTF8(sql[:60], "") + "…"
		}
		return failed(sql, err)
	}
	return Changed, ""
}

func failed(call string, err error) (Effect, string) {
	var lost lostError
	if errors.As(err, &lost) {
		return Unknown, fmt.Sprintf("%s got no usable answer (%v)", call, err)
	}
	return NoEffect, ""
}

// onlyReads reports whether a statement cannot change data. When in doubt, it
// can: a SELECT may call a function of the app that creates an account.
func onlyReads(dbType, sql string) bool {
	word := strings.Join(firstWords(sql, 1), "")
	if word != "SELECT" && word != "VALUES" && word != "TABLE" && word != "SHOW" {
		return false
	}
	if dbType == config.ConnSQLite {
		return true // its functions cannot write
	}
	return !slices.ContainsFunc(callRe.FindAllStringSubmatch(sql, -1), func(call []string) bool {
		return !harmless[strings.ToLower(call[1])]
	})
}

var callRe = regexp.MustCompile(`([\pL\pN_$."]+)\s*\(`)

// harmless has what stands before a "(" in the usual lookup.
var harmless = func() map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.Fields(`
		all and any as by case cast distinct else except exists from having in intersect join lateral not on or
		select some then union using values when where
		array_agg char_length coalesce concat count json_agg jsonb_agg left length lower max min now nullif replace
		right row_number string_agg substr substring sum to_char trim unnest upper`) {
		words[w] = true
	}
	return words
}()
