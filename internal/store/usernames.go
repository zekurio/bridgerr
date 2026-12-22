package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// UsernameTakenError refuses a username that belongs to another live user.
// Adapters derive the app account from the username, so two people with one
// name would meet in the same account. It is an ErrConflict.
type UsernameTakenError struct {
	Username string
	// Holder is the sub of the user who has the name.
	Holder string
}

func (e *UsernameTakenError) Error() string {
	return fmt.Sprintf("the username %q belongs to another user (%s)", e.Username, e.Holder)
}

func (e *UsernameTakenError) Unwrap() error { return ErrConflict }

// ErrUsernameInvalid refuses a username that no app could show or store as it
// is.
var ErrUsernameInvalid = errors.New("the username has control characters or nothing visible in it")

// invisible lists what a name can contain without looking any different:
// zero-width characters, soft hyphens, direction marks, variation selectors,
// blank symbols.
func invisible(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point, blank)
}

// blank are the letters and symbols that Unicode does not list as invisible
// although their glyph is empty.
var blank = &unicode.RangeTable{
	R16: []unicode.Range16{{Lo: 0x2800, Hi: 0x2800, Stride: 1}}, // Braille pattern blank
	R32: []unicode.Range32{
		{Lo: 0x1107f, Hi: 0x1107f, Stride: 1}, // Brahmi number joiner
		{Lo: 0x13441, Hi: 0x13442, Stride: 1}, // Egyptian full and half blank
		{Lo: 0x16fe4, Hi: 0x16fe4, Stride: 1}, // Khitan filler
		{Lo: 0x1d159, Hi: 0x1d159, Stride: 1}, // musical null notehead
	},
}

func visible(s string) string {
	return strings.Map(func(r rune) rune {
		if invisible(r) {
			return -1
		}
		return r
	}, s)
}

// usernameKey maps the spellings of a username that apps and people take for
// the same one to a single string: capitals, composed and decomposed accents,
// full-width letters, invisible characters. Letters of other scripts that look
// alike stay different.
func usernameKey(name string) string {
	folded := norm.NFKC.String(cases.Fold().String(norm.NFKC.String(visible(name))))
	return strings.TrimSpace(visible(folded))
}

func checkUsername(name string) error {
	// Zl and Zp are line breaks that are no control characters.
	bad := func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) }
	if strings.ContainsFunc(name, bad) || name != "" && usernameKey(name) == "" {
		return ErrUsernameInvalid
	}
	return nil
}

// claimUsername checks that no other live user has u's name. SQLite can only
// fold ASCII, so the comparison happens here; bridgerr mirrors the people of
// one identity provider, which is a short list.
//
// A record that only mirrors an old sign-in gives way to exactly the same
// name: the IdP has just said that somebody else has it now, and without SCIM
// nothing would ever correct the old record. It is deleted, not merged, and
// the next sign-in creates it again. Accounts, holds, group memberships and
// SCIM attributes are worth more than that, so they keep the name. A variant
// or a guessed name takes over nothing: at the IdP both may exist, and the
// newcomer would lock the other person out.
func (s *Store) claimUsername(ctx context.Context, tx *sql.Tx, u *User) error {
	key := usernameKey(u.Username)
	if key == "" {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT sub, username, scim IS NULL
			AND NOT EXISTS (SELECT 1 FROM links WHERE user_sub = users.sub)
			AND NOT EXISTS (SELECT 1 FROM registering WHERE user_sub = users.sub)
			AND NOT EXISTS (SELECT 1 FROM scim_group_members WHERE user_sub = users.sub)
		FROM users WHERE deleted_at IS NULL AND sub <> ?`, u.Sub)
	if err != nil {
		return err
	}
	defer rows.Close()
	var idle []string
	for rows.Next() {
		var other, name string
		var yields bool
		if err := rows.Scan(&other, &name, &yields); err != nil {
			return err
		}
		if usernameKey(name) != key {
			continue
		}
		if !yields || name != u.Username || u.GuessedName {
			return &UsernameTakenError{Username: u.Username, Holder: other}
		}
		idle = append(idle, other)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, other := range idle {
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE sub = ?`, other); err != nil {
			return err
		}
		if err := insertAudit(ctx, tx, &AuditEntry{
			TS: s.Now(), ActorType: "system", Actor: "system", UserSub: other, Event: "user.forget", Outcome: "ok",
			Message: fmt.Sprintf("the username %q belongs to %s now; this record held no accounts and is created again at the next sign-in", u.Username, u.Sub),
		}); err != nil {
			return err
		}
	}
	return nil
}
