// Package store is bridgerr's own state: identities mirrored from the IdP,
// links to app accounts, the audit log and browser sessions. It is a single
// SQLite file in WAL mode, accessed through the pure-Go modernc driver.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a uniqueness rule would be violated.
var ErrConflict = errors.New("conflict")

// Link statuses.
const (
	StatusUnlinked  = "unlinked"
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusOutOfSync = "out_of_sync"
	StatusError     = "error"
)

// Statuses lists every link status in display order.
var Statuses = []string{StatusUnlinked, StatusActive, StatusSuspended, StatusOutOfSync, StatusError}

// User sources.
const (
	SourceOIDC = "oidc"
	SourceSCIM = "scim"
)

// User is an identity mirrored from the IdP, keyed by the immutable OIDC sub.
type User struct {
	Sub      string
	Username string
	Email    string
	// EmailVerified reports that the IdP vouches for Email.
	EmailVerified bool
	Name          string
	GivenName     string
	FamilyName    string
	// Groups are the effective groups used for access decisions. They are
	// derived from ClaimGroups or from SCIM memberships, see GroupsSource.
	Groups []string
	// ClaimGroups are the groups of the last OIDC login, none when it carried
	// no groups claim. nil before the first login.
	ClaimGroups []string
	Active      bool
	Claims      map[string]any
	// SCIM holds the attributes exactly as the IdP last pushed them; nil
	// when the user never arrived over SCIM.
	SCIM   *SCIMAttrs
	Source string
	// GuessedName marks a Username that the IdP did not give as one, such as a
	// nickname. It is not stored; MutateUser reads it, see claimUsername.
	GuessedName bool
	// DeletedAt is set when the IdP deleted the user but links remain.
	DeletedAt   *time.Time
	LastLoginAt *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Deleted reports whether the IdP removed the user.
func (u *User) Deleted() bool { return u.DeletedAt != nil }

// VerifiedClaim reads the email_verified claim, which some IdPs send as a
// string. known is false when there is none.
func VerifiedClaim(claims map[string]any) (verified, known bool) {
	switch v := claims["email_verified"].(type) {
	case bool:
		return v, true
	case string:
		return v == "true", v == "true" || v == "false"
	}
	return false, false
}

// VerifiedByClaims says what a sign-in with this address means for
// EmailVerified. An IdP that never sends the claim says nothing, so what it
// pushed over SCIM still counts for the same address. Call it before Email
// changes.
func (u *User) VerifiedByClaims(email string, claims map[string]any) bool {
	if verified, known := VerifiedClaim(claims); known {
		return verified
	}
	return u.EmailVerified && u.Email == email
}

// VerifiedByPush says what a SCIM push of this address means for
// EmailVerified. SCIM has no attribute for it, so the push counts as verified,
// unless the last sign-in said the opposite about the same address.
func (u *User) VerifiedByPush(email string) bool {
	verified, known := VerifiedClaim(u.Claims)
	if known && u.Claims["email"] == email {
		return verified
	}
	return email != ""
}

// Usable reports whether the user may hold active accounts.
func (u *User) Usable() bool { return u.Active && u.DeletedAt == nil }

// SCIMAttrs are a user's SCIM attributes as last written by the IdP. They
// are echoed back verbatim on SCIM reads: an IdP that compares its own data
// with ours (Pocket ID does) must not see drift caused by an OIDC login.
type SCIMAttrs struct {
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	GivenName   string `json:"givenName"`
	FamilyName  string `json:"familyName"`
	Email       string `json:"email"`
	Active      bool   `json:"active"`
}

// InfoItem is one line of display metadata on a service card.
type InfoItem struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Link is the relationship between a user and their account in one service.
type Link struct {
	UserSub   string
	ServiceID string
	Status    string
	// Held marks a suspension ordered by an admin; it is never auto-resumed.
	// It outlives the account: a held link without one keeps its owner from
	// setting up another.
	Held       bool
	ExternalID string
	// State is non-secret adapter state.
	State map[string]any
	Info  []InfoItem
	// OptionsHash / LastOptions describe the options last applied
	// successfully. The hash is empty while an update runs and after it
	// failed: the app may hold some of the old values and some of the new.
	OptionsHash string
	LastOptions json.RawMessage
	// DesiredHash / DesiredOptions describe what the IdP wants when that
	// differs from what is applied (out_of_sync / error).
	DesiredHash    string
	DesiredOptions json.RawMessage
	LastSyncedAt   *time.Time
	LastError      string
	// UserError is what the script wrote for the account's owner, when it was
	// a UserError that led to LastError. Empty for every other error.
	UserError string
	// ErrorKind says which step failed, see the engine's ErrKind constants.
	// Empty when there is no error.
	ErrorKind string
	// ResumeDue is set when the app account was, or may have been, suspended
	// and nothing else on the link says so: while it is gone, and when access
	// came back after a suspend() or delete() that failed.
	ResumeDue bool
	// RevokedAt is when bridgerr noticed that access had ended, for an account
	// that is deleted some time after that. Nil for every other account.
	RevokedAt *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Linked reports whether an app account is believed to exist.
func (l *Link) Linked() bool {
	return l != nil && l.ExternalID != "" && l.Status != StatusUnlinked
}

// Group is a SCIM-managed group.
type Group struct {
	ID          string
	ExternalID  string
	DisplayName string
	Members     []string // user subs
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// LogLine is one captured script log message.
type LogLine struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

// AuditEntry records one event.
type AuditEntry struct {
	ID        int64
	TS        time.Time
	ActorType string // user | scim | admin | system
	Actor     string
	// Cause is set when the actor only gave the occasion, see engine.Actor.
	Cause      string
	UserSub    string
	Username   string // resolved on read
	ServiceID  string
	Event      string
	Outcome    string // ok | error | skipped
	DurationMS int64
	Message    string
	Logs       []LogLine
}

// Store wraps the database handle.
type Store struct {
	db *sql.DB
	// groupsSource is one of the Groups* constants.
	groupsSource atomic.Value
	// clock replaces time.Now when set, see SetClock.
	clock atomic.Pointer[func() time.Time]
}

// Now is the time every record is stamped with, in UTC. The engine reads it
// too, so that a link and its audit entry never disagree.
func (s *Store) Now() time.Time {
	if c := s.clock.Load(); c != nil {
		return (*c)().UTC()
	}
	return time.Now().UTC()
}

// SetClock replaces the clock; nil restores the real one. Tests use it to
// let retries and sessions expire, `bridgerr dev` to replay a history.
func (s *Store) SetClock(now func() time.Time) {
	if now == nil {
		s.clock.Store(nil)
		return
	}
	s.clock.Store(&now)
}

// Where a user's effective groups come from.
const (
	// GroupsAuto uses SCIM memberships as soon as the IdP has pushed a
	// group, and the OIDC groups claim until then.
	GroupsAuto = "auto"
	// GroupsOIDC always uses the groups claim of the last login.
	GroupsOIDC = "oidc"
	// GroupsSCIM always uses SCIM group memberships.
	GroupsSCIM = "scim"
)

// metaSCIMGroupsSeen is set once the IdP has pushed a group. It is never
// cleared: falling back to login claims after the last group disappears
// would resurrect memberships the IdP has since removed.
const metaSCIMGroupsSeen = "scim_groups_seen"

// SetGroupsSource selects the source of effective groups (default
// GroupsAuto). Call RecomputeAllGroups afterwards to apply a change.
func (s *Store) SetGroupsSource(mode string) {
	switch mode {
	case GroupsOIDC, GroupsSCIM:
	default:
		mode = GroupsAuto
	}
	s.groupsSource.Store(mode)
}

// GroupsSource reports the configured source of effective groups.
func (s *Store) GroupsSource() string {
	if v, ok := s.groupsSource.Load().(string); ok {
		return v
	}
	return GroupsAuto
}

// scimGroupsAuthoritative reports whether SCIM memberships (rather than
// login claims) define users' effective groups right now.
func (s *Store) scimGroupsAuthoritative(ctx context.Context, q queryer) (bool, error) {
	switch s.GroupsSource() {
	case GroupsOIDC:
		return false, nil
	case GroupsSCIM:
		return true, nil
	}
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaSCIMGroupsSeen).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return v == "1", err
}

// SCIMGroupsAuthoritative reports whether SCIM memberships currently define
// users' effective groups.
func (s *Store) SCIMGroupsAuthoritative(ctx context.Context) (bool, error) {
	return s.scimGroupsAuthoritative(ctx, s.db)
}

const schemaVersion = 4

// upgrades holds, by schema version, what turns a database of the version
// before into one of that version. New databases get all of it from schema.
var upgrades = map[int]string{
	2: `ALTER TABLE links ADD COLUMN user_error TEXT NOT NULL DEFAULT '';
	    ALTER TABLE audit_log ADD COLUMN cause TEXT NOT NULL DEFAULT '';`,
	3: `ALTER TABLE links ADD COLUMN resume_due INTEGER NOT NULL DEFAULT 0;
	    ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;
	    -- What VerifiedByClaims and VerifiedByPush would have said.
	    UPDATE users SET email_verified = CASE WHEN json_extract(claims, '$.email') = email
	    	THEN COALESCE(json_extract(claims, '$.email_verified'), json_extract(scim, '$.email') = email, 0) IN (1, 'true')
	    	ELSE COALESCE(json_extract(scim, '$.email') = email, 0) END
	    WHERE email <> '';`,
	4: `ALTER TABLE links ADD COLUMN revoked_at TEXT;
	    -- A failed delete() has its own kind now.
	    UPDATE links SET error_kind = 'delete' WHERE error_kind = 'revoke' AND (last_error LIKE 'access revoked, but delete()%'
	    	OR last_error LIKE 'user deactivated, but delete()%' OR last_error LIKE 'user deleted, but delete()%');`,
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
	sub           TEXT PRIMARY KEY,
	username      TEXT NOT NULL DEFAULT '',
	email         TEXT NOT NULL DEFAULT '',
	email_verified INTEGER NOT NULL DEFAULT 0,
	name          TEXT NOT NULL DEFAULT '',
	given_name    TEXT NOT NULL DEFAULT '',
	family_name   TEXT NOT NULL DEFAULT '',
	groups        TEXT NOT NULL DEFAULT '[]',
	claim_groups  TEXT,
	active        INTEGER NOT NULL DEFAULT 1,
	claims        TEXT NOT NULL DEFAULT '{}',
	scim          TEXT,
	source        TEXT NOT NULL DEFAULT 'oidc',
	deleted_at    TEXT,
	last_login_at TEXT,
	created_at    TEXT NOT NULL,
	updated_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS users_username ON users(username);

CREATE TABLE IF NOT EXISTS scim_groups (
	id           TEXT PRIMARY KEY,
	external_id  TEXT NOT NULL DEFAULT '',
	display_name TEXT NOT NULL UNIQUE,
	created_at   TEXT NOT NULL,
	updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scim_group_members (
	group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
	user_sub TEXT NOT NULL REFERENCES users(sub) ON DELETE CASCADE,
	PRIMARY KEY (group_id, user_sub)
);
CREATE INDEX IF NOT EXISTS scim_group_members_user ON scim_group_members(user_sub);

CREATE TABLE IF NOT EXISTS links (
	user_sub        TEXT NOT NULL REFERENCES users(sub) ON DELETE CASCADE,
	service_id      TEXT NOT NULL,
	status          TEXT NOT NULL,
	held            INTEGER NOT NULL DEFAULT 0,
	external_id     TEXT NOT NULL DEFAULT '',
	adapter_state   TEXT NOT NULL DEFAULT '{}',
	info            TEXT NOT NULL DEFAULT '[]',
	options_hash    TEXT NOT NULL DEFAULT '',
	last_options    TEXT,
	desired_hash    TEXT NOT NULL DEFAULT '',
	desired_options TEXT,
	last_synced_at  TEXT,
	last_error      TEXT NOT NULL DEFAULT '',
	error_kind      TEXT NOT NULL DEFAULT '',
	user_error      TEXT NOT NULL DEFAULT '',
	resume_due      INTEGER NOT NULL DEFAULT 0,
	revoked_at      TEXT,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL,
	PRIMARY KEY (user_sub, service_id)
);
CREATE INDEX IF NOT EXISTS links_status ON links(status);
CREATE INDEX IF NOT EXISTS links_service ON links(service_id);
CREATE INDEX IF NOT EXISTS links_external ON links(service_id, external_id);

-- Registrations that have started and not been recorded yet.
CREATE TABLE IF NOT EXISTS registering (
	user_sub   TEXT NOT NULL REFERENCES users(sub) ON DELETE CASCADE,
	service_id TEXT NOT NULL,
	started_at TEXT NOT NULL,
	PRIMARY KEY (user_sub, service_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	ts          TEXT NOT NULL,
	actor_type  TEXT NOT NULL,
	actor       TEXT NOT NULL DEFAULT '',
	cause       TEXT NOT NULL DEFAULT '',
	user_sub    TEXT NOT NULL DEFAULT '',
	service_id  TEXT NOT NULL DEFAULT '',
	event       TEXT NOT NULL,
	outcome     TEXT NOT NULL,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	message     TEXT NOT NULL DEFAULT '',
	logs        TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS audit_user ON audit_log(user_sub);
CREATE INDEX IF NOT EXISTS audit_service ON audit_log(service_id);
CREATE INDEX IF NOT EXISTS audit_user_service ON audit_log(user_sub, service_id);
CREATE INDEX IF NOT EXISTS audit_service_ts ON audit_log(service_id, ts);
CREATE INDEX IF NOT EXISTS audit_ts ON audit_log(ts);

CREATE TABLE IF NOT EXISTS sessions (
	id_hash    TEXT PRIMARY KEY,
	user_sub   TEXT NOT NULL REFERENCES users(sub) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Open opens (creating if needed) the database at path. Use ":memory:" for
// an ephemeral database.
func Open(path string) (*Store, error) {
	var dsn string
	if path == ":memory:" {
		// Private to its one connection, which stays open, see below. With a
		// shared cache two stores in a process would be one database.
		dsn = "file::memory:"
	} else {
		dsn = "file:" + (&url.URL{Path: path}).EscapedPath()
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	dsn += sep + "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: writes are serialised and an in-memory database stays
	// alive. bridgerr's own state sees very little traffic.
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	return s, nil
}

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > schemaVersion {
		return fmt.Errorf("database schema version %d is newer than this binary supports (%d)", v, schemaVersion)
	}
	// All or nothing: an upgrade that stopped half way could not be repeated.
	return s.inTx(context.Background(), func(tx *sql.Tx) error {
		// Version 0 is an empty file.
		for next := v + 1; v > 0 && next <= schemaVersion; next++ {
			if _, err := tx.Exec(upgrades[next]); err != nil {
				return fmt.Errorf("upgrade to schema version %d: %w", next, err)
			}
		}
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion))
		return err
	})
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const timeFmt = "2006-01-02T15:04:05.000000000Z07:00"

func fmtTime(t time.Time) string { return t.UTC().Format(timeFmt) }

func fmtTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return fmtTime(*t)
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func parseTimePtr(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t := parseTime(s.String)
	return &t
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

func rawOrNil(r json.RawMessage) any {
	if len(r) == 0 {
		return nil
	}
	return string(r)
}

// NormalizeGroups returns a sorted, de-duplicated copy without empty names.
func NormalizeGroups(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, g := range in {
		g = strings.TrimSpace(g)
		if g == "" || seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

type queryer interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func (s *Store) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

const userCols = `sub, username, email, email_verified, name, given_name, family_name, groups, claim_groups, active, claims, scim, source, deleted_at, last_login_at, created_at, updated_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var (
		u                 User
		groups, claims    string
		active            int
		claimGroups, scim sql.NullString
		deleted, login    sql.NullString
		created, updated  string
	)
	if err := row.Scan(&u.Sub, &u.Username, &u.Email, &u.EmailVerified, &u.Name, &u.GivenName, &u.FamilyName, &groups, &claimGroups, &active, &claims, &scim, &u.Source, &deleted, &login, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.Active = active != 0
	_ = json.Unmarshal([]byte(groups), &u.Groups)
	if u.Groups == nil {
		u.Groups = []string{}
	}
	if claimGroups.Valid {
		u.ClaimGroups = []string{}
		_ = json.Unmarshal([]byte(claimGroups.String), &u.ClaimGroups)
	}
	_ = json.Unmarshal([]byte(claims), &u.Claims)
	if u.Claims == nil {
		u.Claims = map[string]any{}
	}
	if scim.Valid && scim.String != "" {
		var a SCIMAttrs
		if json.Unmarshal([]byte(scim.String), &a) == nil {
			u.SCIM = &a
		}
	}
	u.DeletedAt = parseTimePtr(deleted)
	u.LastLoginAt = parseTimePtr(login)
	u.CreatedAt = parseTime(created)
	u.UpdatedAt = parseTime(updated)
	return &u, nil
}

func getUser(ctx context.Context, q queryer, sub string) (*User, error) {
	return scanUser(q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE sub = ?`, sub))
}

// GetUser returns the user, including tombstoned ones.
func (s *Store) GetUser(ctx context.Context, sub string) (*User, error) {
	return getUser(ctx, s.db, sub)
}

// FindUserByUsername returns a live user with that username.
func (s *Store) FindUserByUsername(ctx context.Context, username string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ? AND deleted_at IS NULL ORDER BY created_at LIMIT 1`, username))
}

// ListUsers returns all users ordered by username.
func (s *Store) ListUsers(ctx context.Context, includeDeleted bool) ([]*User, error) {
	q := `SELECT ` + userCols + ` FROM users`
	if !includeDeleted {
		q += ` WHERE deleted_at IS NULL`
	}
	q += ` ORDER BY username COLLATE NOCASE, sub`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) putUser(ctx context.Context, q queryer, u *User) error {
	now := s.Now()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	u.Groups = NormalizeGroups(u.Groups)
	if u.Claims == nil {
		u.Claims = map[string]any{}
	}
	if u.Source == "" {
		u.Source = SourceOIDC
	}
	var claimGroups, scim any
	if u.ClaimGroups != nil {
		u.ClaimGroups = NormalizeGroups(u.ClaimGroups)
		claimGroups = mustJSON(u.ClaimGroups)
	}
	if u.SCIM != nil {
		scim = mustJSON(u.SCIM)
	}
	_, err := q.ExecContext(ctx, `
		INSERT INTO users (`+userCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(sub) DO UPDATE SET
			username=excluded.username, email=excluded.email, email_verified=excluded.email_verified, name=excluded.name,
			given_name=excluded.given_name, family_name=excluded.family_name,
			groups=excluded.groups, claim_groups=excluded.claim_groups,
			active=excluded.active, claims=excluded.claims, scim=excluded.scim,
			source=excluded.source, deleted_at=excluded.deleted_at,
			last_login_at=excluded.last_login_at, updated_at=excluded.updated_at`,
		u.Sub, u.Username, u.Email, boolInt(u.EmailVerified), u.Name, u.GivenName, u.FamilyName, mustJSON(u.Groups), claimGroups, boolInt(u.Active),
		mustJSON(u.Claims), scim, u.Source, fmtTimePtr(u.DeletedAt), fmtTimePtr(u.LastLoginAt), fmtTime(u.CreatedAt), fmtTime(u.UpdatedAt))
	return err
}

// PutUser inserts or fully replaces a user row, effective groups included.
// Identity sources use MutateUser instead, which derives the groups.
func (s *Store) PutUser(ctx context.Context, u *User) error {
	if u.Sub == "" {
		return errors.New("store: user without sub")
	}
	return s.putUser(ctx, s.db, u)
}

// MutateUser applies fn to the user and stores the result in a single
// transaction, then re-derives the effective groups (fn's changes to Groups
// are therefore only kept while no group source applies). When the user
// does not exist, fn receives a blank user and exists=false; returning
// ErrNotFound from fn aborts without creating one. The blank user has a
// DeletedAt when the IdP deleted that person a short while ago. changed
// reports whether the effective groups differ from before.
//
// A write that would give the user somebody else's username is refused with a
// *UsernameTakenError, see claimUsername, and a name nobody could use with
// ErrUsernameInvalid.
func (s *Store) MutateUser(ctx context.Context, sub string, fn func(u *User, exists bool) error) (u *User, groupsChanged bool, err error) {
	if sub == "" {
		return nil, false, errors.New("store: user without sub")
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		cur, err := getUser(ctx, tx, sub)
		exists := err == nil
		if errors.Is(err, ErrNotFound) {
			cur = &User{Sub: sub, Groups: []string{}, Claims: map[string]any{}}
			if cur.DeletedAt, err = deletedLately(ctx, tx, sub); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		before := mustJSON(NormalizeGroups(cur.Groups))
		live, was := exists && !cur.Deleted(), cur.Username
		if err := fn(cur, exists); err != nil {
			return err
		}
		cur.Sub = sub
		// Only a new claim to a name is checked. Two rows from before this
		// rule may share one, and what the IdP says about them, for example
		// that one is deactivated, must still be stored.
		if !cur.Deleted() && (!live || cur.Username != was) {
			if err := checkUsername(cur.Username); err != nil {
				return err
			}
			if !live || usernameKey(cur.Username) != usernameKey(was) {
				if err := s.claimUsername(ctx, tx, cur); err != nil {
					return err
				}
			}
		}
		if err := s.putUser(ctx, tx, cur); err != nil {
			return err
		}
		if _, err := s.recomputeGroups(ctx, tx, []string{sub}); err != nil {
			return err
		}
		if u, err = getUser(ctx, tx, sub); err != nil {
			return err
		}
		groupsChanged = mustJSON(u.Groups) != before
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return u, groupsChanged, nil
}

// RecomputeAllGroups re-derives every user's effective groups, e.g. after
// the configured group source changed. It returns the subs that changed.
func (s *Store) RecomputeAllGroups(ctx context.Context) (changed []string, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		subs, err := allSubs(ctx, tx)
		if err != nil {
			return err
		}
		changed, err = s.recomputeGroups(ctx, tx, subs)
		return err
	})
	return changed, err
}

func allSubs(ctx context.Context, q queryer) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT sub FROM users ORDER BY sub`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var subs []string
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return nil, err
		}
		subs = append(subs, sub)
	}
	return subs, rows.Err()
}

// metaDeleted precedes the sub of a user whose tombstone is gone. A sign-in
// from before the deletion may still arrive and must not create them again.
const metaDeleted = "deleted:"

// deletionMemory has to outlast a sign-in.
const deletionMemory = time.Hour

func deletedLately(ctx context.Context, q queryer, sub string) (*time.Time, error) {
	var at sql.NullString
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaDeleted+sub).Scan(&at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return parseTimePtr(at), nil
}

// DeleteTombstone removes a user the IdP deleted, unless the IdP has restored
// them in the meantime or something still needs the row: a link, or the note
// about a registration nobody knows the outcome of.
func (s *Store) DeleteTombstone(ctx context.Context, sub string) error {
	const gone = ` FROM users WHERE sub = ? AND deleted_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM links WHERE user_sub = users.sub)
		AND NOT EXISTS (SELECT 1 FROM registering WHERE user_sub = users.sub)`
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) SELECT ? || sub, deleted_at`+gone+`
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, metaDeleted, sub); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE`+gone, sub)
		return err
	})
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// CountUsers returns total and active (usable) user counts.
func (s *Store) CountUsers(ctx context.Context) (total, active int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN active = 1 AND deleted_at IS NULL THEN 1 ELSE 0 END), 0) FROM users`).Scan(&total, &active)
	return
}

// ---------------------------------------------------------------------------
// SCIM groups
// ---------------------------------------------------------------------------

func scanGroup(row interface{ Scan(...any) error }) (*Group, error) {
	var g Group
	var created, updated string
	if err := row.Scan(&g.ID, &g.ExternalID, &g.DisplayName, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	g.CreatedAt, g.UpdatedAt = parseTime(created), parseTime(updated)
	return &g, nil
}

func loadMembers(ctx context.Context, q queryer, g *Group) error {
	rows, err := q.QueryContext(ctx, `SELECT user_sub FROM scim_group_members WHERE group_id = ? ORDER BY user_sub`, g.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	g.Members = []string{}
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			return err
		}
		g.Members = append(g.Members, sub)
	}
	return rows.Err()
}

// ListGroups returns every SCIM group with members.
func (s *Store) ListGroups(ctx context.Context) ([]*Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, external_id, display_name, created_at, updated_at FROM scim_groups ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	var out []*Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, g := range out {
		if err := loadMembers(ctx, s.db, g); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetGroup returns one SCIM group with members.
func (s *Store) GetGroup(ctx context.Context, id string) (*Group, error) {
	g, err := scanGroup(s.db.QueryRowContext(ctx, `SELECT id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	if err := loadMembers(ctx, s.db, g); err != nil {
		return nil, err
	}
	return g, nil
}

// GroupsOfUser returns the SCIM groups a user is a member of.
func (s *Store) GroupsOfUser(ctx context.Context, sub string) ([]*Group, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.id, g.external_id, g.display_name, g.created_at, g.updated_at
		FROM scim_groups g JOIN scim_group_members m ON m.group_id = g.id
		WHERE m.user_sub = ? ORDER BY g.display_name`, sub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// recomputeGroups re-derives users.groups for the given users and returns
// the subs whose effective group list actually changed. With SCIM as the
// source these are the display names of the user's SCIM groups; otherwise
// the groups claim of the last login (users who never logged in with a
// groups claim keep what they have).
func (s *Store) recomputeGroups(ctx context.Context, tx *sql.Tx, subs []string) ([]string, error) {
	fromSCIM, err := s.scimGroupsAuthoritative(ctx, tx)
	if err != nil {
		return nil, err
	}
	var changed []string
	seen := map[string]bool{}
	for _, sub := range subs {
		if seen[sub] {
			continue
		}
		seen[sub] = true
		var cur string
		var claim sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT groups, claim_groups FROM users WHERE sub = ?`, sub).Scan(&cur, &claim); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, err
		}
		var names []string
		if fromSCIM {
			rows, err := tx.QueryContext(ctx, `SELECT g.display_name FROM scim_groups g JOIN scim_group_members m ON m.group_id = g.id WHERE m.user_sub = ?`, sub)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var n string
				if err := rows.Scan(&n); err != nil {
					rows.Close()
					return nil, err
				}
				names = append(names, n)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
		} else if claim.Valid {
			_ = json.Unmarshal([]byte(claim.String), &names)
		}
		next := mustJSON(NormalizeGroups(names))
		if cur == next {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET groups = ?, updated_at = ? WHERE sub = ?`, next, fmtTime(s.Now()), sub); err != nil {
			return nil, err
		}
		changed = append(changed, sub)
	}
	return changed, nil
}

func setMembers(ctx context.Context, tx *sql.Tx, groupID string, members []string) (affected []string, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT user_sub FROM scim_group_members WHERE group_id = ?`, groupID)
	if err != nil {
		return nil, err
	}
	old := map[string]bool{}
	for rows.Next() {
		var sub string
		if err := rows.Scan(&sub); err != nil {
			rows.Close()
			return nil, err
		}
		old[sub] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, m := range members {
		if m == "" || want[m] {
			continue
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE sub = ? AND deleted_at IS NULL`, m).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, fmt.Errorf("%w: unknown member %q", ErrNotFound, m)
		}
		want[m] = true
	}
	for sub := range old {
		if !want[sub] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM scim_group_members WHERE group_id = ? AND user_sub = ?`, groupID, sub); err != nil {
				return nil, err
			}
			affected = append(affected, sub)
		}
	}
	for sub := range want {
		if !old[sub] {
			if _, err := tx.ExecContext(ctx, `INSERT INTO scim_group_members (group_id, user_sub) VALUES (?, ?)`, groupID, sub); err != nil {
				return nil, err
			}
			affected = append(affected, sub)
		}
	}
	sort.Strings(affected)
	return affected, nil
}

// CreateGroup stores a new group. It returns the subs of users whose
// effective group list changed.
func (s *Store) CreateGroup(ctx context.Context, g *Group) (changed []string, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_groups WHERE id = ? OR display_name = ?`, g.ID, g.DisplayName).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrConflict
		}
		now := s.Now()
		g.CreatedAt, g.UpdatedAt = now, now
		if _, err := tx.ExecContext(ctx, `INSERT INTO scim_groups (id, external_id, display_name, created_at, updated_at) VALUES (?,?,?,?,?)`,
			g.ID, g.ExternalID, g.DisplayName, fmtTime(now), fmtTime(now)); err != nil {
			return err
		}
		affected, err := setMembers(ctx, tx, g.ID, g.Members)
		if err != nil {
			return err
		}
		// The first group the IdP pushes makes SCIM the group source (in
		// auto mode), which concerns every user, not only the members.
		var seen string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaSCIMGroupsSeen).Scan(&seen); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if seen != "1" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, '1') ON CONFLICT(key) DO UPDATE SET value = '1'`, metaSCIMGroupsSeen); err != nil {
				return err
			}
			if affected, err = allSubs(ctx, tx); err != nil {
				return err
			}
		}
		changed, err = s.recomputeGroups(ctx, tx, affected)
		return err
	})
	return changed, err
}

// ReplaceGroup overwrites name, external id and members of a group. It
// returns the subs of users whose effective group list changed.
func (s *Store) ReplaceGroup(ctx context.Context, g *Group) (changed []string, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanGroup(tx.QueryRowContext(ctx, `SELECT id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE id = ?`, g.ID))
		if err != nil {
			return err
		}
		if cur.DisplayName != g.DisplayName {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_groups WHERE display_name = ? AND id <> ?`, g.DisplayName, g.ID).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return ErrConflict
			}
		}
		now := s.Now()
		g.CreatedAt, g.UpdatedAt = cur.CreatedAt, now
		if _, err := tx.ExecContext(ctx, `UPDATE scim_groups SET external_id = ?, display_name = ?, updated_at = ? WHERE id = ?`,
			g.ExternalID, g.DisplayName, fmtTime(now), g.ID); err != nil {
			return err
		}
		affected, err := setMembers(ctx, tx, g.ID, g.Members)
		if err != nil {
			return err
		}
		if cur.DisplayName != g.DisplayName {
			// A rename changes the effective groups of every member.
			affected = append(affected, g.Members...)
		}
		changed, err = s.recomputeGroups(ctx, tx, affected)
		return err
	})
	return changed, err
}

// DeleteGroup removes a group. It returns the subs of users whose effective
// group list changed.
func (s *Store) DeleteGroup(ctx context.Context, id string) (changed []string, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		g := &Group{ID: id}
		if _, err := scanGroup(tx.QueryRowContext(ctx, `SELECT id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE id = ?`, id)); err != nil {
			return err
		}
		if err := loadMembers(ctx, tx, g); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM scim_groups WHERE id = ?`, id); err != nil {
			return err
		}
		changed, err = s.recomputeGroups(ctx, tx, g.Members)
		return err
	})
	return changed, err
}

// RemoveUserFromGroups drops every SCIM membership of the user.
func (s *Store) RemoveUserFromGroups(ctx context.Context, sub string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scim_group_members WHERE user_sub = ?`, sub)
	return err
}

// ---------------------------------------------------------------------------
// links
// ---------------------------------------------------------------------------

const linkCols = `user_sub, service_id, status, held, external_id, adapter_state, info, options_hash, last_options, desired_hash, desired_options, last_synced_at, last_error, error_kind, user_error, resume_due, revoked_at, created_at, updated_at`

func scanLink(row interface{ Scan(...any) error }) (*Link, error) {
	var (
		l                Link
		held             int
		state, info      string
		lastOpt, desOpt  sql.NullString
		synced, revoked  sql.NullString
		created, updated string
	)
	if err := row.Scan(&l.UserSub, &l.ServiceID, &l.Status, &held, &l.ExternalID, &state, &info, &l.OptionsHash, &lastOpt, &l.DesiredHash, &desOpt, &synced, &l.LastError, &l.ErrorKind, &l.UserError, &l.ResumeDue, &revoked, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	l.Held = held != 0
	_ = json.Unmarshal([]byte(state), &l.State)
	if l.State == nil {
		l.State = map[string]any{}
	}
	_ = json.Unmarshal([]byte(info), &l.Info)
	if l.Info == nil {
		l.Info = []InfoItem{}
	}
	if lastOpt.Valid && lastOpt.String != "" {
		l.LastOptions = json.RawMessage(lastOpt.String)
	}
	if desOpt.Valid && desOpt.String != "" {
		l.DesiredOptions = json.RawMessage(desOpt.String)
	}
	l.LastSyncedAt, l.RevokedAt = parseTimePtr(synced), parseTimePtr(revoked)
	l.CreatedAt, l.UpdatedAt = parseTime(created), parseTime(updated)
	return &l, nil
}

// GetLink returns the link or ErrNotFound.
func (s *Store) GetLink(ctx context.Context, sub, service string) (*Link, error) {
	return scanLink(s.db.QueryRowContext(ctx, `SELECT `+linkCols+` FROM links WHERE user_sub = ? AND service_id = ?`, sub, service))
}

// PutLink inserts or replaces a link. It returns ErrConflict when that would
// give the link an app account that is linked to somebody else.
func (s *Store) PutLink(ctx context.Context, l *Link) error {
	now := s.Now()
	if l.CreatedAt.IsZero() {
		l.CreatedAt = now
	}
	l.UpdatedAt = now
	if l.State == nil {
		l.State = map[string]any{}
	}
	if l.Info == nil {
		l.Info = []InfoItem{}
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if l.ExternalID != "" {
			var taken bool
			if err := tx.QueryRowContext(ctx, `
				SELECT EXISTS (SELECT 1 FROM links WHERE service_id = ?1 AND external_id = ?2 AND user_sub <> ?3)
				-- A database from before this rule may hold two links to one
				-- account. Their state must still be recorded.
				AND NOT EXISTS (SELECT 1 FROM links WHERE service_id = ?1 AND external_id = ?2 AND user_sub = ?3)`,
				l.ServiceID, l.ExternalID, l.UserSub).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return fmt.Errorf("%w: account %q is linked to another user", ErrConflict, l.ExternalID)
			}
		}
		return putLink(ctx, tx, l)
	})
}

func putLink(ctx context.Context, q queryer, l *Link) error {
	_, err := q.ExecContext(ctx, `
		INSERT INTO links (`+linkCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(user_sub, service_id) DO UPDATE SET
			status=excluded.status, held=excluded.held, external_id=excluded.external_id,
			adapter_state=excluded.adapter_state, info=excluded.info,
			options_hash=excluded.options_hash, last_options=excluded.last_options,
			desired_hash=excluded.desired_hash, desired_options=excluded.desired_options,
			last_synced_at=excluded.last_synced_at, last_error=excluded.last_error,
			error_kind=excluded.error_kind, user_error=excluded.user_error,
			resume_due=excluded.resume_due, revoked_at=excluded.revoked_at, updated_at=excluded.updated_at`,
		l.UserSub, l.ServiceID, l.Status, boolInt(l.Held), l.ExternalID, mustJSON(l.State), mustJSON(l.Info),
		l.OptionsHash, rawOrNil(l.LastOptions), l.DesiredHash, rawOrNil(l.DesiredOptions),
		fmtTimePtr(l.LastSyncedAt), l.LastError, l.ErrorKind, l.UserError, boolInt(l.ResumeDue), fmtTimePtr(l.RevokedAt), fmtTime(l.CreatedAt), fmtTime(l.UpdatedAt))
	return err
}

// Registration is a register hook that has started.
type Registration struct {
	UserSub   string
	ServiceID string
	StartedAt time.Time
}

// BeginRegistration notes that a register hook is about to run. If the
// process stops before EndRegistration, Registrations still lists it.
func (s *Store) BeginRegistration(ctx context.Context, sub, service string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO registering (user_sub, service_id, started_at) VALUES (?, ?, ?)
		ON CONFLICT(user_sub, service_id) DO UPDATE SET started_at = excluded.started_at`, sub, service, fmtTime(s.Now()))
	return err
}

// EndRegistration removes the note once the outcome is stored.
func (s *Store) EndRegistration(ctx context.Context, sub, service string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM registering WHERE user_sub = ? AND service_id = ?`, sub, service)
	return err
}

// Registering reports whether there is a registration without a recorded
// outcome.
func (s *Store) Registering(ctx context.Context, sub, service string) (open bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM registering WHERE user_sub = ? AND service_id = ?)`, sub, service).Scan(&open)
	return open, err
}

// Registrations lists the registrations without a recorded outcome.
func (s *Store) Registrations(ctx context.Context) ([]Registration, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_sub, service_id, started_at FROM registering ORDER BY started_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Registration
	for rows.Next() {
		var r Registration
		var at string
		if err := rows.Scan(&r.UserSub, &r.ServiceID, &at); err != nil {
			return nil, err
		}
		r.StartedAt = parseTime(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteLink forgets a link.
func (s *Store) DeleteLink(ctx context.Context, sub, service string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM links WHERE user_sub = ? AND service_id = ?`, sub, service)
	return err
}

// LinkFilter narrows ListLinks.
type LinkFilter struct {
	UserSub    string
	ServiceID  string
	ExternalID string
	Statuses   []string
}

// ListLinks returns links matching the filter, ordered by user then service.
func (s *Store) ListLinks(ctx context.Context, f LinkFilter) ([]*Link, error) {
	q := `SELECT ` + linkCols + ` FROM links`
	var where []string
	var args []any
	if f.UserSub != "" {
		where = append(where, `user_sub = ?`)
		args = append(args, f.UserSub)
	}
	if f.ServiceID != "" {
		where = append(where, `service_id = ?`)
		args = append(args, f.ServiceID)
	}
	if f.ExternalID != "" {
		where = append(where, `external_id = ?`)
		args = append(args, f.ExternalID)
	}
	if len(f.Statuses) > 0 {
		ph := make([]string, len(f.Statuses))
		for i, st := range f.Statuses {
			ph[i] = "?"
			args = append(args, st)
		}
		where = append(where, `status IN (`+strings.Join(ph, ",")+`)`)
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, ` AND `)
	}
	q += ` ORDER BY user_sub, service_id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Link
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CountLinks returns the number of links per status, optionally for one
// service ("" for all). Every status is present in the result; "unlinked" is
// always zero, because a hold without an account is not an account.
func (s *Store) CountLinks(ctx context.Context, service string) (map[string]int, error) {
	out := map[string]int{}
	for _, st := range Statuses {
		out[st] = 0
	}
	q := `SELECT status, COUNT(*) FROM links WHERE status <> '` + StatusUnlinked + `'`
	var args []any
	if service != "" {
		q += ` AND service_id = ?`
		args = append(args, service)
	}
	q += ` GROUP BY status`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// audit log
// ---------------------------------------------------------------------------

// AddAudit appends an entry and returns its id.
func (s *Store) AddAudit(ctx context.Context, e *AuditEntry) (int64, error) {
	if e.TS.IsZero() {
		e.TS = s.Now()
	}
	if err := insertAudit(ctx, s.db, e); err != nil {
		return 0, err
	}
	return e.ID, nil
}

func insertAudit(ctx context.Context, q queryer, e *AuditEntry) error {
	if e.Logs == nil {
		e.Logs = []LogLine{}
	}
	res, err := q.ExecContext(ctx, `
		INSERT INTO audit_log (ts, actor_type, actor, cause, user_sub, service_id, event, outcome, duration_ms, message, logs)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		fmtTime(e.TS), e.ActorType, e.Actor, e.Cause, e.UserSub, e.ServiceID, e.Event, e.Outcome, e.DurationMS, e.Message, mustJSON(e.Logs))
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return nil
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	Before    int64 // only entries with id < Before (0 = newest)
	Limit     int
	ServiceID string
	UserSub   string
	// Event is an event name. A trailing * matches every event that starts
	// with what is before it, e.g. "action:*".
	Event     string
	Outcome   string
	ActorType string
}

// ListAudit returns entries newest first.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]*AuditEntry, error) {
	q := `SELECT a.id, a.ts, a.actor_type, a.actor, a.user_sub, COALESCE(u.username, ''), a.service_id, a.event, a.outcome, a.duration_ms, a.message, a.logs
		FROM audit_log a LEFT JOIN users u ON u.sub = a.user_sub`
	var where []string
	var args []any
	if f.Before > 0 {
		where = append(where, `a.id < ?`)
		args = append(args, f.Before)
	}
	if f.ServiceID != "" {
		where = append(where, `a.service_id = ?`)
		args = append(args, f.ServiceID)
	}
	if f.UserSub != "" {
		where = append(where, `a.user_sub = ?`)
		args = append(args, f.UserSub)
	}
	if prefix, any := strings.CutSuffix(f.Event, "*"); any {
		where = append(where, `substr(a.event, 1, length(?)) = ?`)
		args = append(args, prefix, prefix)
	} else if f.Event != "" {
		where = append(where, `a.event = ?`)
		args = append(args, f.Event)
	}
	if f.Outcome != "" {
		where = append(where, `a.outcome = ?`)
		args = append(args, f.Outcome)
	}
	if f.ActorType != "" {
		where = append(where, `a.actor_type = ?`)
		args = append(args, f.ActorType)
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, ` AND `)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	q += fmt.Sprintf(` ORDER BY a.id DESC LIMIT %d`, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts, logs string
		if err := rows.Scan(&e.ID, &ts, &e.ActorType, &e.Actor, &e.UserSub, &e.Username, &e.ServiceID, &e.Event, &e.Outcome, &e.DurationMS, &e.Message, &logs); err != nil {
			return nil, err
		}
		e.TS = parseTime(ts)
		_ = json.Unmarshal([]byte(logs), &e.Logs)
		if e.Logs == nil {
			e.Logs = []LogLine{}
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// PruneAudit deletes entries older than the cutoff and returns how many.
func (s *Store) PruneAudit(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM audit_log WHERE ts < ?`, fmtTime(cutoff))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

// CreateSession stores a session keyed by the hash of its token. It returns
// ErrNotFound when the user has just been deactivated or deleted.
func (s *Store) CreateSession(ctx context.Context, idHash, sub string, expires time.Time) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO sessions (id_hash, user_sub, created_at, expires_at)
		SELECT ?, sub, ?, ? FROM users WHERE sub = ? AND active = 1 AND deleted_at IS NULL`,
		idHash, fmtTime(s.Now()), fmtTime(expires), sub)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrNotFound)
	}
	return nil
}

// SessionUser returns the sub owning a live session, or ErrNotFound.
func (s *Store) SessionUser(ctx context.Context, idHash string) (string, error) {
	var sub, expires string
	err := s.db.QueryRowContext(ctx, `SELECT user_sub, expires_at FROM sessions WHERE id_hash = ?`, idHash).Scan(&sub, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if !parseTime(expires).After(s.Now()) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
		return "", ErrNotFound
	}
	return sub, nil
}

// DeleteSession removes one session.
func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteSessionsOf signs a user out everywhere.
func (s *Store) DeleteSessionsOf(ctx context.Context, sub string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_sub = ?`, sub)
	return err
}

// PruneSessions deletes expired sessions, and what is only kept for sign-ins
// that began before somebody was deleted.
func (s *Store) PruneSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, fmtTime(s.Now()))
	_, err2 := s.db.ExecContext(ctx, `DELETE FROM meta WHERE substr(key, 1, ?) = ? AND value < ?`,
		len(metaDeleted), metaDeleted, fmtTime(s.Now().Add(-deletionMemory)))
	return errors.Join(err, err2)
}

// ---------------------------------------------------------------------------
// meta
// ---------------------------------------------------------------------------

// SetMeta stores a small key/value pair.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// GetMeta returns the value or "" when unset.
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// ConnectionCheck is the outcome of the last health check of a connection.
type ConnectionCheck struct {
	OK        bool      `json:"ok"`
	LatencyMS int64     `json:"latency_ms"`
	Error     string    `json:"error"`
	At        time.Time `json:"at"`
}

const metaCheck = "connection_check:"

// PutConnectionCheck remembers the last check of a connection, also across
// restarts.
func (s *Store) PutConnectionCheck(ctx context.Context, name string, c ConnectionCheck) error {
	return s.SetMeta(ctx, metaCheck+name, mustJSON(c))
}

// GetConnectionCheck returns the last check, or nil when there was none.
func (s *Store) GetConnectionCheck(ctx context.Context, name string) (*ConnectionCheck, error) {
	v, err := s.GetMeta(ctx, metaCheck+name)
	if err != nil || v == "" {
		return nil, err
	}
	var c ConnectionCheck
	if err := json.Unmarshal([]byte(v), &c); err != nil {
		return nil, err
	}
	return &c, nil
}
