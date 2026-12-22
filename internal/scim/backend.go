// Package scim implements a SCIM 2.0 (RFC 7643 / RFC 7644) receiver that an
// identity provider such as Pocket ID pushes users and groups into.
//
// The package is storage agnostic: it speaks SCIM over HTTP and delegates
// persistence to a Backend. bridgerr's implementation of Backend writes to
// SQLite and triggers reconciliation after every mutation.
package scim

import (
	"context"
	"errors"
	"time"
)

// Errors a Backend returns to signal well-known conditions. The HTTP layer
// maps them to SCIM error responses (404, 409 uniqueness, 400 invalidValue).
var (
	ErrNotFound = errors.New("scim: resource not found")
	ErrConflict = errors.New("scim: resource already exists")
	ErrInvalid  = errors.New("scim: invalid resource")
)

// User is the subset of the SCIM core User schema bridgerr stores.
//
// ID is assigned by the backend on creation. bridgerr uses the IdP's
// externalId (which for Pocket ID equals the OIDC `sub`) as the ID, so a
// CreateUser call with an empty ExternalID fails with ErrInvalid.
type User struct {
	ID          string
	ExternalID  string
	UserName    string
	DisplayName string
	GivenName   string
	FamilyName  string
	// Email is the primary (or first) email address.
	Email  string
	Active bool
	// Drifted reports that the backend's record no longer is what these
	// attributes say. Writing the same again then does change something.
	Drifted bool
	// Groups is read-only output: the groups the user is a direct member of.
	Groups  []GroupRef
	Created time.Time
	Updated time.Time
}

// GroupRef identifies a group in a user's read-only `groups` attribute.
type GroupRef struct {
	ID          string
	DisplayName string
}

// Group is the SCIM core Group schema.
type Group struct {
	ID          string
	ExternalID  string
	DisplayName string
	// MemberIDs are SCIM user IDs. Unknown IDs are rejected with ErrInvalid.
	MemberIDs []string
	Created   time.Time
	Updated   time.Time
}

// Backend is the persistence contract. All methods must be safe for
// concurrent use. Lists are small (self-hosted scale), so filtering, sorting
// and pagination are done in memory by the HTTP layer.
type Backend interface {
	ListUsers(ctx context.Context) ([]User, error)
	// GetUser returns ErrNotFound for unknown or deleted users.
	GetUser(ctx context.Context, id string) (User, error)
	// CreateUser stores a new user and returns it with ID, Created and
	// Updated filled in. It returns ErrConflict when a live user with the
	// same ExternalID or UserName exists.
	CreateUser(ctx context.Context, u User) (User, error)
	// ReplaceUser overwrites every mutable attribute of an existing user
	// (PUT semantics; PATCH is applied by the HTTP layer on top of GetUser).
	// ID and ExternalID of an existing user are immutable.
	ReplaceUser(ctx context.Context, id string, u User) (User, error)
	// DeactivateUser sets Active to false and leaves everything else alone,
	// for a request whose other parts had to be refused.
	DeactivateUser(ctx context.Context, id string) error
	DeleteUser(ctx context.Context, id string) error

	ListGroups(ctx context.Context) ([]Group, error)
	GetGroup(ctx context.Context, id string) (Group, error)
	// CreateGroup returns ErrConflict when a group with the same DisplayName exists.
	CreateGroup(ctx context.Context, g Group) (Group, error)
	// ReplaceGroup overwrites DisplayName, ExternalID and the full member list.
	ReplaceGroup(ctx context.Context, id string, g Group) (Group, error)
	DeleteGroup(ctx context.Context, id string) error
}
