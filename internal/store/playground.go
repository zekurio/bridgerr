package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"strings"
)

// metaPlayground marks a database that `bridgerr dev` created and nothing
// else has used. Everybody in it is made up.
const metaPlayground = "playground"

// ErrNotPlayground means that a database may hold real people.
var ErrNotPlayground = errors.New("not made by bridgerr dev")

// PreparePlayground creates the database of a playground, or checks that an
// existing one is. It changes nothing in a file it refuses.
func PreparePlayground(ctx context.Context, path string) error {
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) || err == nil && info.Mode().IsRegular() && info.Size() == 0:
		s, err := Open(path)
		if err != nil {
			return err
		}
		return errors.Join(s.SetMeta(ctx, metaPlayground, "1"), s.Close())
	case err != nil:
		return err
	}
	// Open would upgrade the file, or turn an app's database into ours.
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	var one string
	err = db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaPlayground).Scan(&one)
	// A database without the table is as foreign as one without the row.
	if errors.Is(err, sql.ErrNoRows) || err != nil && strings.Contains(err.Error(), "no such table") {
		return ErrNotPlayground
	}
	return err
}

// EndPlayground makes a database a real one, for good.
func (s *Store) EndPlayground(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaPlayground)
	return err
}
