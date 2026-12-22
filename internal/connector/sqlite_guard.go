package connector

import (
	"fmt"
	"slices"
	"strings"

	sqlite "modernc.org/sqlite"
)

// role is on whose behalf a statement runs on a connection.
type role int

const (
	alone    role = iota // a script, outside a transaction
	inTx                 // a script, inside tx(fn)
	bySchema             // the schema file of a test database
	byUs                 // the connector: BEGIN and COMMIT
)

// guard decides what SQLite may do on one connection. SQLite asks it while it
// compiles a statement, also for the statements in a trigger, behind EXPLAIN,
// and for those it runs itself, so it does not depend on how the text is
// written. What the guard does not know, it refuses.
//
// It keeps a script inside its database file. bridgerr's own database is a
// file next to it, and whoever can write there is an administrator.
type guard struct {
	role role
	text string // the statement
	// refused says what the guard refused in the statement, and why. SQLite
	// itself only says "not authorized".
	refused string
	// rolledBack is set when SQLite ended the transaction because of an error.
	rolledBack bool
	// committed is set when the statement reached the file. It can still end
	// in an error, for example when the deadline passes at that moment.
	committed bool
}

// start prepares the guard for a statement.
func (g *guard) start(text string) { g.text, g.refused, g.committed = text, "", false }

func (g *guard) refuse(format string, args ...any) sqlite.AuthorizerReturnCode {
	if g.refused == "" {
		g.refused = fmt.Sprintf(format, args...)
	}
	return sqlite.AuthorizerDeny
}

// Virtual tables whose content is in the database file. Others can read
// anything the process can, like the csv module does.
var fileModules = []string{"fts5", "fts5vocab", "rtree", "rtree_i32", "geopoly"}

var (
	// queryPragmas describe the database. Their argument says what to describe.
	queryPragmas = []string{
		"collation_list", "compile_options", "data_version", "database_list", "foreign_key_check", "foreign_key_list",
		"freelist_count", "function_list", "index_info", "index_list", "index_xinfo", "integrity_check", "module_list",
		"page_count", "pragma_list", "quick_check", "table_info", "table_list", "table_xinfo",
	}
	// settingPragmas are settings a script may read. With an argument they
	// would change them.
	settingPragmas = []string{
		"application_id", "auto_vacuum", "encoding", "foreign_keys", "journal_mode", "page_size", "schema_version", "user_version",
	}
	// processPragmas affect every database the process has open, bridgerr's
	// own included, or the place of its temporary files.
	processPragmas = []string{"data_store_directory", "hard_heap_limit", "soft_heap_limit", "temp_store_directory"}
)

func (g *guard) authorize(action sqlite.AuthorizerActionCode, arg1, arg2, _, _ string) sqlite.AuthorizerReturnCode {
	script := g.role == alone || g.role == inTx
	switch action {
	case sqlite.AuthRead, sqlite.AuthSelect, sqlite.AuthInsert, sqlite.AuthUpdate, sqlite.AuthDelete, sqlite.AuthRecursive,
		sqlite.AuthCreateTable, sqlite.AuthCreateIndex, sqlite.AuthCreateView, sqlite.AuthCreateTrigger, sqlite.AuthAlterTable,
		sqlite.AuthDropTable, sqlite.AuthDropIndex, sqlite.AuthDropView, sqlite.AuthDropTrigger, sqlite.AuthDropVTable,
		sqlite.AuthDropTempTable, sqlite.AuthDropTempIndex, sqlite.AuthDropTempView, sqlite.AuthDropTempTrigger,
		sqlite.AuthAnalyze, sqlite.AuthReindex:
		return sqlite.AuthorizerOK

	case sqlite.AuthAttach, sqlite.AuthDetach:
		// VACUUM attaches a database too, and VACUUM INTO writes any file.
		return g.refuse("ATTACH, DETACH and VACUUM are refused: a connection reaches its own database file and no other")

	case sqlite.AuthTransaction:
		if script {
			return g.refuse("%s is refused: use db.tx(fn), which commits when fn returns and rolls back when it throws", arg1)
		}
		return sqlite.AuthorizerOK

	case sqlite.AuthSavepoint:
		if g.role == alone {
			return g.refuse("SAVEPOINT is refused outside db.tx(fn): it would start a transaction that nothing ends")
		}
		return sqlite.AuthorizerOK

	case sqlite.AuthCreateTempTable, sqlite.AuthCreateTempIndex, sqlite.AuthCreateTempView, sqlite.AuthCreateTempTrigger:
		if g.role == alone {
			return g.refuse("CREATE TEMP is refused outside db.tx(fn): what it creates would be gone before the next statement")
		}
		return sqlite.AuthorizerOK

	case sqlite.AuthFunction:
		if strings.EqualFold(arg2, "load_extension") {
			return g.refuse("load_extension() is refused: it would run native code outside the sandbox")
		}
		return sqlite.AuthorizerOK

	case sqlite.AuthCreateVTable:
		if !slices.Contains(fileModules, strings.ToLower(arg2)) {
			return g.refuse("a virtual table of the module %q is refused: it could reach outside the database file", arg2)
		}
		return sqlite.AuthorizerOK

	case sqlite.AuthPragma:
		return g.pragma(strings.ToLower(arg1), arg2)
	}
	return g.refuse("this statement is refused: bridgerr does not know SQLite's action %d (%s %s)", action, arg1, arg2)
}

func (g *guard) pragma(name, arg string) sqlite.AuthorizerReturnCode {
	switch {
	case g.role == bySchema:
		// It may set up its own database as it likes.
		if slices.Contains(processPragmas, name) {
			return g.refuse("PRAGMA %s is refused: it would affect every database bridgerr has open", name)
		}
		return sqlite.AuthorizerOK
	case slices.Contains(queryPragmas, name):
		return sqlite.AuthorizerOK
	case slices.Contains(settingPragmas, name) && arg == "" && !g.emptyArgument():
		return sqlite.AuthorizerOK
	case name == "defer_foreign_keys" && g.role == inTx:
		return sqlite.AuthorizerOK // ends with the transaction
	case name == "defer_foreign_keys":
		return g.refuse("PRAGMA defer_foreign_keys is refused outside db.tx(fn): it lasts until the transaction ends")
	case slices.Contains(settingPragmas, name):
		return g.refuse("PRAGMA %s with a value is refused: an adapter may read the database's settings and not change them", name)
	}
	return g.refuse("PRAGMA %s is refused: an adapter may read the schema and a few settings, and change none", name)
}

// emptyArgument reports whether the statement could give a pragma an empty
// string as its argument. SQLite presents that like no argument at all, but
// for user_version it means 0.
func (g *guard) emptyArgument() bool {
	return slices.ContainsFunc([]string{"''", `""`, "``", "[]"}, func(s string) bool { return strings.Contains(g.text, s) })
}
