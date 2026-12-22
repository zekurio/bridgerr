package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// refusePG returns an error for the statements that would end a transaction
// behind tx(fn)'s back, and for those that achieve nothing because the session
// is reset after each statement. It goes by the first words. That is enough
// because PostgreSQL gets each text as a single statement, see sendPG.
func refusePG(sql string, inTx bool) error {
	words := firstWords(sql, 5)
	word := func(i int) string {
		if i < len(words) {
			return words[i]
		}
		return ""
	}
	switch word(0) {
	case "BEGIN", "START", "COMMIT", "END", "ABORT", "ROLLBACK":
		to := 1
		if word(1) == "WORK" || word(1) == "TRANSACTION" {
			to = 2
		}
		if word(0) == "ROLLBACK" && word(to) == "TO" {
			return nil // a savepoint
		}
	case "PREPARE":
		if word(1) != "TRANSACTION" {
			return nil
		}
	case "SET":
		if inTx {
			return nil
		}
		return errors.New("SET is refused outside db.tx(fn): the setting would be gone before the next statement")
	case "CREATE":
		words = words[1:]
		if word(0) == "OR" { // REPLACE
			words = words[min(2, len(words)):]
		}
		if word(0) == "LOCAL" || word(0) == "GLOBAL" {
			words = words[1:]
		}
		if inTx || word(0) != "TEMP" && word(0) != "TEMPORARY" {
			return nil
		}
		return errors.New("CREATE TEMP is refused outside db.tx(fn): what it creates would be gone before the next statement")
	case "COPY":
		return errors.New("COPY is refused: an adapter has no stream to send or receive the data with")
	default:
		return nil
	}
	return fmt.Errorf("%s is refused: use db.tx(fn), which commits when fn returns and rolls back when it throws", word(0))
}

// firstWords returns up to n keywords from the start of a statement, in upper
// case. It skips what PostgreSQL's scanner skips: white space, comments, which
// can be nested, and empty statements in front.
func firstWords(sql string, n int) []string {
	var words []string
	for i := 0; i < len(sql) && len(words) < n; {
		rest := sql[i:]
		switch c := sql[i]; {
		case strings.IndexByte(" \t\n\r\f\v", c) >= 0, c == ';' && len(words) == 0:
			i++
		case strings.HasPrefix(rest, "--"):
			end := strings.IndexAny(rest, "\n\r")
			if end < 0 {
				return words
			}
			i += end
		case strings.HasPrefix(rest, "/*"):
			for depth := 0; ; {
				switch {
				case i >= len(sql):
					return words
				case strings.HasPrefix(sql[i:], "/*"):
					depth++
					i += 2
				case strings.HasPrefix(sql[i:], "*/"):
					depth--
					i += 2
				default:
					i++
				}
				if depth == 0 {
					break
				}
			}
		case isLetter(c):
			end := i
			for end < len(sql) && (isLetter(sql[end]) || '0' <= sql[end] && sql[end] <= '9' || sql[end] == '$') {
				end++
			}
			words = append(words, strings.ToUpper(sql[i:end]))
			i = end
		default:
			return words
		}
	}
	return words
}

func isLetter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_' || c >= 0x80
}

// keepsState marks a connection on which a statement named something that
// DISCARD ALL does not reset: the seed of random(), and dblink's connections.
const keepsState = "bridgerr: keeps state"

var keepsStateRe = regexp.MustCompile(`(?i)setseed|dblink`)

// sendPG runs one statement. It uses the extended protocol, in which the
// server accepts exactly one: with the simple one a COMMIT could follow
// another statement. The statement has no name, so that none stays on the
// server, and is sent again with its parameters, so that a pooler such as
// PgBouncer can use another server for the second trip.
func sendPG(ctx context.Context, conn *pgx.Conn, sql string, params []any) (pgx.Rows, error) {
	args, err := DecodeParams(params, true)
	if err != nil {
		return nil, err
	}
	pg, types := conn.PgConn(), conn.TypeMap()
	if keepsStateRe.MatchString(sql) {
		pg.CustomData()[keepsState] = true
	}
	desc, err := pg.Prepare(ctx, "", sql, nil)
	if err != nil {
		return nil, err
	}
	if len(desc.ParamOIDs) != len(args) {
		return nil, fmt.Errorf("the statement has %d parameters, and %d values were passed", len(desc.ParamOIDs), len(args))
	}
	values, formats := make([][]byte, len(args)), make([]int16, len(args))
	for i, arg := range args {
		if values[i], formats[i], err = encodePG(types, desc.ParamOIDs[i], arg); err != nil {
			return nil, fmt.Errorf("parameter %d: %w", i+1, err)
		}
	}
	var results pgx.ExtendedQueryBuilder
	if err := results.Build(types, &pgconn.StatementDescription{Fields: desc.Fields}, nil); err != nil {
		return nil, err
	}
	reader := pg.ExecParams(ctx, sql, values, desc.ParamOIDs, formats, results.ResultFormats)
	return pgx.RowsFromResultReader(types, reader), nil
}

// encodePG encodes one parameter as the type the server expects. pgx's own
// errors quote the value, which can be a password.
func encodePG(types *pgtype.Map, oid uint32, arg any) ([]byte, int16, error) {
	name := fmt.Sprintf("the type with OID %d", oid)
	typ, known := types.TypeForOID(oid)
	if known {
		name = typ.Name
	}
	if known && isWhole(typ) {
		if f, ok := fraction(arg); ok {
			return nil, 0, fmt.Errorf("PostgreSQL expects %s here, and %v is not a whole number", name, f)
		}
	}
	var one pgx.ExtendedQueryBuilder
	if err := one.Build(types, &pgconn.StatementDescription{ParamOIDs: []uint32{oid}}, []any{arg}); err != nil {
		kind := "an array"
		switch arg.(type) {
		case int64, float64:
			kind = "a number"
		case bool:
			kind = "a boolean"
		case string:
			kind = "a string"
		case []byte:
			kind = "bytes"
		}
		hint := ""
		if slices.Contains([]string{"text", "varchar", "bpchar", "name"}, name) && kind != "an array" && kind != "bytes" {
			hint = ". Pass String(value)"
		}
		return nil, 0, fmt.Errorf("PostgreSQL expects %s here, and %s of this kind or size does not fit%s", name, kind, hint)
	}
	return one.ParamValues[0], one.ParamFormats[0], nil
}

func isWhole(typ *pgtype.Type) bool {
	if array, ok := typ.Codec.(*pgtype.ArrayCodec); ok {
		typ = array.ElementType
	}
	switch typ.OID {
	case pgtype.Int2OID, pgtype.Int4OID, pgtype.Int8OID, pgtype.OIDOID, pgtype.XIDOID, pgtype.CIDOID, pgtype.XID8OID:
		return true
	}
	return false
}

// fraction returns the first number in arg with digits after the point. pgx
// would cut them off for an integer column.
func fraction(arg any) (float64, bool) {
	var list []float64
	switch x := arg.(type) {
	case float64:
		list = []float64{x}
	case []float64:
		list = x
	case []*float64:
		for _, f := range x {
			if f != nil {
				list = append(list, *f)
			}
		}
	}
	for _, f := range list {
		if f != math.Trunc(f) {
			return f, true
		}
	}
	return 0, false
}

// useExactJSON makes conn decode json and jsonb without rounding numbers. A
// document takes up to forty times its size as Go values, so one that would be
// refused as part of the result is refused before that.
func useExactJSON(_ context.Context, conn *pgx.Conn) error {
	unmarshal := func(data []byte, into any) error {
		if jsonSize(data) > MaxResultSize {
			return errTooLarge
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		return dec.Decode(into)
	}
	types := conn.TypeMap()
	for _, t := range []struct {
		typ   *pgtype.Type
		array uint32
	}{
		{&pgtype.Type{Name: "json", OID: pgtype.JSONOID, Codec: &pgtype.JSONCodec{Marshal: json.Marshal, Unmarshal: unmarshal}}, pgtype.JSONArrayOID},
		{&pgtype.Type{Name: "jsonb", OID: pgtype.JSONBOID, Codec: &pgtype.JSONBCodec{Marshal: json.Marshal, Unmarshal: unmarshal}}, pgtype.JSONBArrayOID},
	} {
		types.RegisterType(t.typ)
		types.RegisterType(&pgtype.Type{Name: "_" + t.typ.Name, OID: t.array, Codec: &pgtype.ArrayCodec{ElementType: t.typ}})
	}
	return nil
}

// jsonSize is what approxSize says about the document once it is decoded.
func jsonSize(doc []byte) int {
	size := 0
	quoted, literal := false, false
	for i := 0; i < len(doc); i++ {
		c := doc[i]
		switch {
		case quoted:
			size++
			if c == '\\' {
				i++
			}
			quoted = c != '"'
			continue
		case c == '"':
			size++
			quoted = true
		case c == '{', c == '[':
			size += 2
		case c == ',':
			size++
		case c == ':':
			size += 2 // and the two quotes of the key
		case !literal && c == 'n':
			size += 4
		case !literal && (c == '-' || '0' <= c && c <= '9' || c == 't' || c == 'f'):
			size += 12
		}
		literal = strings.IndexByte(" \t\n\r,:[]{}", c) < 0
	}
	return size
}
