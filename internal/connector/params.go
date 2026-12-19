package connector

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// DecodeParams converts placeholder values as they arrive from the sandbox
// (JSON decoded with UseNumber) into driver values.
//
//	null, boolean, string        → as is
//	number                       → int64 when integral, else float64
//	{"$bytes": "<base64>"}       → []byte
//	any other object             → its JSON text (for json/jsonb/text columns)
//	array (postgres)             → a typed array ([]string, []int64, …)
//	array (sqlite)               → rejected
func DecodeParams(params []any, arrays bool) ([]any, error) {
	out := make([]any, len(params))
	for i, p := range params {
		v, err := decodeParam(p, arrays)
		if err != nil {
			return nil, fmt.Errorf("parameter %d: %w", i+1, err)
		}
		out[i] = v
	}
	return out, nil
}

func decodeParam(p any, arrays bool) (any, error) {
	switch x := p.(type) {
	case nil, bool, string, int64, float64:
		return x, nil
	case json.Number:
		return decodeNumber(x)
	case map[string]any:
		if b, ok := x[BytesKey]; ok && len(x) == 1 {
			s, ok := b.(string)
			if !ok {
				return nil, errors.New("malformed binary value")
			}
			raw, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return nil, errors.New("malformed binary value")
			}
			return raw, nil
		}
		b, err := json.Marshal(x)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case []any:
		if !arrays {
			return nil, errors.New("arrays cannot be bound in SQLite; pass JSON.stringify(value) instead")
		}
		return decodeArray(x)
	}
	return nil, fmt.Errorf("unsupported value of type %T", p)
}

func decodeNumber(n json.Number) (any, error) {
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		if i, err := n.Int64(); err == nil {
			return i, nil
		}
	}
	f, err := n.Float64()
	if err != nil {
		return nil, fmt.Errorf("invalid number %q", s)
	}
	if f == float64(int64(f)) && f >= -maxSafeInt && f <= maxSafeInt {
		return int64(f), nil
	}
	return f, nil
}

// decodeArray maps a JSON array onto a homogeneous Go slice pgx can encode
// as a Postgres array.
func decodeArray(a []any) (any, error) {
	if len(a) == 0 {
		return []string{}, nil
	}
	kind := ""
	hasNull := false
	vals := make([]any, len(a))
	for i, e := range a {
		v, err := decodeParam(e, false)
		if err != nil {
			if _, nested := e.([]any); nested {
				return nil, errors.New("nested arrays are not supported; pass JSON.stringify(value) for json columns")
			}
			return nil, err
		}
		vals[i] = v
		var k string
		switch v.(type) {
		case nil:
			hasNull = true
			continue
		case string:
			k = "string"
		case int64:
			k = "int"
		case float64:
			k = "float"
		case bool:
			k = "bool"
		default:
			return nil, errors.New("arrays may contain only strings, numbers, booleans and null")
		}
		switch {
		case kind == "":
			kind = k
		case kind == k:
		case (kind == "int" && k == "float") || (kind == "float" && k == "int"):
			kind = "float"
		default:
			return nil, errors.New("arrays must contain values of one type; pass JSON.stringify(value) for json columns")
		}
	}
	switch kind {
	case "", "string":
		if hasNull {
			out := make([]*string, len(vals))
			for i, v := range vals {
				if s, ok := v.(string); ok {
					out[i] = &s
				}
			}
			return out, nil
		}
		out := make([]string, len(vals))
		for i, v := range vals {
			out[i] = v.(string)
		}
		return out, nil
	case "int":
		if hasNull {
			out := make([]*int64, len(vals))
			for i, v := range vals {
				if n, ok := v.(int64); ok {
					out[i] = &n
				}
			}
			return out, nil
		}
		out := make([]int64, len(vals))
		for i, v := range vals {
			out[i] = v.(int64)
		}
		return out, nil
	case "float":
		if hasNull {
			out := make([]*float64, len(vals))
			for i, v := range vals {
				switch n := v.(type) {
				case float64:
					out[i] = &n
				case int64:
					f := float64(n)
					out[i] = &f
				}
			}
			return out, nil
		}
		out := make([]float64, len(vals))
		for i, v := range vals {
			switch n := v.(type) {
			case float64:
				out[i] = n
			case int64:
				out[i] = float64(n)
			}
		}
		return out, nil
	default: // bool
		if hasNull {
			out := make([]*bool, len(vals))
			for i, v := range vals {
				if b, ok := v.(bool); ok {
					out[i] = &b
				}
			}
			return out, nil
		}
		out := make([]bool, len(vals))
		for i, v := range vals {
			out[i] = v.(bool)
		}
		return out, nil
	}
}
