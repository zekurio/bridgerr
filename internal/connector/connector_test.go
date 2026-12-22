package connector

import (
	"encoding/json"
	"testing"
)

// Bytes cross into the sandbox as {"$bytes": …}. App data of that very shape
// must stay an object, or whoever can write a JSON column decides what type
// the adapter sees.
func TestEscapeMark(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{
		{[]byte("hi"), `{"$bytes":"aGk="}`},
		{map[string]any{"$bytes": "aGk="}, `{"$json":"{\"$bytes\":\"aGk=\"}"}`},
		{map[string]any{"$json": "[]"}, `{"$json":"{\"$json\":\"[]\"}"}`},
		{[]any{map[string]any{"a": map[string]any{"$bytes": 1}}}, `[{"a":{"$json":"{\"$bytes\":1}"}}]`},
		{map[string]any{"$bytes": "x", "b": 1}, `{"$bytes":"x","b":1}`},
		{map[string]any{"bytes": "x"}, `{"bytes":"x"}`},
	} {
		if got, err := json.Marshal(ToJSON(c.in)); err != nil || string(got) != c.want {
			t.Errorf("ToJSON(%v) = %s, want %s (%v)", c.in, got, c.want, err)
		}
	}
}
