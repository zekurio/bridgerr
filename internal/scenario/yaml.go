package scenario

import (
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// plainScalars keeps unquoted dates as the text the author wrote. YAML would
// turn 2026-01-02 into a time, which no column or info value ever is.
func plainScalars(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!timestamp" {
		n.Tag = "!!str"
	}
	for _, c := range n.Content {
		plainScalars(c)
	}
}

var unmarshaler = reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()

// checkKeys rejects mapping keys that v's type does not have. yaml.v3 only
// does that for whole documents, and without line numbers once a node was
// decoded on its own.
func checkKeys(n *yaml.Node, v any) error {
	return checkType(n, reflect.TypeOf(v).Elem())
}

func checkType(n *yaml.Node, t reflect.Type) error {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			return nil // Decode reports the wrong kind
		}
		for _, c := range n.Content {
			if err := checkElem(c, t.Elem()); err != nil {
				return err
			}
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return nil
		}
		for i := 1; i < len(n.Content); i += 2 {
			if err := checkElem(n.Content[i], t.Elem()); err != nil {
				return err
			}
		}
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return nil
		}
		fields := map[string]reflect.Type{}
		var names []string
		for i := 0; i < t.NumField(); i++ {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
			if name != "" && name != "-" {
				fields[name] = t.Field(i).Type
				names = append(names, name)
			}
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			ft, ok := fields[k.Value]
			if !ok {
				return fmt.Errorf("line %d: unknown key %q (known: %s)", k.Line, k.Value, strings.Join(names, ", "))
			}
			if err := checkElem(n.Content[i+1], ft); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkElem leaves types with their own UnmarshalYAML to check themselves.
func checkElem(n *yaml.Node, t reflect.Type) error {
	if t.Implements(unmarshaler) || reflect.PointerTo(t).Implements(unmarshaler) {
		return nil
	}
	return checkType(n, t)
}
