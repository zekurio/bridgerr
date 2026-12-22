package scenario

import (
	"strings"

	"github.com/zekurio/bridgerr/internal/sandbox"
)

// requiredConnections returns the connections the adapter asks for with the
// first type it accepts. The scenario can pick another one.
func requiredConnections(a *sandbox.Adapter) map[string]string {
	conns := map[string]string{}
	if a.Requires != nil {
		for alias, types := range a.Requires.Connections {
			conns[alias] = types[0]
		}
	}
	return conns
}

// requiredKeys returns the signing keys the adapter asks for.
func requiredKeys(a *sandbox.Adapter) []string {
	if a.Requires == nil {
		return nil
	}
	return a.Requires.Keys
}

// inScenario rewords a problem or warning about the service's YAML for a
// scenario that has no service: its own settings: stand in for the service's.
func (f *File) inScenario(id, text string) string {
	if f.Service != "" {
		return text
	}
	return strings.TrimPrefix(text, "services."+id+".")
}
