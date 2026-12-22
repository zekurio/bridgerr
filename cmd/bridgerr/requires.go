package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/zekurio/bridgerr/internal/config"
	"github.com/zekurio/bridgerr/internal/sandbox"
)

// missingYAML writes what the service has to gain for its adapter's requires,
// ready to paste into the file that declares it. It is empty when nothing is
// missing.
func missingYAML(cfg *config.Config, sc *config.Service, a *sandbox.Adapter) string {
	if a.Requires == nil {
		return ""
	}
	var b strings.Builder
	section := func(name string, entries []string) {
		if len(entries) > 0 {
			sort.Strings(entries)
			fmt.Fprintf(&b, "%s:\n  %s\n", name, strings.Join(entries, "\n  "))
		}
	}

	var entries []string
	for alias, types := range a.Requires.Connections {
		if slices.ContainsFunc(sc.Connections, func(c config.Binding) bool { return c.Alias == alias }) {
			continue
		}
		// With one candidate there is nothing to choose.
		var fits []string
		for name, c := range cfg.Connections {
			if slices.Contains(types, c.Type) {
				fits = append(fits, name)
			}
		}
		if len(fits) == 1 {
			entries = append(entries, alias+": "+fits[0])
		} else {
			entries = append(entries, fmt.Sprintf("%s: <name> # one of type %s from connections: in %s", alias, strings.Join(types, " or "), filepath.Base(cfg.Path)))
		}
	}
	section("connections", entries)

	entries = nil
	for name, spec := range a.Requires.Settings {
		if !spec.Required() || sc.Settings[name] != nil {
			continue
		}
		line := fmt.Sprintf("%s: <%s>", name, spec.Type)
		if spec.Description != "" {
			line += " # " + strings.Join(strings.Fields(spec.Description), " ")
		}
		entries = append(entries, line)
	}
	section("settings", entries)

	entries = nil
	for _, name := range a.Requires.Keys {
		if sc.Keys[name] == nil {
			entries = append(entries, name+": { file: /path/to/secret }")
		}
	}
	section("keys", entries)

	if b.Len() == 0 || sc.Source != cfg.Path {
		return b.String() // a services.d file starts at the service itself
	}
	inner := strings.TrimRight(b.String(), "\n")
	return "services:\n  " + sc.ID + ":\n    " + strings.ReplaceAll(inner, "\n", "\n    ") + "\n"
}
