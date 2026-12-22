package sandbox

import (
	"fmt"
	"slices"
	"strings"
)

// UnknownKeys has a sentence about each key that is not one of known, for
// example `unknown key "secret" (known: externalId, secrets). Did you mean
// "secrets"?`. A key bridgerr would ignore is a mistake its author has to
// hear about.
func UnknownKeys(keys []string, known ...string) []string {
	var problems []string
	for _, k := range slices.Sorted(slices.Values(keys)) {
		if slices.Contains(known, k) {
			continue
		}
		if len(problems) == 10 {
			break // enough to see what is wrong
		}
		k = clip(k, 100)
		p := fmt.Sprintf("unknown key %q (known: %s)", k, strings.Join(known, ", "))
		if len(known) == 0 {
			p = fmt.Sprintf("unknown key %q (known: none)", k)
		}
		for _, name := range known {
			if slip(strings.ToLower(k), strings.ToLower(name)) {
				p += fmt.Sprintf(". Did you mean %q?", name)
				break
			}
		}
		problems = append(problems, p)
	}
	return problems
}

// slip reports whether a turns into b by adding, dropping or replacing one
// letter, or by swapping two neighbours.
func slip(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	switch len(b) - len(a) {
	case 0:
		return i == len(a) || a[i+1:] == b[i+1:] ||
			i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	case 1:
		return a[i:] == b[i+1:]
	}
	return false
}
