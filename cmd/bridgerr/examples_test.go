package main

import (
	"os"
	"testing"
)

// The examples are what adapter authors copy from, so their scenarios have to
// pass with this version.
func TestExampleScenarios(t *testing.T) {
	const dir = "../../examples"
	if _, err := os.Stat(dir); err != nil {
		t.Skip("the examples are not part of this source tree")
	}
	mustRun(t, "test", dir)
}
