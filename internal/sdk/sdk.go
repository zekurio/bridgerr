// Package sdk carries the adapter type definitions shipped with the binary.
package sdk

import _ "embed"

// AdapterDTS is adapter.d.ts: the contract between bridgerr and adapter
// scripts, printed by `bridgerr sdk`.
//
//go:embed adapter.d.ts
var AdapterDTS string
