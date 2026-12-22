package sdk

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// typecheck runs the TypeScript compiler of the web UI over files, with the
// options of the jsconfig.json that `bridgerr new` writes. The Go tests must
// not need Node, so without it the caller is skipped.
func typecheck(t *testing.T, lib string, files ...string) (string, bool) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	tsc := "../../web/node_modules/typescript/lib/tsc.js"
	if _, err := os.Stat(tsc); err != nil {
		t.Skip("TypeScript is not installed: run npm ci in web/")
	}
	args := []string{
		tsc, "--noEmit", "--allowJs", "--checkJs", "--strict", "--target", "es2023", "--lib", lib,
		"--module", "es2022", "--moduleResolution", "bundler", "--types", "", "--pretty", "false", "adapter.d.ts",
	}
	out, err := exec.Command(node, append(args, files...)...).CombinedOutput()
	return string(out), err == nil
}

func TestTypes(t *testing.T) {
	files, _ := filepath.Glob("testdata/*.?s")
	if len(files) < 4 {
		t.Fatalf("files = %v", files)
	}
	for _, lib := range []string{"es2023", "es2023,dom,dom.iterable"} {
		if out, ok := typecheck(t, lib, files...); !ok {
			t.Errorf("with %s:\n%s", lib, out)
		}
	}
	// The files prove something only if an unmet expectation is an error.
	broken := filepath.Join(t.TempDir(), "broken.js")
	if err := os.WriteFile(broken, []byte("import { defineAdapter } from \"bridgerr\";\n// @ts-expect-error nothing is wrong here\ndefineAdapter({ register: () => ({ externalId: 1 }) });\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, ok := typecheck(t, "es2023", broken); ok || !strings.Contains(out, "Unused '@ts-expect-error'") {
		t.Errorf("an unused expectation passed: %s", out)
	}
}

// The adapters people start from must not greet them with red lines.
func TestShippedAdaptersTypecheck(t *testing.T) {
	if _, err := os.Stat("../../examples"); err != nil {
		t.Skip("the examples are not part of this source tree")
	}
	var files []string
	for _, pattern := range []string{"../../cmd/bridgerr/templates/*.js", "../../examples/*/*.js", "../../nix/tests/adapters/*.js"} {
		found, _ := filepath.Glob(pattern)
		if len(found) == 0 {
			t.Errorf("no adapters in %s", pattern)
		}
		files = append(files, found...)
	}
	if out, ok := typecheck(t, "es2023", files...); !ok {
		t.Error(out)
	}
}

// Likewise what the docs tell people to copy: whole adapters, and every
// snippet that a comment <!-- test: name --> marks.
func TestDocumentedCodeTypechecks(t *testing.T) {
	pages, _ := filepath.Glob("../../docs/*.md")
	if len(pages) == 0 {
		t.Skip("docs/ is not part of this source tree")
	}
	pages = append(pages, "../../README.md")
	dir := t.TempDir()
	var files []string
	for _, page := range pages {
		b, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		blocks := strings.Split(string(b), "```js\n")
		for i, block := range blocks[1:] {
			code, _, _ := strings.Cut(block, "\n```")
			if !strings.Contains(code, "export default defineAdapter(") {
				if !strings.HasSuffix(blocks[i], " -->\n") {
					continue // a fragment
				}
				code = adapterAround(code)
			}
			file := filepath.Join(dir, fmt.Sprintf("%s-%d.js", filepath.Base(page), i+1))
			if err := os.WriteFile(file, []byte(code), 0o600); err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
		}
	}
	if len(files) < 8 {
		t.Fatalf("the docs show only %d", len(files))
	}
	if out, ok := typecheck(t, "es2023", files...); !ok {
		t.Error(out)
	}
}

var memberRe = regexp.MustCompile(`^\w+(?::|\(.*\)) \{`)

// adapterAround completes a snippet: a function, part of an adapter, or
// statements of a hook.
func adapterAround(code string) string {
	head := `import { AccountMissingError, defineAdapter, SqlError, UserError } from "bridgerr";
/** @param {{ rowsAffected: number }} result */
export function mustHit(result) {
  if (result.rowsAffected === 0) throw new AccountMissingError();
}
export { SqlError, UserError };
`
	switch {
	case strings.HasPrefix(code, "function ") || strings.HasPrefix(code, "/**"):
		return head + code + "\n"
	case memberRe.MatchString(code):
		if !strings.HasPrefix(code, "requires") {
			code = "requires: { connections: { db: \"postgres\" } },\n" + code
		}
		return head + "export default defineAdapter({\n" + code + "\nregister: () => ({ externalId: 1 }),\n});\n"
	}
	return head + "/** @param {import(\"bridgerr\").Context} ctx */\nexport function hook(ctx) {\n" + code + "\n}\n"
}

func TestDeclaresTheModule(t *testing.T) {
	if !strings.HasPrefix(AdapterDTS, `declare module "bridgerr" {`) {
		t.Errorf("starts with %.60q", AdapterDTS)
	}
}
