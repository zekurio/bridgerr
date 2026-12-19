# Validating and testing

bridgerr ships two offline-capable commands for checking configurations and iterating on adapters before touching production.

## Validating a configuration (`bridgerr validate`)

```sh
bridgerr validate --config /etc/bridgerr/config.yaml
```

`validate` checks:

- YAML syntax and unknown keys in `config.yaml` and `services.d/*.yaml`
- Required fields, durations, byte sizes, URLs, and group source rules
- Secret resolution across `{ file }`, `{ env }`, and `{ credential }`
- Connection references and aliases on every service
- Loading every adapter script inside the real QuickJS sandbox, checking exports (`register`, `actions`, and the hooks required by each service's `on_revoke` policy)

Flags:

| Flag | Meaning |
| --- | --- |
| `--config PATH` | Config file path (defaults to `$BRIDGERR_CONFIG`, then `/etc/bridgerr/config.yaml`). |
| `--connections` | Open every configured PostgreSQL, SQLite, and HTTP connection and run a live health check. |
| `--skip-secrets` | Check that required secrets are declared without reading them. Useful in CI or on build machines that do not hold production secrets. Cannot be combined with `--connections`. |
| `--json` | Print a machine-readable JSON report. |

Exit codes: `0` when valid (warnings allowed), `1` when errors exist, `2` on invalid flags.

## Running hooks locally (`bridgerr test`)

`bridgerr test` executes one hook in the same QuickJS sandbox used by `bridgerr serve` and validates the hook's return shape with the same rules.

```sh
bridgerr test --config config.yaml --service invidious --event register --user @user.json --mock
```

### Flags

| Flag | Meaning |
| --- | --- |
| `--config PATH` | Config file path. |
| `--service ID` | Service ID from the config (required). |
| `--event EVENT` | `options`, `register`, `update`, `suspend`, `resume`, `delete`, `status`, or `action:<id>` (required). |
| `--user VALUE` | User JSON (`{"sub","username","email","name","groups","active","claims"}`). Defaults to a built-in sample user. |
| `--link VALUE` | `ctx.link` JSON (`{"externalId","state","status"}`). |
| `--external-id ID` | Shorthand for `ctx.link.externalId`. |
| `--state VALUE` | Shorthand for `ctx.link.state` JSON. |
| `--options VALUE` | Skip `options(user)` and supply `ctx.options` directly. |
| `--prev-options VALUE` | Supply `ctx.prevOptions` for `update` (defaults to `ctx.options`). |
| `--input VALUE` | Supply `ctx.input` for `action:<id>`, validated against the action's `inputs` schema. |
| `--mock[=FILE]` | Use mock connections instead of opening real databases or HTTP endpoints. Pass a fixture JSON file to control responses. |
| `--timeout DUR` | Override the hook timeout (for example `30s`). |
| `--show-secrets` | Print returned one-time secrets and generated credentials instead of masking them. |
| `--json` | Emit a structured JSON report. |

Any JSON flag accepts inline JSON (`'{"username":"ada"}'`), `@path/to/file.json`, a bare file path (`user.json`), or `-` for stdin.

Exit codes: `0` when the hook succeeded with a valid result, `1` when the hook or script failed, `2` on bad CLI arguments or config errors.

## Mock fixtures

With bare `--mock`, nothing leaves the process: SQL queries return zero rows, SQL `exec` calls report `rowsAffected: 1`, and HTTP requests return `200 {}`. Every call is recorded and printed in the test report. If a signing key under `keys:` cannot be read while `--mock` is enabled, bridgerr substitutes a deterministic stand-in key and prints a warning.

Pass `--mock=fixtures.json` to script responses per connection alias or connection name:

```json
{
  "db": {
    "query": [
      { "match": "FROM users", "rows": [], "times": 1 },
      { "match": "FROM users", "rows": [{ "email": "ada", "password": "$2a$10$..." }] }
    ],
    "exec": [
      { "match": "^INSERT INTO users", "error": "duplicate key value", "code": "23505" }
    ]
  },
  "api": {
    "request": [
      {
        "method": "POST",
        "path": "^/users$",
        "status": 201,
        "json": { "id": 42 }
      }
    ]
  }
}
```

Rules for matching fixtures:

- `match` (SQL) and `path` (HTTP) are regular expressions. The first matching entry wins.
- `"times": N` limits a fixture entry to its first `N` matches, after which later calls fall through to the next matching rule. This lets one fixture test both a pre-check returning empty and a follow-up query returning the created row.
- SQL fixtures can return `rows`, `rowsAffected`, `lastInsertId`, or simulate driver errors with `error`, `code`, and `constraint`.
- HTTP fixtures can match `method` and `path`, and return `status`, `headers`, `body`, `json`, or `error`.

## Testing against a live dev instance

Drop `--mock` to run hooks against the real connections defined in your config. Point `config.yaml` at a scratch database or development instance, never production.

A fast loop when writing a new adapter:

1. Generate types with `bridgerr sdk > adapter.d.ts`.
2. Check syntax and policy bindings with `bridgerr validate --config dev.yaml --skip-secrets`.
3. Exercise happy paths and error paths with `bridgerr test --mock=fixtures.json`.
4. Run the full lifecycle (`register`, `status`, `update`, custom actions, `suspend`, `resume`, `delete`) against a scratch database without `--mock`, passing `--show-secrets` to verify that the generated password or token actually signs in to the target app.
