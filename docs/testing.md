# Writing and testing an adapter

This page takes you from nothing to a tested adapter. You need the `bridgerr` binary and a way to reach the app: its PostgreSQL database, its SQLite file or an HTTP API.

1. `bridgerr new` writes an adapter that works, with a test and a configuration.
2. You change both until they match the app, and run `bridgerr test`.
3. `bridgerr dev` lets you click through the result.
4. You try it against a development copy of the app.
5. `bridgerr validate` says what `bridgerr serve` still needs.

[Writing adapters](adapters.md) explains the hooks and everything they can call.

## Start with `bridgerr new`

Run it in the directory of your `config.yaml`, or in an empty one:

```sh
bridgerr new notes --connection sqlite   # or postgres, or http
```

| File | What it is |
| --- | --- |
| `scripts/notes.js` | The adapter, for an app with a plain `users` table or a `/users` API. |
| `scripts/notes.test.yaml` | A scenario that runs every hook and checks what it did. |
| `scripts/notes.schema.sql` | The app's tables, for the scenario. SQLite only. |
| `services.d/notes.yaml` | The service that uses the adapter. |
| `scripts/jsconfig.json`, `scripts/bridgerr.d.ts` | Type checking in your editor, for every script in the directory. |
| `config.yaml` | The connection, and blanks for what `bridgerr serve` needs. |

If there is a `config.yaml` already, it stays as it is and the command prints the connection to add. `--dir` picks another directory. `bridgerr new` never overwrites a file. If one of the first four exists, it writes nothing.

`bridgerr test` and `bridgerr dev` need only `connections` and `services` in the configuration. Leave the blanks until you run `bridgerr serve`.

The scenario passes as written:

```console
$ bridgerr test scripts/notes.test.yaml
scripts/notes.test.yaml
  ok    register               refuses a username that is taken  6 ms
  ok    find                   finds the account an administrator could link instead  6 ms
  ok    register               creates the account  63 ms
  ok    status                 5 ms
  ...
1 scenario passed
```

Now make it match the app:

- **SQLite.** Replace `notes.schema.sql` with the real tables (`sqlite3 app.db ".schema --nosys"`) and run the test. It fails at the first statement that does not fit them.
- **PostgreSQL.** Look up the tables with `\d users` in `psql`, change the statements in the adapter, then change the `match` patterns and rows in the scenario.
- **HTTP.** Do the same with the paths, status codes and JSON from the API's documentation.

Check how the app hashes passwords before anything else. The generated adapter uses bcrypt.

## Scenarios

A scenario is a YAML file. It runs hooks in order and says what must hold after each one. bridgerr runs every hook in the real sandbox, and carries the link from step to step by the rules `bridgerr serve` follows. Nothing leaves the process.

```yaml
script: notes.js
user: { username: Ada, email: ada@example.com }
connections:
  db: { schema: notes.schema.sql }

steps:
  - run: register
    expect:
      info: { Username: ada }
      secrets: 1
      sql:
        query: SELECT username, disabled FROM users
        rows: [{ username: ada, disabled: 0 }]

  - run: update
    name: follows a new email address
    user: { email: lovelace@example.com }
    expect:
      info: { Email: lovelace@example.com }

  - suspend
  - resume
  - delete
```

Run files, directories or both. A directory stands for every `*.test.yaml` below it.

```sh
bridgerr test scripts/notes.test.yaml
bridgerr test scripts --verbose
```

`--verbose` shows calls, logs and the link for steps that passed too.

### The file

| Key | Meaning |
| --- | --- |
| `script` | The adapter, relative to this file. |
| `service` | Instead of `script`: a service of `--config`, with its script, connections, settings and URL. |
| `name` | A title for the report. |
| `user` | The user of the first step: `sub`, `username`, `email`, `emailVerified`, `name`, `groups`, `active`, `claims`. Fields you leave out come from a sample user, whose address is verified. |
| `url`, `settings` | `ctx.service.url` and `ctx.settings`. The adapter's own defaults apply. |
| `keys` | Signing keys as plain text, such as `{ hmac: test-key }`. A key you leave out gets a stand-in, so signatures are the same on every run. |
| `connections` | What each connection is, see below. |
| `fixtures` | What mock connections answer, or the name of a fixtures file. |
| `link` | An account that exists before the first step: `{ externalId, state, status, options }`. `status` defaults to `active`. |
| `steps` | The hooks to run. |

A step is a hook name, or a mapping:

| Key | Meaning |
| --- | --- |
| `run` | `options`, `find`, `register`, `status`, `update`, `suspend`, `resume`, `delete` or `action:<id>`. |
| `name` | What the step shows. It appears in the report. |
| `user` | Changes to the user, from this step on. |
| `input` | The submitted form of an action. bridgerr checks it against the action's `inputs`. |
| `before` | SQL that runs on the in-memory database first. |
| `fixtures` | Answers for this step only, tried before those of the file. |
| `expect` | What must hold afterwards. |

### Expectations

Only what you write is checked. A hook that fails without an expectation for it fails the step.

| Key | Checks |
| --- | --- |
| `externalId`, `state`, `info` | The link after the step. For `find`, the account it returned. |
| `options` | What `options(user)` returned. |
| `secrets` | How many one-time secrets the hook returned. |
| `message` | The message the user reads. |
| `exists` | What `status` or `find` found. `status` has to find the account unless you write `exists: false`. |
| `userError` | The hook threw a `UserError` with this text. |
| `error` | The hook failed in another way, with this text. |
| `sql` | `{ query, rows }`, or a list of them, run on the in-memory database. |
| `calls` | What the hook sent, see below. |

Text written as `/pattern/` is a regular expression. `null` means the key must be absent. In `state`, `info`, `options`, the rows of `sql` and the bodies of `calls`, keys you do not list are ignored, in nested objects too. The number of rows always counts, and `rows: []` means none.

An `AccountMissingError` counts as `error`, except in the two hooks that have an answer for it. In `status` it means `exists: false`, and in `delete` that there is nothing left to do.

### What the hook sent

A mock answers `200` to a request that says the opposite of what you meant. `calls` checks the request itself:

```yaml
- run: suspend
  expect:
    calls:
      - { method: PATCH, path: /users/7, json: { disabled: true } }
- run: update
  user: { email: lovelace@example.com }
  expect:
    calls:
      - { match: ^UPDATE users SET username, params: [ada, lovelace@example.com, 7] }
```

- `method`, `path` and `match` find the call the way they do in [mock answers](#mock-answers). `conn` names the connection, if several get similar calls.
- `json` and `form` list the parts of the body that matter. A list has to be complete.
- `params` lists every parameter of the statement, in order. `7` also stands for the text `"7"`.
- The hook has to make the listed calls in the order of the list. Other calls may come in between.

If the hook sends something else, the report compares the two:

```console
  FAIL  suspend  5 ms

        PATCH /users/7  json.disabled
          want  true
          got   false
```

### The link between steps

`register` creates the link. `update` gets the options of the last successful `register` or `update` as `ctx.prevOptions`. `suspend` and `resume` change the status. `delete` removes the link.

A step that bridgerr itself would not run is a mistake in the scenario, so it fails. Examples are `update` when `options(user)` returned the same as before and the last update worked, `register` when the user has an account, and an action while the account is suspended.

When a hook fails and no expectation covers it, the rest of the scenario is skipped. An unmet expectation about a hook that succeeded does not stop it.

### The lifecycle shorthand

```yaml
steps: [lifecycle]
```

`lifecycle` runs `register`, `status`, `update`, `suspend`, `resume` and `delete`, and skips the ones the adapter does not have. For `update` it changes the user's email and name, or the username when `options(user)` uses neither. Refine single hooks with the keys of a step:

```yaml
steps:
  - lifecycle:
      register: { expect: { secrets: 1 } }
      update: { user: { username: grace }, expect: { externalId: grace } }
```

### Connections

A connection is a mock unless you give it a schema. Its type comes from the adapter's `requires`. If the adapter does not declare one, or accepts several, set it: `connections: { db: { type: postgres } }`. Without a `type`, the first accepted type is used.

With `schema` (a file of SQL), `seed` (SQL that runs after it) or both, a `sqlite` connection is a real SQLite database in memory. Constraints, transactions and locking work as in the file of the app. Every scenario starts with a new one. If a statement of the schema fails, the message names its line. Tables that SQLite keeps for itself, such as `sqlite_sequence`, are skipped, because only SQLite can create them.

PostgreSQL has no in-memory version, so its statements get mock answers. They prove that the adapter handles each answer. They do not prove that the SQL is valid. Run the hooks [against a development copy](#one-hook-against-the-real-app) for that.

## Mock answers

```yaml
fixtures:
  db:
    query:
      - { match: ^SELECT .* FROM users, rows: [], times: 1 }
      - { match: ^SELECT .* FROM users, rows: [{ id: 7, username: ada }] }
    exec:
      - { match: ^INSERT INTO users, error: duplicate key, code: "23505" }
  api:
    request:
      - { method: POST, path: /users, status: 201, json: { id: 7 } }
```

- The first match wins. `match` and `path` are regular expressions and ignore case.
- `match` looks for its pattern anywhere in the statement, which it sees on one line with single spaces. `path` has to match the whole path. It does not see the query string.
- An answer without `match`, `method` or `path` fits every call. Put it last, for calls that do not matter to the test.
- `times: N` limits an answer to its first N calls. Later calls go to the next match.
- `query` answers `rows`. `exec` answers `rowsAffected` (1 if you leave it out) and `lastInsertId`. `query` covers `db.query` and `db.queryOne`, `exec` covers `db.exec`.
- `error`, `code` and `constraint` make a statement fail like the database would.
- `request` answers `status` (200 if you leave it out), `headers`, and `json` or `body`. `error` makes the request itself fail.

**Every call needs an answer.** In a scenario, a statement or request that no fixture matches fails the step, even if the adapter catches the error. An empty result made up by bridgerr would send the adapter down a path nobody chose, and the test would pass for the wrong reason. The report shows what ran, what was tried and what to add:

```console
  FAIL  register  2 ms

        a call on db has no fixture

        call     db exec  INSERT INTO users (username, email) VALUES ($1, $2)
        tried    ^UPDATE users SET
                 ^DELETE FROM users
        next     answer it under fixtures:, in this step or for the whole file
                 db:
                   exec:
                     - match: ^INSERT INTO users
                       rowsAffected: 1
```

It works the other way round too. A step's own fixture that no call reaches fails the step. An unused fixture of the file is a warning.

## When a test fails

Besides what you expected and got, the report has the line of the adapter, every call the hook made with its answer, and a next step if there is an obvious one:

```console
  FAIL  suspend  6 ms

        SqlError: SQL logic error: no such table: user (1) [SQLITE_ERROR]
        at notes.js:52:17
          52 |     ctx.conn.db.exec`UPDATE user SET disabled = 1 WHERE id = ${ctx.link.externalId}`;
             |                 ^

        user sees That did not work. Try again, and ask an administrator if it keeps failing.
        next     compare the statement with the app's schema, and with the schema file if the test uses one

        calls
          db  exec     UPDATE user SET disabled = 1 WHERE id = ? ["1"] → error: SQL logic error: no such table: user (1) [SQLITE_ERROR]
```

One-time secrets and values from `ctx.crypto` are masked. `--show-secrets` prints them. Reports have colour on a terminal only, and never when `NO_COLOR` is set.

## In CI

```sh
bridgerr test scripts --json > report.json
```

The exit code is `0` when every scenario passed, `1` when one failed, and `2` when the command line or a file name was wrong. The report has `ok` and a list `scenarios`, each with its `problems` and `steps`. A step has its `failures`, `calls` and `error`.

With Node at hand, CI can check the types too:

```sh
npx -p typescript tsc -p scripts/jsconfig.json
```

## One hook against the real app

Scenarios never touch the app. To see whether a statement really works, run a single hook with the connections of a service. Point the config at a development copy, never at production.

```sh
bridgerr test --config dev.yaml --service notes --event register --user '{"username":"ada"}' --show-secrets
bridgerr test --config dev.yaml --service notes --event suspend --external-id 7
```

Go through all hooks this way once, and sign in to the app with the password `register` printed.

| Flag | Meaning |
| --- | --- |
| `--config PATH` | The configuration. Defaults to `$BRIDGERR_CONFIG`, then `/etc/bridgerr/config.yaml`. |
| `--service ID` | The service. |
| `--event EVENT` | A hook name or `action:<id>`. |
| `--user JSON` | The user. Fields you leave out come from a sample user. |
| `--link JSON` | `ctx.link` as `{"externalId","state","status"}`. `--external-id` and `--state` set one field. |
| `--options JSON` | `ctx.options`, instead of running `options(user)`. |
| `--prev-options JSON` | `ctx.prevOptions` for `update`. Defaults to `ctx.options`. |
| `--input JSON` | `ctx.input` for an action. |
| `--mock[=FILE]` | Use mocks instead of the real connections. |
| `--timeout DURATION` | Override the hook's timeout, such as `30s`. |
| `--show-secrets` | Print secrets instead of masking them. |
| `--json` | Print a machine-readable report. |

JSON flags take JSON, a file name, `@file`, or `-` for stdin.

`--mock=fixtures.json` reads the answers from a file, in JSON or YAML, and is as strict as a scenario: a call without an answer fails the run. `--mock` alone makes answers up, which is enough to see which calls a hook makes. Queries return no rows, statements report one affected row, requests answer `200 {}`, and the report marks each one as `(default answer)`.

## Try it in the portal

`bridgerr dev` runs the portal on your machine without an identity provider. You pick a persona instead of signing in.

```sh
bridgerr dev                                 # a made-up homelab
bridgerr dev --config config.yaml --mock     # your services, without their databases and APIs
bridgerr dev --config dev.yaml               # your services with their real connections
```

Open <http://127.0.0.1:8787>. bridgerr reloads a script when you save it. If the new version does not load, the log says why and the old one stays in use. Anybody who can open the page is an administrator, so it only listens on loopback. A link on another website cannot sign you in: it gets a 403, and you have to open the address yourself.

Without `--mock` the connections are the real ones. Whatever a persona does creates, changes or deletes accounts in those apps, and that stays when you stop. The start output lists the connections.

`--mock` takes the app from the scenario beside each script, `notes.test.yaml` for `notes.js`:

- A connection with a `schema` is a new in-memory database, with the `seed` in it.
- Any other connection answers from the `fixtures` of the file. Those of single steps are left out. As in the test, a call without an answer fails the hook, and the audit log names the call.
- If a script has no scenario, or the scenario has nothing for a connection, the answers are made up, see [above](#one-hook-against-the-real-app).

Fixtures say the same to everybody. If one person has the account `7`, activating it for a second one fails, and the log says "the account 7 is already linked to uma". Delete the first account to try somebody else. The in-memory database has no such limit. bridgerr reads scenarios when it starts, so restart it after you change one. `--mock=fixtures.json` answers from that file instead.

To see an update, choose "Somebody else" on the sign-in page and sign in twice with the same subject and different data. To see a suspension, sign in the second time without the group.

`bridgerr dev` has its own address, identity provider and database, whatever your configuration says. It ignores `scim:`, so groups come from whoever you sign in as. `--database play.db` keeps its state between runs. It refuses a file that it did not create or that `bridgerr serve` has used, because the made-up groups of the personas would suspend or delete the accounts of the people in it.

### With curl

`/dev/login/<name>` signs in as one of the personas `bridgerr dev` lists. It redirects a few times and needs cookies:

```sh
curl -sL -o /dev/null -c jar -b jar http://127.0.0.1:8787/dev/login/uma
curl -s -b jar http://127.0.0.1:8787/api/v1/services
curl -s -b jar -H 'X-Requested-With: bridgerr' -X POST http://127.0.0.1:8787/api/v1/services/notes/activate
```

[The HTTP API](api.md) has the other endpoints.

## Check the configuration with `bridgerr validate`

```sh
bridgerr validate --config config.yaml
```

After `bridgerr new` it lists the blanks to fill in before `bridgerr serve` can start. It checks:

- YAML syntax and unknown keys in `config.yaml` and `services.d/*.yaml`
- required fields, durations, sizes, URLs and group source rules
- that every secret can be read from its `file`, `env` or `credential`
- the connections every service refers to
- that every adapter loads in the sandbox and has the hooks its `on_revoke` policy needs
- that every service has the connections, settings and keys its adapter's `requires` asks for

For something missing from `requires` it prints the YAML to add:

```console
service notes  scripts/notes.js
  hooks    register
  error    services.notes.connections.db is missing: the adapter needs a connection of type sqlite under that name
  error    services.notes.settings.quota is missing: the adapter needs a number (Megabytes per user)

  add to services.d/notes.yaml
    connections:
      db: notes_db
    settings:
      quota: <number> # Megabytes per user.
```

A setting the adapter does not declare is a warning. Most of the time it is a typing mistake.

| Flag | Meaning |
| --- | --- |
| `--config PATH` | The configuration, with the same default as above. |
| `--connections` | Also connect to every database and API. |
| `--skip-secrets` | Check that secrets are declared without reading them, for CI or a build machine that does not hold them. Cannot be combined with `--connections`. |
| `--json` | Print a machine-readable report. |

The exit code is `0` when the configuration is valid, also with warnings, `1` when it has errors, and `2` for wrong flags.
