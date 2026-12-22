# Calibre-Web adapter (example)

> **An example, not a maintained integration.** It was tried with Calibre-Web
> 0.6.27 and does not follow new releases. Read the script, test it on a copy of
> your database, then copy it and look after your copy.

It manages accounts on a [Calibre-Web](https://github.com/janeczku/calibre-web)
server. Calibre-Web has no API for that, so the adapter writes to its SQLite
database, `app.db`. It does not touch the Calibre library.

| File | Purpose |
| --- | --- |
| `calibre-web.js` | The adapter |
| `calibre-web.test.yaml` | The life of an account and the ways it can go wrong, against an in-memory database |
| `calibre-web.schema.sql` | The part of the schema that the scenario needs |

## Setup

1. Open Calibre-Web once and finish its setup. New accounts take their defaults
   from the settings it stores then.
2. Let bridgerr write to `app.db` **and to the folder it is in**, because SQLite
   creates files next to the database. Both programs have to run on the same
   machine.
3. Copy `calibre-web.js` into the `scripts` folder next to your `config.yaml`.
4. Add this to `config.yaml`:

```yaml
connections:
  calibre_web_db:
    type: sqlite
    path: /var/lib/calibre-web/app.db

services:
  calibre-web:
    name: Calibre-Web
    description: Books
    url: https://books.example.com
    script: calibre-web.js
    connections: { db: calibre_web_db }
    access: { groups: [books] }
    on_revoke: suspend
    settings:
      roles: [download, password, viewer]
```

Make a backup of `app.db` before the first real account.

## Permissions

`settings.roles` says what a new account may do: `download`, `upload`, `edit`,
`password` (change their own password), `shelves` (edit public shelves),
`delete` and `viewer` (read in the browser). The list above is the default.

Members of the group `librarians` also get `upload`, `edit`, `shelves` and
`delete`, and lose them again when they leave the group. The name of the group is
at the top of the script. Permissions you change by hand in Calibre-Web stay,
except these four.

## What it does

| Hook | In Calibre-Web |
| --- | --- |
| `options` | The username in lower case, the email address, and whether the person is a librarian |
| `find` | Looks for the username, so that an administrator can connect an account that already exists |
| `register` | Creates the account with a random password and shows the password once. Refuses if the name or the email address is taken. |
| `update` | Changes username, email address and the librarian permissions |
| `suspend` | Makes the password and the Kobo sync tokens unusable and signs the person out |
| `resume` | Undoes that. The old password and the Kobo work again. |
| `delete` | Deletes the account with its shelves, reading progress and tokens, like Calibre-Web itself does |
| `set_password` | A button for people to choose a password that meets Calibre-Web's rules, or to get a random one |

## Good to know

- **A suspended account looks normal in Calibre-Web.** It has no switch for
  this. Setting a password there gives the person access again.
- **The email address has to be unique**, because Calibre-Web insists on it.
- **An update of Calibre-Web can change the tables.** Run the scenario against
  the new schema and try one account on a copy first.

## Testing

```sh
bridgerr test examples/calibre-web
```

[docs/testing.md](../../docs/testing.md) explains the format, and how to run a
single hook against a real database.
