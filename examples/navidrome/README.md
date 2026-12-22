# Navidrome adapter (example)

> **An example, not a maintained integration.** It was tried with Navidrome
> 0.65.0 and does not follow new releases. Read the script, test it, then copy
> it and look after your copy.

It manages accounts on a [Navidrome](https://www.navidrome.org) server through
the HTTP API that Navidrome's own web page uses. That API is not documented, so
an update of Navidrome may change it.

| File | Purpose |
| --- | --- |
| `navidrome.js` | The adapter |
| `navidrome.test.yaml` | The life of an account and the ways it can go wrong, against made-up answers |

## Setup

1. In Navidrome, create an administrator for bridgerr alone, for example
   `bridgerr`. Navidrome wants the old password when administrators change their
   own, so the adapter cannot manage the account it signs in with.
2. Copy `navidrome.js` into the `scripts` folder next to your `config.yaml`.
3. Add this to `config.yaml`:

```yaml
connections:
  navidrome_api:
    type: http
    base_url: http://127.0.0.1:4533
    login:
      path: /auth/login
      json: { username: bridgerr, password: { credential: navidrome-admin } }
      token: token
      header: X-ND-Authorization
    check: /api/user

services:
  navidrome:
    name: Navidrome
    description: Music
    url: https://music.example.com
    script: navidrome.js
    connections: { api: navidrome_api }
    access: { groups: [music] }
    on_revoke: suspend
```

`bridgerr validate --config config.yaml --connections` signs in once and tells
you whether it worked.

## What it does

| Hook | In Navidrome |
| --- | --- |
| `options` | The username in lower case, the email address and the name |
| `find` | Looks for the username, so that an administrator can connect an account that already exists |
| `register` | Creates an ordinary user with a random password and shows the password once. Refuses if the name is taken. |
| `update` | Changes username, email address and name. The password stays. |
| `suspend` | Replaces the password with one nobody knows. Browsers are signed out and music apps stop working. |
| `resume` | Sets a new random password and shows it once |
| `delete` | Deletes the user |
| `set_password` | A button for people to choose a password of at least 10 characters, or to get a random one |

## Good to know

- **The password changes when access comes back.** Navidrome cannot disable an
  account, and it never hands out the old password. People have to enter the
  new one in their music apps too.
- **Administrators stay administrators.** The adapter creates ordinary users and
  never changes that setting.
- **Libraries** are not managed. New accounts get what Navidrome gives them.

## Testing

```sh
bridgerr test examples/navidrome
```

[docs/testing.md](../../docs/testing.md) explains the format, and how to run a
single hook against a real server.
