# login — optional generic login helper

`login_runner.py` performs **one** login attempt for an account you own or are
explicitly authorized to automate. It is an optional extra: not part of the
core daemon/MCP path, not run by any systemd unit, and never imported by the
daemon or MCP server.

It exists for people who already run an authorized browser profile and want a
small, dependency-free helper instead of a site-specific login script. It does
**not** read tokens, export cookies or storage, take screenshots, or bypass 2FA
and CAPTCHAs.

## Risks — read before use

- Automating a login can violate a site's terms of service.
- A failed or repeated login can lock or flag your account. This helper
  therefore makes exactly one attempt.
- A headless browser looks different from your normal browser. Sites may ask
  for 2FA, a CAPTCHA, or an email confirmation. **This helper does not solve
  those.** It stops and reports failure.
- Use it only for your own accounts, or accounts whose owner gave you written
  permission. Never point it at someone else's account.
- The credential is sent to the page through the local daemon socket. It is
  never printed or written by this helper, but the page receives it. Only run
  it against a trusted profile and a trusted page.

## Credentials

Exactly one source is required.

### Linux keyring (`secret-tool`)

Store the two fields under one service label:

```bash
secret-tool store --label='example login' service example-login field username
secret-tool store --label='example login' service example-login field password
```

Both commands prompt for the value; the secret is not passed on the command
line. The helper looks it up with:

```bash
secret-tool lookup service example-login field username
secret-tool lookup service example-login field password
```

### JSON file (mode 0600)

```json
{"username": "example-user", "password": "synthetic-placeholder"}
```

```bash
chmod 600 login.json
```

The file must be a regular file (not a symlink), owned by you, mode exactly
`0600`, and contain only `username` and `password`. Missing or empty fields and
unknown keys are rejected; values with NUL bytes or line breaks are rejected
because they cannot be typed into a form safely. Credentials are never
accepted as command-line arguments (no `--username`/`--password`/`--token`)
and are never logged, echoed, or included in errors.

## Usage

```bash
python3 extras/login/login_runner.py \
  --sock "$CF_SOCK" \
  --url https://example.test/login \
  --user-selector '#username' \
  --password-selector '#password' \
  --submit-selector 'button[type=submit]' \
  --success-selector '#account-menu' \
  --credential-service example-login
```

Same with a file instead of the keyring:

```bash
python3 extras/login/login_runner.py \
  --sock "$CF_SOCK" \
  --url https://example.test/login \
  --user-selector '#username' \
  --password-selector '#password' \
  --submit-selector 'button[type=submit]' \
  --success-url-substr '/account' \
  --secret-file ./login.json
```

Pass exactly one success marker:

- `--success-selector CSS` — the element exists and is visible after submit.
- `--success-url-substr TEXT` — `location.href` contains `TEXT` after submit.

Pick a marker that only appears once you are logged in; a header that exists on
the login page would report success too early.

The helper fills the username and password, clicks submit once, then waits up
to `--timeout` seconds (default 30) for the marker. If the marker does not
appear, it exits non-zero. It does not retry, does not try another selector,
and does not fall back to another URL. A 401 page, a 2FA prompt or a CAPTCHA is
just "success marker not reached".

## Socket protocol

One tab is opened with `open`; every further command carries its page id:
`eval` (focus/visibility/coordinate checks), `type` (keyboard input),
`click` (real mouse click at the submit control) or `key`, and finally
`close`. The socket comes from `--sock` or `CF_SOCK`; there is no hard-coded
profile path.

## What it does and does not do

| Does | Does not |
| --- | --- |
| Opens one tab and closes it afterwards | Read tokens or cookies |
| Types into the two fields and clicks submit once | Export storage or cookies |
| Waits for a success marker, then prints `login: ok` | Take screenshots |
| Uses generic errors and exit codes | Solve 2FA or CAPTCHAs |
| Sends the page id with every tab command | Retry a failed login |

Exit codes: `0` success marker confirmed, `1` login/runtime failure, `2`
invalid usage or configuration.

## Tests

```bash
python3 -m unittest tests.test_login_runner
```

The tests use a fake socket and synthetic values only. They do not start a
browser, contact the daemon, or touch the keyring.
