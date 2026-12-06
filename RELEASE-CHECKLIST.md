# RELEASE-CHECKLIST

Use this before publishing a snapshot of this repository. It is written for the
maintainer, not for users.

## 0. Release metadata

- [ ] `version` in `pyproject.toml`, `VERSION` in
      `opt/connect/camoufox-mcp.py` and the newest `CHANGELOG.md` heading
      agree (`test_mcp_protocol.py` checks the first two).
- [ ] `CHANGELOG.md` has a dated entry for this version with the P0–P2
      highlights and the fixes; no secrets, account names or personal data.
- [ ] The classifier matches the maturity (`Development Status :: 4 - Beta`
      for 0.2.0).
- [ ] The git tag is `vX.Y.Z` with exactly the released version, and it is
      never moved after publishing.

## 1. Source hygiene

- [ ] `git status` is clean; the working tree equals the commit being released.
- [ ] No file outside the intended scope was copied in (no research notes, no
      profile dumps, no browser builds, no vendor trees, no logs, no databases).
- [ ] No symlink points outside the repository (`find . -type l`).
- [ ] `.gitignore` covers every runtime path the code writes to
      (`session/`, `profiles/`, `logs/`, `snapshots/`, `monitor-logs/`, `*.db`).

## 2. No personal or account data

Scan the tree for, at minimum, these categories — and fix every hit:

- absolute paths into a home directory,
- maintainer and account names, profile names, host names,
- platform user/guild/channel ids and personal e-mail addresses,
- real media/account URLs (only documentation examples such as
  `example.com` should remain),
- authorisation schemes followed by a real value,
- known key/token prefixes and PEM private-key blocks.

The patterns themselves are deliberately **not** stored in this repository:
a scan pattern such as an absolute home path contains the very string it looks
for, so committing the pattern list would make every scan fail on itself. Keep
the pattern list in your local release script instead, or use the regex form
in `make leak` (it catches home paths, key prefixes, private keys, and long
values after an auth scheme or a `key=` assignment without embedding the
literal).

- [ ] `make leak` reports `clean`.
- [ ] A manual `git grep` for the personal names and the platform ids used by
      the previous release returns nothing.
- [ ] The new git history contains no deleted secret: the release is a fresh
      `git init`, not a clone with rewritten history.

## 3. Configuration

- [ ] Every code default works for a user without the maintainer's username
      (`CAMOUFOX_HOME`, `CF_SOCK`, `Path.home()`, `%h` in systemd units).
- [ ] `deploy/user/*.service`, `*.timer` and `*.conf` contain no personal
      account, unit instance or absolute home path.
- [ ] `.env.example` documents every variable that the code reads and contains
      no real values.

## 3b. Install smoke test

- [ ] `./install.sh --home /tmp/cf-install --units --no-enable` creates the
      tree, `logs/`, `monitor/scripts/` and rendered units.
- [ ] `./install.sh --home "/tmp/cf cleanroom ü" --units --no-enable` renders
      units that pass `systemd-analyze verify` (session, monitor, profile@) and
      sets `CAMOUFOX_HOME` to that root (`tests/test_install_paths.py`).
- [ ] The rendered `camoufox-session.service` points at the install root and
      the interpreter you passed, and `camoufox-session.service.d/50-logfile.conf`
      points at `<install>/logs/daemon.log`.
- [ ] `install.sh` copies no `secrets/`, `.env`, `*.token`, `cookies.json`,
      `storage-state*.json`, `slots.json` or database file.
- [ ] `20-headed.conf` is absent unless `--headed` was passed; no
      `camoufox-authcheck.*` unit or `40-authcheck.conf` is installed.
- [ ] Headless default matches everywhere: code fallback `1`, README,
      `.env.example`, and `install.sh` without `--headed`.
- [ ] The rendered units set `Environment=CAMOUFOX_HOME=<install root>`, so an
      install outside `~/.local/share/camoufox-mcp` works.
- [ ] `bin/camoufox-profile session status` finds the install without
      `CAMOUFOX_HOME` being set (it derives the root from its own path).

## 3c. Credential surface

- [ ] `test_no_credential_surface.py` passes: no `token`/`auth-trace`/
      `login-check` command, no token-capture hooks, no JS `probe` ops.
- [ ] `authgrab` returns presence only (no `--reveal`, no token in the result).
- [ ] No account/login layer: `multiagent/` contains only `slot.py`,
      `session_guard.py`, `site_tool.py`, `orchestrator.py` and
      `agents.example.json`; no `logins.py`, `auth_check.py`, `sites.json`.
- [ ] No storage value path: `storage-get` and `storage-state-save` are absent
      from the daemon, the MCP server and the capability sets; `storage-list`
      returns `{key, len}` only, even if a caller sends `include_values`.
- [ ] The monitor ships no login panel and reads no `logins.db`/`logins.json`
      (saved-password hosts/usernames).
- [ ] `git grep -n 'cmd_token\|auth_token\|CONTENT_HOOK\|cmd_storage_state_save'`
      is empty outside the invariant test.

## 3d. Uninstall smoke test

- [ ] On a temporary install (`./install.sh --home /tmp/cf-install --units
      --no-enable`), `./uninstall.sh --home /tmp/cf-install --no-systemctl
      --dry-run` lists the plan and changes nothing.
- [ ] The same command without `--dry-run` removes the code tree and the
      rendered units, and keeps `profiles/`, `secrets/`, `logs/`,
      `opt/connect/session/`, `snapshots/`, `artifacts/`, `recipes.db`,
      `monitor/monitor.db` and `.env`.
- [ ] `--purge` removes the whole root including profiles, cookies, secrets,
      state, recipes and logs; it does not prompt.
- [ ] `/`, `$HOME`, an ancestor of `$HOME`, a symlinked root and a foreign
      directory are refused without deleting anything.
- [ ] A second default run is a no-op (`tests/test_uninstall.py`).

## 4. Tests

- [ ] `python3 -m compileall -q opt monitor multiagent authgrab tests cf-env.py`
      passes.
- [ ] `./tests/run_all.sh` passes (it prints the number of tests).
- [ ] `tests/test_uninstall.py` covers default, `--purge`, `--dry-run`,
      idempotency and the unsafe-path refusals.
- [ ] The tests that remain are host-independent: no browser, no daemon, no
      network, no credentials, no running profile.
- [ ] `make leak` passes in CI (`.github/workflows/tests.yml`).
- [ ] `.github/workflows/live.yml` parses and its live run is green when
      dispatched manually; a skipped live test must count as a failure there.
- [ ] No test writes outside a temporary directory, and no test leaves a
      process or a socket behind.

## 5. Documentation

- [ ] `README.md` quickstart works on a fresh checkout.
- [ ] Platform claims match `docs/PLATFORMS.md`: Linux supported, Windows and
      macOS explicitly unsupported; no text promises a Windows installer or a
      PowerShell setup.
- [ ] The README upgrade/uninstall section matches `uninstall.sh` and the
      data it keeps; `make uninstall` and `UNINSTALL_ARGS` are documented.
- [ ] Architecture, security model and configuration table match the code.
- [ ] Licence section: MIT for this code, MPL-2.0 notice for Camoufox/Firefox.
- [ ] `SECURITY.md` names the reporting channel.
- [ ] Every documented env var exists in the code (and vice versa).

## 6. Publish

- [ ] One commit per release, or a clean squashed history.
- [ ] `git fsck --unreachable` reports nothing:
      `git reflog expire --expire=now --all && git gc --prune=now`.
- [ ] Commit message describes the release, not the individual sanitising
      steps.
- [ ] Tag the release (`git tag -s vX.Y.Z`) and push the tag.
- [ ] Verify the remote renders `README.md` and the CI run is green.
- [ ] Never push a profile, a database, a log or an `.env` file; if one was
      ever committed, rotate the affected credential **before** publishing.

## 7. After publishing

- [ ] Clone the remote into a fresh directory and run
      `./tests/run_all.sh` there (not just in the working copy).
- [ ] Confirm the dashboard still binds loopback by default.
- [ ] Check the issue tracker for reports of leaked values and act on them.
