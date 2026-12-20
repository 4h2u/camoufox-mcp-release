# Contributing

Thanks for looking. This is a small, opinionated tool for driving one local
Camoufox browser from an MCP client; the bar is "does it stay boring and
local?".

## Development setup

```bash
git clone https://github.com/4h2u/camoufox-mcp-release camoufox-mcp
cd camoufox-mcp
python3 -m compileall -q opt monitor multiagent authgrab tests cf-env.py
./tests/run_all.sh
```

No dependencies beyond the Python standard library are needed for the tests.
The daemon needs the `camoufox` package and a browser build at runtime.

## Ground rules

- **One writer per profile.** Never start a second daemon on the same session
  directory; the socket is the lock.
- **No secrets in the tree.** No cookies, tokens, `.env` values, profile
  contents, `*.db`, logs or screenshots of logged-in pages. They are
  git-ignored; keep it that way.
- **No personal paths.** Do not hardcode `$HOME`. Use `CAMOUFOX_HOME`,
  `CF_SOCK`, `Path.home()` or `%h` in systemd units.
- **Tests stay host-independent.** If a test needs a browser, a network or a
  login, it does not belong in `tests/`. The one exception is the opt-in
  `LiveInitScriptTests` class in `tests/test_init_script.py`: it is skipped
  unless `CAMOUFOX_INIT_LIVE=1` and a browser binary are present, and it runs
  from `.github/workflows/live.yml`, never from `tests/run_all.sh`.
- **Redaction is a boundary.** Anything that leaves the daemon (MCP reply, log
  line, event) goes through `redaction.py` / `untrusted.py` first.
- **Guard semantics are load-bearing.** A `user` account gets no
  token/post automation; a 401 becomes `auth_failed` and a human logs in.

## Pull requests

1. Keep the diff focused; one behaviour per PR.
2. Add or adjust a unit test in `tests/` for logic changes.
3. Run `make test`. Everything must pass.
4. Describe the failure mode you are fixing, not just the code change.

## Style

- Python 3.11+, standard library where possible, `from __future__ import
  annotations` in new modules.
- Comments explain *why* (the failure they prevent), not *what*.
- German comments are fine in files that already use them; new user-facing
  documentation is English.

## Commit messages

Short imperative subject, then a body explaining the reason. Example:

```
daemon: refuse a second writer on the same session dir

A stale pid file looked alive after a crash, so two daemons raced on
one profile. Liveness now comes from a socket probe.
```

## License

By contributing you agree that your contribution is licensed under
**GPL-2.0-only** (see [LICENSE](LICENSE)). You retain copyright in your
contribution; no copyright assignment is required. Do not contribute code
that cannot be licensed under these terms.
