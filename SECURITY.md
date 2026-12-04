# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for a security problem.

Use GitHub's private vulnerability reporting on this repository
("Security" → "Report a vulnerability") or open a minimal issue that asks for a
private channel — never paste the exploit or a leaked value into a public
issue. Include:

- affected file/component and version (commit hash),
- a minimal reproduction (the daemon command or MCP tool call),
- impact: what an attacker gains (file read outside the jail, request to a
  blocked origin, credential in a log, …).

You will get an acknowledgement, a severity estimate, and a fix or a documented
mitigation. Please give us a reasonable window before publishing.

## Scope

In scope:

- the daemon (`opt/connect/camoufox-session.py`) and the MCP server
  (`opt/connect/camoufox-mcp.py`),
- path jail, origin policy, network policy, redaction, untrusted-content
  fencing, artifact handling,
- the monitor HTTP API (`monitor/monitor.py`),
- the session guard (`multiagent/session_guard.py`) and slot tokens,
- the systemd units in `deploy/user/`.

Out of scope:

- Camoufox or Firefox itself (report upstream),
- a machine where the attacker already controls the user account: the same
  user can read the socket, the profile and the guard database by design,
- consequences of deliberately exposing the loopback dashboard or the UNIX
  socket to a network,
- accounts banned for automating a platform against its terms. The guard
  reduces that risk; it does not remove it.

## Hardening notes

- The socket and the dashboard are local-only. Do not bind the monitor to a
  public interface and do not forward the socket.
- Profiles hold real cookies. Treat `profiles/`, `opt/connect/session/`,
  `snapshots/`, `secrets/` and `*.db` as sensitive; they are git-ignored.
- A `user`-kind account must never send write requests with its own token.
  The monitor blocks the known pattern (`monitor.user_write_risk`) and the
  guard refuses token/post automation for user accounts. Do not work around it.
- Rotate anything that ever appeared in a log, an issue, or a commit.

## Supported versions

This repository ships a single rolling branch. Fixes land on `main`; there are
no backports to older snapshots.
