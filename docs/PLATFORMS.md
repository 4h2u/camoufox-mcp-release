# Platforms

Linux is the supported platform. The daemon and the MCP server talk over a
UNIX domain socket, the state stores rely on POSIX permissions and `fcntl`
locks, and the installer and optional service units are Linux/systemd
specific.

| Platform | Status | Notes |
| --- | --- | --- |
| Linux | **Supported and tested** | Development on EndeavourOS/Arch, unit CI on Ubuntu (`ubuntu-latest`). systemd user units are included but optional. Python >= 3.11. |
| Windows | **Not supported** | No PowerShell installer, no Windows service; see [Windows](#windows). WSL2 counts as Linux, with the Linux limitations below. |
| macOS | **Not supported, untested** | The Python code would start on a POSIX system, but there is no tested install path, no service integration and no verified browser pin. |

## Linux

Requirements:

- Python >= 3.11 in the interpreter that launches the browser
  (`CAMOUFOX_PYTHON`). Older interpreters are refused at startup.
- A Camoufox build at `CAMOUFOX_BIN` (default
  `<CAMOUFOX_HOME>/browser/camoufox`), plus the `camoufox` launcher package
  (`pip install 'camoufox==0.5.10b2'`, then `python -m camoufox fetch`).
- A display is only needed for a visible browser (`CAMOUFOX_HEADLESS=0` and
  `DISPLAY`/`WAYLAND_DISPLAY`). The default is headless.

systemd is optional: `./install.sh --units` installs the user units, plain
`./install.sh` does not, and the daemon also runs in the foreground.

## Windows

Windows is **not supported and not tested**. This is a code fact, not a
missing CI job:

- the control channel is a UNIX domain socket (`socket.AF_UNIX`), and the
  state stores take `fcntl` locks and POSIX `0600`/`0700` permissions;
- the installers, `bin/camoufox-profile` and the launch helpers are Bash
  scripts, and the shipped service units are systemd user units;
- the documented browser/launcher pins were verified on Linux only.

There is deliberately no `install.ps1`, no `install.bat`, and no Windows
service wrapper. Do not follow a PowerShell translation of the README: the
result would not be a supported configuration.

WSL2 is the only workable path on a Windows host. Treat it as a Linux
installation: install inside the distribution, run the daemon and browser
there, and connect MCP clients to that socket. WSL has no systemd user session
by default; use the foreground daemon or enable systemd in WSL, and expect the
usual headless/display limitations.

## Test matrix

| Suite | Where | Trigger |
| --- | --- | --- |
| Unit (`tests/run_all.sh`) | GitHub-hosted Ubuntu, Python 3.11, 3.12, 3.13 | every push/PR, plus manual (`tests.yml`) |
| MCP/Daemon wire (`tests/test_mcp_stdio_roundtrip.py`, `tests/test_tool_cmd_matrix.py`, `tests/test_daemon_wire.py`) | host-independent, real MCP subprocess plus a fake `AF_UNIX` daemon | every push/PR (`tests.yml`) |
| Install upgrade and platform contract (`tests/test_install_upgrade.py`, `tests/test_platforms_contract.py`) | host-independent, temporary `HOME` | every push/PR (`tests.yml`) |
| Live browser (`tests/test_init_script.py`, `CAMOUFOX_INIT_LIVE=1`; `tests/test_last_tab.py`, `CAMOUFOX_LAST_TAB_LIVE=1`) | GitHub-hosted Ubuntu, Python 3.11, 3.12, 3.13 via `live.yml`, or the self-hosted labels `[self-hosted, linux, camoufox]` | manual dispatch or weekly schedule, never on push |
| Auction live smoke (`tests/live/test_auction_smoke.py`, `CAMOUFOX_AUCTION_LIVE=1`) | the operator's Linux machine only, against a loopback app (default `http://127.0.0.1:8766`) | manual only, never in `run_all.sh` or `live.yml` |
| Real profiles and logins | the operator's Linux machine only | not in CI |

The unit suite is host-independent (no browser, daemon, network or
credentials). The live classes are the opt-in browser tests in `tests/`: each
starts a throwaway daemon in `/tmp` on its own Marionette/BiDi ports
(`2833`/`9227` for the init script, `2834`/`9228` for the last tab), so they
must not run on a machine where those ports are in use.

The auction smoke test is the third opt-in class. It picks free loopback ports
(never the main daemon's `2828`/`9222`) and starts its own daemon with a
temporary `CAMOUFOX_SESSION_DIR`/`CAMOUFOX_HOME`, enables private egress only
for the loopback app, and is read-only. Without `CAMOUFOX_AUCTION_LIVE=1` the
class skips; with the opt-in, a dead app, a missing browser or a daemon that
cannot start fails the run. `CAMOUFOX_AUCTION_URL` (default
`http://127.0.0.1:8766`) and `CAMOUFOX_AUCTION_TITLE` (default
`Handwerksgilde`) select the app and expected title. It is not part of
`live.yml` because CI has no auction market to test against.

`live.yml` verifies that the fetched browser reports the pinned build
(`159.0-beta.43`) and fails on a mismatch. It also fails when a live test
reports a skip, so a run cannot look green without having started the browser.
A self-hosted run must provide the Firefox system libraries itself; the
workflow skips the apt step.
