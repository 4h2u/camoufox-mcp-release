"""install.sh must render systemd units for roots with spaces and UTF-8.

The installer is run for real, but into a temporary directory: ``HOME`` and
``XDG_CONFIG_HOME`` point below the temp dir and ``--no-enable`` keeps
``systemctl`` out of the picture, so no user unit is written or started.

systemd-analyze is used as the oracle where available. It parses the rendered
files exactly like PID 1 / the user manager would, which catches unquoted
spaces ("Invalid environment assignment"), broken ``Documentation=`` URIs
("Invalid URL"), unescaped ``%`` specifiers and paths that do not resolve
("... is not executable").
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"
SYSTEMD_ANALYZE = shutil.which("systemd-analyze")

UNITS = (
    "camoufox-session.service",
    "camoufox-monitor.service",
    "camoufox-profile@.service",
)

# Warnings that mean the rendered path was split, mis-quoted or not resolved.
BROKEN = (
    "Invalid environment assignment",
    "Invalid URL",
    "Failed to parse output specifier",
    "Failed to resolve",
    "path is not absolute",
    "is not executable",
    "Executable path contains special characters",
)


def c_unescape(value: str) -> str:
    """Undo the C escapes install.sh emits for command lines / assignments."""
    out: list[str] = []
    i = 0
    while i < len(value):
        char = value[i]
        if char != "\\":
            out.append(char)
            i += 1
            continue
        nxt = value[i + 1] if i + 1 < len(value) else ""
        if nxt == "x" and i + 3 < len(value):
            out.append(chr(int(value[i + 2 : i + 4], 16)))
            i += 4
        elif nxt == "t":
            out.append("\t")
            i += 2
        elif nxt == "n":
            out.append("\n")
            i += 2
        elif nxt in ("\\", '"', "'"):
            out.append(nxt)
            i += 2
        else:
            out.append(char)
            i += 1
    return "".join(out)


def percent_pass(value: str) -> str:
    """Resolve the literal ``%%`` that survives systemd's specifier pass."""
    return value.replace("%%", "%")


def env_value(value: str) -> str:
    return c_unescape(percent_pass(value))


def exec_value(value: str) -> str:
    # "$" is literal in Environment= but is doubled in command lines; the
    # runtime expansion turns "$$" back into a single "$".
    return c_unescape(percent_pass(value)).replace("$$", "$")


def raw_value(value: str) -> str:
    # WorkingDirectory= and StandardOutput=append: take the raw line: only the
    # specifier pass applies.
    return percent_pass(value)


def argv(value: str) -> list[str]:
    """Split a rendered ExecStart= value the way systemd splits words.

    install.sh emits command-line arguments C-escaped, never with quotes, so a
    literal space in the value means the word was not escaped and systemd
    would have split the path into separate arguments.
    """
    return [exec_value(word) for word in value.split()]


def lines_of(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def setting(lines: list[str], key: str) -> str:
    prefix = key + "="
    for line in lines:
        if line.startswith(prefix):
            return line[len(prefix) :]
    raise AssertionError(f"{key}= not found in rendered unit")


def environment(lines: list[str], name: str) -> str:
    prefix = "Environment="
    entry = name + "="
    for line in lines:
        if line.startswith(prefix):
            assignment = line[len(prefix) :]
            if assignment.startswith(entry):
                return assignment[len(entry) :]
    raise AssertionError(f"Environment={name}= not found in rendered unit")


class InstallPathTests(unittest.TestCase):
    def install(self, name: str, *extra: str) -> tuple[Path, Path]:
        tmp = tempfile.TemporaryDirectory(prefix="camoufox-install-")
        self.addCleanup(tmp.cleanup)
        tmpdir = Path(tmp.name)
        home = tmpdir / "home"
        config = tmpdir / "cfg"
        home.mkdir()
        config.mkdir()
        dest = tmpdir / name
        env = dict(os.environ)
        env["HOME"] = str(home)
        env["XDG_CONFIG_HOME"] = str(config)
        env.pop("CAMOUFOX_HOME", None)
        proc = subprocess.run(
            [
                str(INSTALL),
                "--home",
                str(dest),
                "--units",
                "--no-enable",
                "--python",
                sys.executable,
                *extra,
            ],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        units = config / "systemd" / "user"
        self.assertTrue(units.is_dir(), f"no units written below {units}")
        return dest, units

    def verify(self, units: Path) -> None:
        for name in UNITS:
            unit = units / name
            self.assertTrue(unit.is_file(), f"missing rendered unit {name}")
            proc = subprocess.run(
                [SYSTEMD_ANALYZE, "verify", "--man=no", str(unit)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            report = proc.stdout + proc.stderr
            for marker in BROKEN:
                self.assertNotIn(marker, report, f"{name}: {report}")
            self.assertEqual(proc.returncode, 0, f"{name}: {report}")

    def assert_no_placeholders(self, units: Path) -> None:
        for path in units.rglob("*"):
            if path.is_file():
                self.assertNotIn("@CAMOUFOX_", path.read_text(encoding="utf-8"))

    def test_space_umlaut_percent_home(self) -> None:
        dest, units = self.install("cf cleanroom ü 50%")
        self.assert_no_placeholders(units)

        session = lines_of(units / "camoufox-session.service")
        self.assertNotIn(" ", environment(session, "CAMOUFOX_HOME"))
        self.assertEqual(
            env_value(environment(session, "CAMOUFOX_HOME")), str(dest)
        )
        self.assertEqual(
            env_value(environment(session, "CAMOUFOX_SESSION_DIR")),
            str(dest / "opt" / "connect" / "session"),
        )
        self.assertEqual(
            argv(setting(session, "ExecStart")),
            [sys.executable, f"{dest}/opt/connect/camoufox-session.py"],
        )

        documentation = percent_pass(setting(session, "Documentation"))
        self.assertTrue(documentation.startswith("file://"), documentation)
        self.assertEqual(
            urllib.parse.unquote(documentation),
            f"file://{dest}/opt/connect/camoufox-session.py",
        )

        monitor = lines_of(units / "camoufox-monitor.service")
        self.assertEqual(
            raw_value(setting(monitor, "WorkingDirectory")),
            str(dest / "monitor"),
        )
        self.assertEqual(
            argv(setting(monitor, "ExecStart")),
            [
                sys.executable,
                f"{dest}/monitor/monitor.py",
                "--host",
                "127.0.0.1",
                "--port",
                "8788",
            ],
        )

        profile = lines_of(units / "camoufox-profile@.service")
        self.assertEqual(
            argv(setting(profile, "ExecStart")),
            [f"{dest}/bin/camoufox-profile", "%i", "start"],
        )
        self.assertEqual(
            argv(setting(profile, "ExecStop")),
            [f"{dest}/bin/camoufox-profile", "%i", "stop"],
        )
        self.assertNotIn(" ", environment(profile, "CAMOUFOX_HOME"))
        self.assertEqual(
            env_value(environment(profile, "CAMOUFOX_PYTHON")), sys.executable
        )

        logfile = lines_of(
            units / "camoufox-session.service.d" / "50-logfile.conf"
        )
        log_path = str(dest / "logs" / "daemon.log")
        self.assertEqual(
            raw_value(setting(logfile, "StandardOutput")),
            f"append:{log_path}",
        )
        self.assertEqual(
            raw_value(setting(logfile, "StandardError")),
            f"append:{log_path}",
        )

        # Headless is the default: no 20-headed.conf, and the kill-mode
        # drop-in carries no path.
        dropins = units / "camoufox-session.service.d"
        self.assertFalse((dropins / "20-headed.conf").exists())
        self.assertEqual(
            lines_of(dropins / "30-killmode.conf"),
            [
                "# SIGTERM nur an den Daemon, damit er Kontexte/Tabs noch sichern kann.",
                '# Mit der Default-KillMode=control-group stirbt der Browser gleichzeitig und',
                '# storage_state() scheitert ("Target ... has been closed").',
                "[Service]",
                "KillMode=mixed",
            ],
        )

    def test_default_path_rendering_unchanged(self) -> None:
        dest, units = self.install("plain-install")
        session = lines_of(units / "camoufox-session.service")
        self.assertEqual(
            environment(session, "CAMOUFOX_HOME"), str(dest)
        )
        self.assertEqual(
            setting(session, "ExecStart"),
            f"{sys.executable} {dest}/opt/connect/camoufox-session.py",
        )
        self.assertEqual(
            setting(session, "Documentation"),
            f"file://{dest}/opt/connect/camoufox-session.py",
        )
        self.assertNotIn("\\x", "\n".join(session))
        logfile = lines_of(
            units / "camoufox-session.service.d" / "50-logfile.conf"
        )
        self.assertEqual(
            setting(logfile, "StandardOutput"),
            f"append:{dest}/logs/daemon.log",
        )

    def test_headed_dropin_has_no_path(self) -> None:
        _dest, units = self.install("plain-install", "--headed")
        dropin = units / "camoufox-session.service.d" / "20-headed.conf"
        self.assertTrue(dropin.is_file())
        self.assertEqual(
            lines_of(dropin), ["[Service]", "Environment=CAMOUFOX_HEADLESS=0"]
        )
        self.assert_no_placeholders(units)

    def test_rendered_units_pass_systemd_analyze(self) -> None:
        if SYSTEMD_ANALYZE is None:
            self.skipTest("systemd-analyze is not installed")
        _dest, units = self.install("cf cleanroom ü 50%")
        self.verify(units)


if __name__ == "__main__":
    unittest.main()
