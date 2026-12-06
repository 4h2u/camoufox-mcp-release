"""uninstall.sh: default keeps data, --purge removes it, unsafe roots refused.

Each test installs the real tree into a temporary directory with
``HOME``/``XDG_CONFIG_HOME`` below the temp dir and ``--no-enable``, so no
user unit is started or overwritten. ``--no-systemctl`` keeps ``systemctl``
out of the test entirely; the unit files are still removed.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"
UNINSTALL = ROOT / "uninstall.sh"

# Code that the installer copied and a default uninstall must remove.
CODE = (
    "opt/connect/camoufox-mcp.py",
    "bin/camoufox-profile",
    "monitor/monitor.py",
    "multiagent/slot.py",
    "README.md",
    "pyproject.toml",
    "install.sh",
    "uninstall.sh",
    ".env.example",
)

# User data a default uninstall must keep. Values are placeholders, not
# credentials; the files only need to survive.
DATA = {
    "profiles/alpha/profile/cookies.sqlite": b"cookie-placeholder",
    "secrets/session.token": b"presence-only",
    "logs/daemon.log": b"log line\n",
    "opt/connect/session/profile/cookies.sqlite": b"cookie-placeholder",
    "snapshots/page.png": b"png",
    "artifacts/out.txt": b"artifact\n",
    "recipes.db": b"sqlite",
    "monitor/monitor.db": b"sqlite",
    "multiagent/agents.json": b"{}",
    "slots.json": b"{}",
    ".env": b"PLACEHOLDER=1\n",
}


class UninstallTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="camoufox-uninstall-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.config = self.tmp / "cfg"
        self.home.mkdir()
        self.config.mkdir()
        self.dest = self.tmp / "cf cleanroom ü 50%"
        self.env = dict(os.environ)
        self.env.update(
            HOME=str(self.home),
            XDG_CONFIG_HOME=str(self.config),
        )
        self.env.pop("CAMOUFOX_HOME", None)
        # No user bus: --no-systemctl is passed below, but do not let a stray
        # systemctl reach the real session either.
        self.env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        self.env.pop("XDG_RUNTIME_DIR", None)

    def install(self) -> None:
        proc = subprocess.run(
            [
                str(INSTALL),
                "--home",
                str(self.dest),
                "--units",
                "--no-enable",
                "--python",
                sys.executable,
            ],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def seed_data(self) -> None:
        for name, body in DATA.items():
            path = self.dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)

    def uninstall(self, *args: str, script: Path = UNINSTALL):
        return subprocess.run(
            [
                str(script),
                "--home",
                str(self.dest),
                "--no-systemctl",
                *args,
            ],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def units(self) -> Path:
        return self.config / "systemd" / "user"

    def assert_units_gone(self) -> None:
        units = self.units()
        leftovers = list(units.glob("camoufox-*")) if units.is_dir() else []
        self.assertEqual(leftovers, [], f"units left behind: {leftovers}")

    def assert_data_present(self) -> None:
        for name, body in DATA.items():
            path = self.dest / name
            self.assertTrue(path.is_file(), f"missing kept data {name}")
            self.assertEqual(path.read_bytes(), body, f"changed kept data {name}")

    def assert_code_gone(self) -> None:
        for name in CODE:
            self.assertFalse((self.dest / name).exists(), f"code left behind: {name}")

    def test_default_keeps_data_and_removes_tree_and_units(self) -> None:
        self.install()
        self.seed_data()

        # Run the installed copy, not the checkout: the script deletes the
        # directory that holds itself and must still finish cleanly.
        proc = self.uninstall(script=self.dest / "uninstall.sh")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("kept", proc.stdout)
        self.assert_code_gone()
        self.assert_data_present()
        self.assert_units_gone()
        self.assertTrue(self.dest.is_dir(), "default uninstall removed the data root")

    def test_second_default_run_is_idempotent(self) -> None:
        self.install()
        self.seed_data()
        first = self.uninstall()
        self.assertEqual(first.returncode, 0, first.stderr or first.stdout)
        second = self.uninstall()
        self.assertEqual(second.returncode, 0, second.stderr or second.stdout)
        self.assert_data_present()
        self.assert_units_gone()

    def test_purge_removes_root_and_data(self) -> None:
        self.install()
        self.seed_data()
        proc = self.uninstall("--purge")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertFalse(self.dest.exists(), "--purge left the install root")
        self.assert_units_gone()

    def test_dry_run_changes_nothing(self) -> None:
        self.install()
        self.seed_data()
        before = sorted(
            path.relative_to(self.dest)
            for path in self.dest.rglob("*")
            if path.is_file()
        )
        units_before = sorted(self.units().rglob("*"))

        proc = self.uninstall("--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("would remove", proc.stdout)
        self.assertIn("nothing changed", proc.stdout)

        # A purge dry-run must not delete data either.
        purge = self.uninstall("--dry-run", "--purge")
        self.assertEqual(purge.returncode, 0, purge.stderr or purge.stdout)

        after = sorted(
            path.relative_to(self.dest)
            for path in self.dest.rglob("*")
            if path.is_file()
        )
        self.assertEqual(before, after)
        self.assertEqual(units_before, sorted(self.units().rglob("*")))
        self.assert_data_present()

    def test_refuses_unsafe_paths(self) -> None:
        self.install()

        def refused(home: Path, *args: str) -> None:
            proc = subprocess.run(
                [str(UNINSTALL), "--home", str(home), "--no-systemctl", *args],
                cwd=str(ROOT),
                env=self.env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(proc.returncode, 0, f"{home} was not refused")
            self.assertIn("refusing", proc.stderr, proc.stderr)

        # The filesystem root, $HOME itself, and a parent of $HOME.
        refused(Path("/"))
        refused(self.home)
        refused(self.tmp)

        # A symlinked install root is refused instead of followed.
        link = self.tmp / "install-link"
        link.symlink_to(self.dest, target_is_directory=True)
        refused(link)

        # A directory that is neither an install nor an uninstalled root.
        foreign = self.tmp / "foreign"
        foreign.mkdir()
        (foreign / "notes.txt").write_text("keep me\n", encoding="utf-8")
        refused(foreign)
        self.assertTrue((foreign / "notes.txt").is_file())

        # A known filename alone is not proof of an install: a plain project
        # with a README must not be peeled apart entry by entry.
        fake = self.tmp / "fake-tree"
        fake.mkdir()
        (fake / "README.md").write_text("not ours\n", encoding="utf-8")
        refused(fake)
        self.assertTrue((fake / "README.md").is_file())
        self.assertTrue((self.dest / "opt/connect/camoufox-mcp.py").is_file())


if __name__ == "__main__":
    unittest.main()
