"""Upgrading a populated install with ``install.sh --force``.

Existing tests cover unit rendering and a fresh install/uninstall.  This file
covers the upgrade gap: an install that already holds profiles, secrets, logs
and a ``.env`` is overwritten in place, the user data survives, a second run is
byte-for-byte idempotent, and the installer never copies credentials from a
checkout.  The uninstall cases start from an upgraded tree, so the default
(code out, data in) and ``--purge`` (root gone) behavior is checked on exactly
that state.

The upgrade cases install a *different* source tree with a new build marker
and one file removed, so a ``--force`` run must replace code, keep user data
and prune the file the old release left behind (the tar-orphan case).

Everything runs below a temporary ``HOME``/``XDG_CONFIG_HOME`` with
``--no-enable`` and ``--no-systemctl``; no real unit is written or started.
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"
UNINSTALL = ROOT / "uninstall.sh"

USER_DATA = {
    "profiles/alpha/profile/cookies.sqlite": b"profile-placeholder\n",
    "secrets/session.token": b"secret-placeholder\n",
    "logs/daemon.log": b"log line\n",
    ".env": b"PLACEHOLDER=1\n",
}

CODE = (
    "opt/connect/camoufox-mcp.py",
    "opt/connect/camoufox-session.py",
    "bin/camoufox-profile",
    "README.md",
    "pyproject.toml",
    "install.sh",
    "uninstall.sh",
)

BUILD_MARKER = "opt/connect/BUILD_MARKER.txt"
OBSOLETE = "opt/connect/obsolete_module.py"
MANIFEST = ".install-manifest"

# Build the marker at runtime: this test file is itself copied by the
# installer, so the literal contiguous marker must not appear in the tree.
SECRET_MARKER = b"p0-" + b"secret-" + b"marker"
CHECKOUT_SECRETS = {
    "secrets/session.token": SECRET_MARKER,
    "profiles/agent/profile/cookies.sqlite": SECRET_MARKER,
    "logs/daemon.log": SECRET_MARKER,
    ".env": SECRET_MARKER,
    ".env.production": SECRET_MARKER,
    "cookies.json": SECRET_MARKER,
    "storage-state.json": SECRET_MARKER,
    "deploy/user/private.pem": SECRET_MARKER,
    "session/session.sock": SECRET_MARKER,
}


class InstallUpgradeTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="camoufox-upgrade-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.config = self.tmp / "config"
        self.home.mkdir()
        self.config.mkdir()
        self.dest = self.tmp / "cf ü 50%" / "install"
        self.env = dict(os.environ)
        self.env.update(HOME=str(self.home), XDG_CONFIG_HOME=str(self.config))
        self.env.pop("CAMOUFOX_HOME", None)
        self.env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        self.env.pop("XDG_RUNTIME_DIR", None)

    # -- helpers -----------------------------------------------------------

    def run_install(
        self,
        *,
        source: Path = ROOT,
        dest: Path | None = None,
        extra: tuple[str, ...] = (),
    ) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [
                str(source / "install.sh"),
                "--home",
                str(dest or self.dest),
                "--no-enable",
                "--python",
                sys.executable,
                *extra,
            ],
            cwd=str(source),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=240,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        return proc

    def seed(self, dest: Path | None = None) -> None:
        target = dest or self.dest
        for name, body in USER_DATA.items():
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)

    def assert_user_data(self, dest: Path | None = None) -> None:
        target = dest or self.dest
        for name, body in USER_DATA.items():
            path = target / name
            self.assertTrue(path.is_file(), f"missing user data {name}")
            self.assertEqual(path.read_bytes(), body, f"changed user data {name}")

    @staticmethod
    def snapshot(root: Path) -> dict[str, str]:
        return {
            str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    def uninstall(self, dest: Path | None = None, *args: str) -> subprocess.CompletedProcess[str]:
        target = dest or self.dest
        return subprocess.run(
            [str(target / "uninstall.sh"), "--home", str(target),
             "--no-systemctl", *args],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def checkout_copy(
        self,
        marker: str,
        *,
        obsolete: bool = False,
        secrets: bool = True,
    ) -> Path:
        source = self.tmp / f"checkout {marker}"
        shutil.copytree(
            ROOT,
            source,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
            symlinks=True,
        )
        (source / BUILD_MARKER).write_text(f"{marker}\n", encoding="utf-8")
        if obsolete:
            (source / OBSOLETE).write_text("obsolete release file\n", encoding="utf-8")
        if secrets:
            for name, body in CHECKOUT_SECRETS.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
        return source

    # -- tests -------------------------------------------------------------

    def test_force_upgrade_keeps_user_data_and_second_run_is_idempotent(self) -> None:
        old = self.checkout_copy("release-old", obsolete=True, secrets=False)
        new = self.checkout_copy("release-new", secrets=False)
        self.run_install(source=old)
        self.seed()

        first = self.run_install(source=new, extra=("--force", "--units"))
        self.assertIn("copying", first.stdout)
        self.assertEqual(
            (self.dest / BUILD_MARKER).read_text(encoding="utf-8"),
            "release-new\n",
        )
        self.assert_user_data()
        self.assertFalse(
            (self.dest / OBSOLETE).exists(),
            "the old release file survived the upgrade (tar orphan)",
        )
        self.assertTrue((self.dest / MANIFEST).is_file())

        before = self.snapshot(self.dest)
        self.run_install(source=new, extra=("--force",))
        after = self.snapshot(self.dest)
        self.assert_user_data()
        self.assertEqual(
            before,
            after,
            "the second --force run changed installed content",
        )

    def test_installer_does_not_copy_checkout_secrets(self) -> None:
        source = self.checkout_copy("secrets")
        dest = self.tmp / "clean-install"
        self.run_install(source=source, dest=dest)

        for name in CHECKOUT_SECRETS:
            self.assertFalse(
                (dest / name).exists(),
                f"installer copied checkout secret {name}",
            )
        self.assertTrue(
            (dest / ".env.example").is_file(),
            "the non-secret .env.example template must still be installed",
        )
        self.assertTrue((dest / "opt/connect/camoufox-mcp.py").is_file())
        manifest = set((dest / MANIFEST).read_text(encoding="utf-8").splitlines())
        for name in CHECKOUT_SECRETS:
            self.assertNotIn(name, manifest, f"manifest records secret {name}")

        for path in dest.rglob("*"):
            if path.is_file():
                self.assertNotIn(
                    SECRET_MARKER,
                    path.read_bytes(),
                    f"checkout secret content reached {path.relative_to(dest)}",
                )

    def test_default_uninstall_after_upgrade_keeps_data(self) -> None:
        self.run_install()
        self.seed()
        self.run_install(extra=("--force",))

        proc = self.uninstall()
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("kept", proc.stdout)
        for name in CODE:
            self.assertFalse((self.dest / name).exists(), f"code left behind: {name}")
        self.assertFalse((self.dest / MANIFEST).exists(), "manifest left behind")
        self.assert_user_data()
        self.assertTrue(self.dest.is_dir())

    def test_purge_after_upgrade_removes_root_and_data(self) -> None:
        self.run_install()
        self.seed()
        self.run_install(extra=("--force",))

        proc = self.uninstall(self.dest, "--purge")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertFalse(self.dest.exists(), "--purge left the upgraded root")


if __name__ == "__main__":
    unittest.main()
