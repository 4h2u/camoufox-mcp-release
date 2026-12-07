"""Platform contract: Linux-only, Python >= 3.11, no Windows installer/service.

This is a documentation-and-tree invariant, not a runtime test.  It keeps the
README, ``docs/PLATFORMS.md``, ``pyproject.toml``, the tested Python pins and
the shipped service files from drifting apart, and it fails if a PowerShell or
batch installer or a Windows service wrapper appears in the release.
"""

import importlib.util
import os
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = ROOT / "docs" / "PLATFORMS.md"
README = ROOT / "README.md"
PYPROJECT = ROOT / "pyproject.toml"
VERSION_PINS = ROOT / "opt" / "connect" / "version_pins.py"
TESTS_WORKFLOW = ROOT / ".github" / "workflows" / "tests.yml"


def load_version_pins() -> Any:
    spec = importlib.util.spec_from_file_location("version_pins_contract", VERSION_PINS)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {VERSION_PINS}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def tree_files() -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [name for name in dirnames if name not in {".git", "__pycache__"}]
        files.extend(
            Path(dirpath) / name for name in filenames if name != ".git"
        )
    return files


def tree_dirs() -> list[Path]:
    dirs: list[Path] = []
    for dirpath, dirnames, _filenames in os.walk(ROOT):
        dirnames[:] = [name for name in dirnames if name not in {".git", "__pycache__"}]
        dirs.extend(Path(dirpath) / name for name in dirnames)
    return dirs


class PlatformArtifactTests(unittest.TestCase):
    def test_no_windows_installer_or_service_artifacts(self) -> None:
        forbidden_suffixes = {".ps1", ".bat", ".cmd", ".msi", ".exe"}
        hits = [
            path
            for path in tree_files()
            if path.suffix.lower() in forbidden_suffixes
        ]
        self.assertEqual(hits, [], f"Windows artifacts in the release: {hits}")

        names = {path.name.lower() for path in tree_files()}
        for name in ("install.ps1", "install.bat", "install.cmd", "nssm.exe"):
            self.assertNotIn(name, names)

        windows_dirs = [
            path for path in tree_dirs() if "windows" in path.name.lower()
        ]
        self.assertEqual(windows_dirs, [], f"Windows-only directories: {windows_dirs}")

    def test_shipped_services_are_systemd_units(self) -> None:
        units = sorted((ROOT / "deploy" / "user").glob("*.service"))
        self.assertTrue(units, "no systemd user units found")
        for unit in units:
            text = unit.read_text(encoding="utf-8")
            self.assertIn("[Unit]", text, unit.name)
            self.assertIn("ExecStart=", text, unit.name)

        self.assertTrue((ROOT / "install.sh").is_file())
        self.assertTrue((ROOT / "uninstall.sh").is_file())
        self.assertEqual(
            (ROOT / "install.sh").read_text(encoding="utf-8").splitlines()[0],
            "#!/usr/bin/env bash",
        )

    def test_docs_state_windows_and_macos_unsupported(self) -> None:
        text = PLATFORMS.read_text(encoding="utf-8")
        rows = {
            line.split("|")[1].strip(): line
            for line in text.splitlines()
            if line.startswith("|") and line.count("|") >= 3
        }
        self.assertIn("Linux", rows)
        self.assertRegex(rows["Linux"], r"Supported and tested")
        self.assertIn("Windows", rows)
        self.assertRegex(rows["Windows"], r"(?i)not supported")
        self.assertIn("macOS", rows)
        self.assertRegex(rows["macOS"], r"(?i)not supported")

        lower = text.lower()
        self.assertIn("windows is **not supported and not tested**", lower)
        self.assertIn("no `install.ps1`", lower)
        self.assertIn("no `install.bat`", lower)
        self.assertIn("no windows service", lower)

    def test_linux_and_python_requirements_are_consistent(self) -> None:
        project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
        requires_python = project["requires-python"]
        self.assertEqual(requires_python, ">=3.11")
        self.assertIn(
            "Operating System :: POSIX :: Linux", project.get("classifiers", [])
        )
        self.assertFalse(
            any("Windows" in item for item in project.get("classifiers", []))
        )

        pins = load_version_pins()
        self.assertEqual(pins.MIN_PYTHON, (3, 11))
        self.assertEqual(pins.PINS["python"], requires_python)

        platforms = PLATFORMS.read_text(encoding="utf-8")
        readme = README.read_text(encoding="utf-8")
        self.assertIn("Python >= 3.11", platforms)
        self.assertIn("Python 3.11+", readme)
        self.assertIn("Windows and macOS are **not supported**", readme)

        # The documented test matrix is the CI matrix: Linux runners only.
        workflow = TESTS_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-latest", workflow)
        self.assertNotRegex(workflow.lower(), r"runs-on:\s*windows")
        for version in ("3.11", "3.12", "3.13"):
            self.assertIsNotNone(
                re.search(rf'"{re.escape(version)}"', workflow),
                f"CI does not test Python {version}",
            )


if __name__ == "__main__":
    unittest.main()
