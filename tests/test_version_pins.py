"""Pin/doctor reporting and the launch-hardening claims.

No browser and no Playwright import: versions are injected.
"""
import importlib.util
import inspect
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PINS_MODULE = ROOT / "opt" / "connect" / "version_pins.py"
SESSION = ROOT / "opt" / "connect" / "camoufox-session.py"


def load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PINS: Any = load(PINS_MODULE, "version_pins_under_test")
MOD: Any = load(SESSION, "camoufox_session_pins")


class PinFormatTests(unittest.TestCase):
    def test_pin_strings_are_well_formed(self) -> None:
        self.assertEqual(PINS.PINS["python"], ">=3.11")
        self.assertEqual(PINS.PINS["playwright"], "<1.63")
        self.assertRegex(PINS.CAMOUFOX_BROWSER_PIN, r"^\d+\.\d+(\.\d+)?(-beta\.\d+)?$")
        self.assertRegex(PINS.CAMOUFOX_DRIVER_PIN, r"^\d+\.\d+(\.\d+)?(b\d+)?$")

    def test_python_floor(self) -> None:
        self.assertTrue(PINS.python_ok((3, 11)))
        self.assertTrue(PINS.python_ok((3, 14)))
        self.assertFalse(PINS.python_ok((3, 10)))

    def test_playwright_upper_bound(self) -> None:
        self.assertTrue(PINS.playwright_ok("1.62.0"))
        self.assertFalse(PINS.playwright_ok("1.63.0"))
        self.assertFalse(PINS.playwright_ok("2.0"))
        self.assertIsNone(PINS.playwright_ok(None))
        self.assertIsNone(PINS.playwright_ok("not-a-version"))

    def test_driver_and_browser_status(self) -> None:
        self.assertEqual(PINS.driver_pin_status(PINS.CAMOUFOX_DRIVER_PIN), "ok")
        self.assertEqual(PINS.driver_pin_status("0.5.9"), "mismatch")
        self.assertEqual(PINS.driver_pin_status(None), "unknown")
        self.assertEqual(PINS.browser_pin_status(PINS.CAMOUFOX_BROWSER_PIN), "ok")
        # Plain Firefox version without the prerelease build is not proof.
        self.assertEqual(PINS.browser_pin_status("159.0"), "unknown")
        self.assertEqual(PINS.browser_pin_status("159.0-beta.45"), "mismatch")
        self.assertEqual(PINS.browser_pin_status("160.0"), "unknown")
        self.assertEqual(PINS.browser_pin_status(None), "unknown")

    def test_report_has_required_sections(self) -> None:
        report = PINS.pin_report()
        for key in ("required", "python", "playwright", "camoufox_driver",
                    "camoufox_browser"):
            self.assertIn(key, report)
        self.assertEqual(report["required"]["python"], ">=3.11")
        self.assertIn(report["python"]["ok"], (True, False))

    def test_driver_mismatch_is_visible(self) -> None:
        original = PINS._package_version
        PINS.pin_report.cache_clear()
        try:
            PINS._package_version = lambda name: (
                "0.5.9" if name == "camoufox" else "1.62.0")
            report = PINS.doctor(browser_version=PINS.CAMOUFOX_BROWSER_PIN)
        finally:
            PINS._package_version = original
            PINS.pin_report.cache_clear()
        self.assertEqual(report["camoufox_driver"]["ok"], "mismatch")
        self.assertIn("camoufox-driver", report["drift"])
        self.assertFalse(report["ok"])

    def test_unknown_browser_build_is_a_doctor_warning(self) -> None:
        report = PINS.doctor(browser_version="159.0")
        self.assertEqual(report["camoufox_browser"]["ok"], "unknown")
        self.assertIn("camoufox-browser", report["drift"])
        self.assertFalse(report["ok"])

    def test_unknown_playwright_is_a_doctor_warning(self) -> None:
        original = PINS._package_version
        PINS.pin_report.cache_clear()
        try:
            PINS._package_version = lambda _name: None
            report = PINS.doctor(browser_version=PINS.CAMOUFOX_BROWSER_PIN)
        finally:
            PINS._package_version = original
            PINS.pin_report.cache_clear()
        self.assertIn("playwright", report["drift"])
        self.assertFalse(report["ok"])


class LaunchTests(unittest.TestCase):
    def test_launch_disables_upstream_telemetry(self) -> None:
        source = inspect.getsource(MOD.launch)
        self.assertIn("telemetry=False", source)

    def test_geoip_looks_at_the_camoucore_cache(self) -> None:
        source = inspect.getsource(MOD._geoip_mmdb_paths)
        self.assertIn("camoucore.geolocation", source)
        self.assertIn("camoucore", source)

    def test_pyproject_requires_python_311(self) -> None:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertEqual(data["project"]["requires-python"], ">=3.11")
        self.assertIn("camoufox", data["project"]["optional-dependencies"])

    def test_ci_matrix_matches_the_floor(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text()
        self.assertIn('"3.11"', workflow)
        self.assertNotIn('"3.10"', workflow)

    def test_readme_does_not_claim_more_than_the_code_does(self) -> None:
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Python 3.11+", readme)
        self.assertIn("telemetry=False", readme)
        self.assertIn("Egress gate", readme)

    def test_daemon_refuses_an_unsupported_python(self) -> None:
        source = inspect.getsource(MOD.main)
        self.assertIn("requires Python >=3.11", source)
        self.assertIn("SystemExit", source)


class DaemonHealthTests(unittest.TestCase):
    def test_profile_browser_version_reads_compatibility_ini(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory)
            (profile / "compatibility.ini").write_text(
                "[Compatibility]\nLastVersion=159.0.1-beta.44_20261204\n")
            original = MOD.PROFILE
            try:
                MOD.PROFILE = profile
                self.assertEqual(MOD.profile_browser_version(), "159.0.1-beta.44")
            finally:
                MOD.PROFILE = original

    def test_health_reports_pins_and_the_running_browser(self) -> None:
        session = MOD.Session()
        session.ready = True
        session.context = SimpleNamespace(
            browser=SimpleNamespace(version=PINS.CAMOUFOX_BROWSER_PIN),
            pages=[],
        )
        report = MOD.health(session)
        self.assertIn("pins", report)
        self.assertEqual(report["doctor"]["camoufox_browser"]["current"],
                         PINS.CAMOUFOX_BROWSER_PIN)
        self.assertEqual(report["doctor"]["camoufox_browser"]["ok"], "ok")
        self.assertIn("required", report["pins"])
        self.assertIn("max_contexts", report)
        self.assertIn("context_idle_s", report)
        self.assertIn("egress_limits", report)

    def test_probe_doctor_alias_returns_health(self) -> None:
        session = MOD.Session()
        session.ready = True
        session.context = SimpleNamespace(
            browser=SimpleNamespace(version=PINS.CAMOUFOX_BROWSER_PIN),
            pages=[],
        )
        report = MOD.probe(session, {"cmd": "probe", "op": "doctor"})
        self.assertTrue(report.get("ok"), report)
        self.assertIn("doctor", report)


if __name__ == "__main__":
    unittest.main()
