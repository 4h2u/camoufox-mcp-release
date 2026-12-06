"""Tests for the bounded output budget and artifact writer.

The module is loaded by path, like the other host-independent tests.  Every
test uses a temporary ``CAMOUFOX_HOME`` so no artifact reaches the real home
directory.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "opt" / "connect" / "output_budget.py"

HEADER_RE = re.compile(r"total=(\d+) returned=(\d+) truncated=(true|false)")
ARTIFACT_RE = re.compile(r"^artifact: (.+) \(0600\)$", re.MULTILINE)


def load_budget() -> Any:
    spec = importlib.util.spec_from_file_location("camoufox_output_budget", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {MODULE_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MOD: Any = load_budget()


def payload(*texts: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text} for text in texts]}


def parse_header(text: str) -> tuple[int, int, bool]:
    match = HEADER_RE.search(text)
    if match is None:
        raise AssertionError(f"no budget header in {text[:200]!r}")
    return int(match.group(1)), int(match.group(2)), match.group(3) == "true"


def body_after_header(text: str) -> str:
    marker = "(0600)\n"
    return text.split(marker, 1)[1] if marker in text else ""


class EnvironmentTests(unittest.TestCase):
    def test_defaults(self) -> None:
        self.assertEqual(MOD.max_bytes({}), MOD.DEFAULT_MAX_BYTES)
        self.assertEqual(MOD.artifact_max({}), MOD.DEFAULT_ARTIFACT_MAX)
        self.assertEqual(MOD.DEFAULT_MAX_BYTES, 200_000)
        self.assertEqual(MOD.DEFAULT_ARTIFACT_MAX, 100)

    def test_overrides(self) -> None:
        env = {"CAMOUFOX_OUTPUT_MAX_BYTES": "1234", "CAMOUFOX_ARTIFACT_MAX": "7"}
        self.assertEqual(MOD.max_bytes(env), 1234)
        self.assertEqual(MOD.artifact_max(env), 7)

    def test_invalid_values_fall_back(self) -> None:
        for raw in ("nope", "", "  ", "-1", "0", "1.5"):
            env = {"CAMOUFOX_OUTPUT_MAX_BYTES": raw}
            self.assertEqual(MOD.max_bytes(env), MOD.DEFAULT_MAX_BYTES, raw)
        for raw in ("nope", "", "  ", "-1", "1.5"):
            env = {"CAMOUFOX_ARTIFACT_MAX": raw}
            self.assertEqual(MOD.artifact_max(env), MOD.DEFAULT_ARTIFACT_MAX, raw)

    def test_zero_artifact_max_disables_eviction(self) -> None:
        self.assertEqual(MOD.artifact_max({"CAMOUFOX_ARTIFACT_MAX": "0"}), 0)

    def test_artifact_dir_uses_home(self) -> None:
        self.assertEqual(
            MOD.artifact_dir("/tmp/example-home"),
            Path("/tmp/example-home") / "artifacts",
        )
        self.assertEqual(
            MOD.artifact_dir(),
            Path(os.environ.get("CAMOUFOX_HOME") or Path.home() / ".local/share/camoufox-mcp")
            / "artifacts",
        )


class InlineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.env = {"CAMOUFOX_HOME": str(self.home)}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_small_answer_stays_inline_and_writes_nothing(self) -> None:
        original = payload("hello")
        result = MOD.apply_budget("snapshot", original, env=self.env)
        self.assertIs(result, original)
        self.assertFalse((self.home / "artifacts").exists())

    def test_answer_at_the_limit_stays_inline(self) -> None:
        env = {**self.env, "CAMOUFOX_OUTPUT_MAX_BYTES": "5"}
        original = payload("12345")
        self.assertIs(MOD.apply_budget("x", original, env=env), original)

    def test_string_content_is_supported(self) -> None:
        changed = MOD.apply_budget(
            "x",
            {"content": "y" * 2000},
            env={**self.env, "CAMOUFOX_OUTPUT_MAX_BYTES": "100"},
        )
        self.assertIsInstance(changed["content"], str)
        self.assertIn("artifact:", changed["content"])


class ArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.env = {
            "CAMOUFOX_HOME": str(self.home),
            "CAMOUFOX_OUTPUT_MAX_BYTES": "1000",
            "CAMOUFOX_ARTIFACT_MAX": "10",
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_large_answer_is_written_and_reported(self) -> None:
        original = payload("x" * 5000)
        result = MOD.apply_budget("snapshot", original, env=self.env)
        self.assertIsNot(result, original)
        text = result["content"][0]["text"]
        total, returned, truncated = parse_header(text)
        self.assertEqual(total, 5000)
        self.assertTrue(truncated)
        self.assertLess(returned, total)
        match = ARTIFACT_RE.search(text)
        self.assertIsNotNone(match)
        artifact = Path(match.group(1))
        self.assertTrue(artifact.is_file())
        self.assertTrue(artifact.is_relative_to(self.home / "artifacts"))
        self.assertEqual(artifact.read_text(encoding="utf-8"), "x" * 5000)
        self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.home / "artifacts").stat().st_mode), 0o700)
        self.assertLessEqual(len(text.encode("utf-8")), 1000)
        self.assertEqual(returned, len(body_after_header(text).encode("utf-8")))

    def test_total_is_measured_in_utf8_bytes(self) -> None:
        original = payload("\u00e4" * 600)  # 1200 bytes, 600 characters
        result = MOD.apply_budget("x", original, env=self.env)
        total, _returned, _truncated = parse_header(result["content"][0]["text"])
        self.assertEqual(total, 1200)

    def test_multibyte_preview_is_not_split(self) -> None:
        env = {**self.env, "CAMOUFOX_OUTPUT_MAX_BYTES": "600"}
        result = MOD.apply_budget("x", payload("\u00e4" * 1000), env=env)
        text = result["content"][0]["text"]
        body = body_after_header(text)
        self.assertNotIn("\ufffd", body)
        body.encode("utf-8").decode("utf-8")
        total, returned, _ = parse_header(text)
        self.assertEqual(total, 2000)
        self.assertEqual(returned, len(body.encode("utf-8")))
        self.assertLessEqual(len(text.encode("utf-8")), 600)

    def test_character_limit_keeps_fenced_content_whole(self) -> None:
        # 30 000 characters fit the default 200 000-byte budget, but not the
        # fencing layer's 20 000-character limit.  The budget must store it.
        env = {**self.env, "CAMOUFOX_OUTPUT_MAX_BYTES": "200000"}
        result = MOD.apply_budget(
            "snapshot", payload("z" * 30000), env=env, char_limit=20000
        )
        text = result["content"][0]["text"]
        self.assertLessEqual(len(text), 20000)
        self.assertIn("artifact:", text)
        self.assertTrue(ARTIFACT_RE.search(text))

    def test_blocks_are_merged_and_non_text_blocks_kept(self) -> None:
        content = [
            {"type": "text", "text": "a" * 600},
            {"type": "image", "data": "AAAA", "mimeType": "image/png"},
            {"type": "text", "text": "b" * 600},
        ]
        result = MOD.apply_budget("x", {"content": content}, env=self.env)
        types = [block["type"] for block in result["content"]]
        self.assertEqual(types, ["text", "image"])
        artifact = Path(ARTIFACT_RE.search(result["content"][0]["text"]).group(1))
        self.assertEqual(artifact.read_text(), "a" * 600 + "\n" + "b" * 600)

    def test_unchanged_payload_keeps_optional_fields(self) -> None:
        original = {"content": [{"type": "text", "text": "x" * 5000}],
                    "isError": True, "structuredContent": {"ok": True}}
        result = MOD.apply_budget("x", original, env=self.env)
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"], {"ok": True})

    def test_eviction_keeps_the_newest(self) -> None:
        directory = self.home / "artifacts"
        directory.mkdir()
        paths = []
        for index in range(5):
            path = MOD.write_artifact(
                f"out-{index}.txt", f"text {index}", directory=directory, max_files=0
            )
            os.utime(path, ns=(1_000 + index, 1_000 + index))
            paths.append(path)
        removed = MOD.evict_artifacts(directory, 3)
        self.assertEqual(len(removed), 2)
        self.assertEqual(sorted(p.name for p in removed),
                         ["out-0.txt", "out-1.txt"])
        self.assertEqual(sorted(p.name for p in directory.iterdir()),
                         ["out-2.txt", "out-3.txt", "out-4.txt"])

    def test_eviction_ignores_foreign_files_and_symlinks(self) -> None:
        directory = self.home / "artifacts"
        directory.mkdir()
        foreign = directory / "keep.txt"
        foreign.write_text("keep")
        lookalike = directory / "out-note.log"
        lookalike.write_text("not an output artifact")
        outside = self.home / "outside.txt"
        outside.write_text("outside")
        link = directory / "out-link.txt"
        link.symlink_to(outside)
        for index in range(4):
            path = MOD.write_artifact(
                f"out-{index}.txt", "x", directory=directory, max_files=0
            )
            os.utime(path, ns=(1_000 + index, 1_000 + index))
        MOD.evict_artifacts(directory, 1)
        self.assertTrue(foreign.is_file())
        self.assertTrue(lookalike.is_file())
        self.assertTrue(outside.is_file())
        self.assertTrue(link.is_symlink())
        self.assertFalse((directory / "out-0.txt").exists())

    def test_zero_artifact_max_keeps_everything(self) -> None:
        directory = self.home / "artifacts"
        for index in range(4):
            MOD.write_artifact(
                f"out-{index}.txt", "x", directory=directory, max_files=0
            )
        self.assertEqual(len(list(directory.iterdir())), 4)

    def test_apply_budget_honours_the_artifact_limit(self) -> None:
        env = {
            **self.env,
            "CAMOUFOX_OUTPUT_MAX_BYTES": "50",
            "CAMOUFOX_ARTIFACT_MAX": "2",
        }
        for _ in range(4):
            MOD.apply_budget("x", payload("z" * 300), env=env)
        artifacts = list((self.home / "artifacts").iterdir())
        self.assertEqual(len(artifacts), 2)
        for artifact in artifacts:
            self.assertTrue(artifact.name.startswith("out-"))

    def test_just_written_artifact_is_never_evicted(self) -> None:
        directory = self.home / "artifacts"
        old = MOD.write_artifact("out-zzzz.txt", "old", directory=directory, max_files=0)
        # Pretend the old file has the newest mtime (clock jump/coarse fs).
        future = time.time_ns() + 10**12
        os.utime(old, ns=(future, future))
        new = MOD.write_artifact("out-aaaa.txt", "new", directory=directory, max_files=1)
        self.assertTrue(new.exists())
        self.assertFalse(old.exists())
        self.assertEqual([path.name for path in directory.iterdir()], [new.name])

    def test_existing_file_is_not_overwritten(self) -> None:
        directory = self.home / "artifacts"
        first = MOD.write_artifact("out-fixed.txt", "first", directory=directory)
        with self.assertRaises(MOD.OutputBudgetError):
            MOD.write_artifact("out-fixed.txt", "second", directory=directory)
        self.assertEqual(first.read_text(), "first")


class TraversalTests(unittest.TestCase):
    BAD_NAMES = (
        "../escape.txt",
        "../../escape.txt",
        "/etc/passwd",
        "sub/dir.txt",
        "sub\\dir.txt",
        "..",
        "",
        ".hidden",
        "x\x00y",
        "x" * 200,
        "..%2fescape",
    )

    def test_bad_names_are_rejected(self) -> None:
        for name in self.BAD_NAMES:
            with self.assertRaises(MOD.ArtifactNameError, msg=repr(name)):
                MOD.safe_name(name)

    def test_write_refuses_to_escape_the_directory(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            home = Path(raw)
            directory = home / "artifacts"
            for name in self.BAD_NAMES:
                with self.assertRaises(MOD.ArtifactNameError, msg=repr(name)):
                    MOD.write_artifact(name, "x", directory=directory)
            self.assertFalse((home / "escape.txt").exists())
            self.assertEqual(list(home.iterdir()), [])

    def test_generated_names_are_safe_and_unique(self) -> None:
        first = MOD.unique_name("../weird tool", now=0, token="AA-BB")
        second = MOD.unique_name("../weird tool", now=0, token="CC-DD")
        self.assertNotEqual(first, second)
        MOD.safe_name(first)
        self.assertTrue(first.startswith("out-"))
        self.assertTrue(first.endswith(".txt"))


class McpArtifactRedactionTests(unittest.TestCase):
    """The MCP server redacts before it hands text to the artifact writer."""

    def setUp(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "camoufox_mcp_budget", ROOT / "opt" / "connect" / "camoufox-mcp.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load camoufox-mcp.py")
        self.mcp: Any = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mcp)
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self._env = mock.patch.dict(
            os.environ,
            {
                "CAMOUFOX_HOME": str(self.home),
                "CAMOUFOX_OUTPUT_MAX_BYTES": "500",
                "CAMOUFOX_TOOLSET": "full",
            },
        )
        self._env.start()
        self.messages: list[dict] = []
        self._send = self.mcp.send
        self.mcp.send = lambda message: self.messages.append(message)
        self._daemon = self.mcp.daemon
        # Split so the repository leak scan does not match its own fixture.
        self.secret = "token=" + "supersecretvalue" + "1234567890abcdef"
        filler = "\n".join(f"row-{index:04d} ordinary label text" for index in range(500))
        self.mcp.daemon = lambda message, timeout=90.0: {
            "ok": True,
            "source": "page",
            "result": self.secret + "\n" + filler,
        }

    def tearDown(self) -> None:
        self.mcp.daemon = self._daemon
        self.mcp.send = self._send
        self._env.stop()
        self._tmp.cleanup()

    def test_artifact_contains_the_redacted_text(self) -> None:
        self.mcp.call_tool(
            {
                "id": 1,
                "params": {
                    "name": "eval_page",
                    "arguments": {"id": 1, "expr": "1"},
                },
            }
        )
        self.assertEqual(len(self.messages), 1)
        text = self.messages[0]["result"]["content"][0]["text"]
        self.assertIn("artifact:", text)
        artifacts = list((self.home / "artifacts").iterdir())
        self.assertEqual(len(artifacts), 1)
        stored = artifacts[0].read_text(encoding="utf-8")
        self.assertNotIn(self.secret.split("=", 1)[1], stored)
        self.assertIn("<redacted>", stored)
        self.assertEqual(stat.S_IMODE(artifacts[0].stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
