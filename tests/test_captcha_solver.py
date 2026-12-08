"""Tests for the CV drag solver and the strict round-proof rule.

Part 1 exercises the standalone analyser/planner against synthetic 500x470
canvas fixtures.  Part 2 drives the real ``captcha_mcp.py`` stdio server
against a fake mirror that serves the same fixtures and moves a tile when a
drag really lands on a cell.  No browser, no network, no vendor script.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONNECT = ROOT / "opt" / "connect"
if str(CONNECT) not in sys.path:
    sys.path.insert(0, str(CONNECT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import captcha_solver as solver  # noqa: E402

from support import captcha_board as board_fixture  # noqa: E402
from support.captcha_mcp_client import CaptchaMcpProcess  # noqa: E402
from support.captcha_mirror import FakeCaptchaMirror  # noqa: E402

try:
    import numpy as np
except Exception:  # pragma: no cover - numpy-less host
    np = None  # type: ignore[assignment]

needs_numpy = unittest.skipIf(np is None, "numpy is required for the CV tests")


def _analyze(tiles: dict, external: str | None, **kwargs) -> dict:
    png = board_fixture.encode_rgb_png(
        board_fixture.render_board(tiles, external, **kwargs)
    )
    return solver.analyze_rgb(solver.decode_rgb(png))


# ---------------------------------------------------------------------------
# Analysis and planning
# ---------------------------------------------------------------------------


@needs_numpy
class AnalysisTests(unittest.TestCase):
    def test_plus_plan_completes_three_in_a_row(self) -> None:
        analysis = _analyze(
            board_fixture.PLUS_ROW_TILES, "plus"
        )
        self.assertEqual(analysis["image"], {"w": 500, "h": 470})
        self.assertGreater(analysis["header"]["bottom"], 0)
        self.assertEqual(analysis["board"]["rows"], 4)
        self.assertEqual(analysis["board"]["cols"], 5)
        self.assertFalse(analysis["uncertain"], analysis["uncertainty"])
        self.assertEqual(analysis["external"]["type"], "plus")
        self.assertEqual(
            analysis["cells"][1][2]["type"], "empty"
        )
        plan = solver.plan_move(analysis)
        self.assertEqual((plan["row"], plan["col"]), (1, 2))
        self.assertEqual(plan["type"], "plus")
        self.assertEqual(plan["line"], "row")
        self.assertEqual(plan["triple_cols"], [0, 1, 2])
        self.assertAlmostEqual(
            plan["source_point_image"]["x"],
            board_fixture.EXTERNAL_X,
            delta=3.0,
        )
        self.assertAlmostEqual(
            plan["target_center_image"]["x"],
            board_fixture.cell_center(1, 2)[0],
            delta=3.0,
        )

    def test_star_plan_uses_the_external_star(self) -> None:
        analysis = _analyze(board_fixture.STAR_ROW_TILES, "star")
        self.assertFalse(analysis["uncertain"], analysis["uncertainty"])
        self.assertEqual(analysis["external"]["type"], "star")
        plan = solver.plan_move(analysis)
        self.assertEqual((plan["row"], plan["col"]), (1, 2))
        self.assertEqual(plan["type"], "star")
        self.assertEqual(plan["triple_cols"], [0, 1, 2])

    def test_animal_disks_group_by_color_and_plan(self) -> None:
        board = board_fixture.render_board({}, None)
        for row in range(board_fixture.ROWS):
            for col in range(board_fixture.COLS):
                if (row, col) in {(1, 0), (1, 1), (1, 2)}:
                    continue
                cx, cy = board_fixture.cell_center(row, col)
                board_fixture.paint_disk(
                    board, cx, cy, board_fixture.FROG, radius=18
                )
        for col in (0, 1):
            cx, cy = board_fixture.cell_center(1, col)
            board_fixture.paint_disk(
                board, cx, cy, board_fixture.TURTLE, radius=18
            )
        ex, ey = board_fixture.external_center()
        board_fixture.paint_disk(
            board, ex, ey, board_fixture.TURTLE, radius=20
        )
        analysis = solver.analyze_rgb(board)
        self.assertFalse(analysis["uncertain"], analysis["uncertainty"])
        self.assertEqual(analysis["board"]["rows"], 4)
        self.assertEqual(analysis["board"]["cols"], 5)
        self.assertTrue(
            str(analysis["external"]["type"]).startswith("group:")
        )
        self.assertNotIn(analysis["external"]["type"], {"plus", "star"})
        self.assertEqual(
            analysis["cells"][1][0]["type"], analysis["external"]["type"]
        )
        self.assertEqual(analysis["cells"][1][2]["type"], "empty")
        self.assertNotEqual(
            analysis["cells"][0][0]["type"], analysis["external"]["type"]
        )
        plan = solver.plan_move(analysis)
        self.assertEqual((plan["row"], plan["col"]), (1, 2))
        self.assertEqual(plan["type"], analysis["external"]["type"])

    def test_source_candidates_use_largest_interior(self) -> None:
        board = board_fixture.render_board(
            board_fixture.PLUS_ROW_TILES, None
        )
        board_fixture.paint_disk(board, 450, 220, board_fixture.PINK, radius=8)
        board_fixture.paint_disk(board, 448, 340, board_fixture.PINK, radius=22)
        board[332:348, 468:498] = board_fixture.PINK
        analysis = solver.analyze_rgb(board)
        candidates = analysis["source_candidates"]
        self.assertGreaterEqual(len(candidates), 2)
        self.assertGreater(candidates[0]["score"], candidates[1]["score"])
        self.assertGreater(candidates[0]["area"], candidates[1]["area"])
        self.assertLess(
            abs(candidates[0]["center_image"]["x"] - 448.0),
            abs(candidates[0]["centroid"]["x"] - 448.0),
        )
        self.assertAlmostEqual(
            analysis["external"]["center_image"]["y"], 340.0, delta=6.0
        )

    def test_off_lattice_blob_does_not_reject_the_grid(self) -> None:
        board = board_fixture.render_board(
            board_fixture.PLUS_ROW_TILES, "plus"
        )
        cx, cy = board_fixture.cell_center(3, 4)
        board_fixture.paint_disk(
            board, cx + 24.0, cy, board_fixture.PINK, radius=10
        )
        analysis = solver.analyze_rgb(board)
        self.assertFalse(analysis["uncertain"], analysis["uncertainty"])
        self.assertEqual(
            (analysis["board"]["rows"], analysis["board"]["cols"]), (4, 5)
        )
        plan = solver.plan_move(analysis)
        self.assertEqual((plan["row"], plan["col"]), (1, 2))

    def test_grab_probe_requires_a_visible_change(self) -> None:
        before = np.zeros((80, 80, 3), dtype=np.uint8)
        before[:, :] = board_fixture.BACKGROUND
        same = solver.grab_visible(before, before, {"x": 40, "y": 40})
        self.assertFalse(same["grabbed"])
        self.assertEqual(same["reason"], "unchanged")
        after = before.copy()
        after[34:46, 34:46] = board_fixture.GRAB
        hit = solver.grab_visible(before, after, {"x": 40, "y": 40})
        self.assertTrue(hit["grabbed"])
        self.assertGreaterEqual(hit["changed"], 12)

    def test_drag_sequence_hovers_probes_and_uses_small_moves(self) -> None:
        events = solver.drag_waypoints((10.0, 20.0), (110.0, 20.0))
        roles = [item["role"] for item in events]
        self.assertEqual(roles[:4], ["hover", "threshold", "down", "probe"])
        self.assertEqual(roles[-1], "up")
        self.assertGreaterEqual(roles.count("drag"), 8)
        self.assertEqual({item["kind"] for item in events}, {"move", "down", "up"})
        self.assertLess(
            abs(events[1]["x"] - events[0]["x"]), 5.0
        )
        self.assertEqual(events[2]["kind"], "down")
        self.assertEqual(events[-1]["x"], 110.0)

    def test_empty_target_and_grab_miss_are_not_success(self) -> None:
        empty = {"solved": False, "target": {"type": "empty"}}
        self.assertFalse(
            solver.round_succeeded(
                empty, stable_control=True, applied=True
            )
        )
        self.assertFalse(
            solver.round_succeeded(
                {"solved": True, "target": {"type": "plus"}},
                stable_control=True,
                applied=True,
                grab_missed=True,
            )
        )
        self.assertTrue(
            solver.round_succeeded(
                {"solved": True, "target": {"type": "plus"}},
                applied=True,
            )
        )
        mapped = solver.texture_frame_map(
            500,
            470,
            {"x": 0, "y": 0, "w": 500, "h": 470},
            {"w": 120, "h": 80, "clip_size": {"w": 120, "h": 80}},
            {"w": 500, "h": 470},
        )
        self.assertEqual(mapped["mapping"], "surface_node")
        self.assertEqual(mapped["sx"], 1.0)

    def test_no_row_with_two_equal_and_one_empty_is_no_plan(self) -> None:
        analysis = _analyze(board_fixture.NO_PLAN_TILES, "plus")
        self.assertFalse(analysis["uncertain"], analysis["uncertainty"])
        with self.assertRaises(solver.SolverError) as raised:
            solver.plan_move(analysis)
        self.assertEqual(raised.exception.code, "no_plan")

    def test_blank_canvas_is_analysis_uncertain(self) -> None:
        blank = np.empty(
            (board_fixture.HEIGHT, board_fixture.WIDTH, 3), dtype=np.uint8
        )
        blank[:, :] = board_fixture.BACKGROUND
        with self.assertRaises(solver.SolverError) as raised:
            solver.analyze_rgb(blank)
        self.assertEqual(raised.exception.code, "analysis_uncertain")

    def test_analyze_png_reads_a_file_from_disk(self) -> None:
        png = board_fixture.encode_rgb_png(
            board_fixture.render_board(
                board_fixture.PLUS_ROW_TILES, "plus"
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "canvas.png")
            with open(path, "wb") as handle:
                handle.write(png)
            analysis = solver.analyze_png(path)
        self.assertEqual(analysis["image"], {"w": 500, "h": 470})
        self.assertEqual(solver.plan_move(analysis)["col"], 2)

    def test_after_frame_target_and_line_are_checked(self) -> None:
        fixture = board_fixture.BoardFixture(
            board_fixture.PLUS_ROW_TILES, "plus"
        )
        before = solver.analyze_rgb(solver.decode_rgb(fixture.png()))
        plan = solver.plan_move(before)
        target_x, target_y = board_fixture.cell_center(
            plan["row"], plan["col"]
        )
        fixture.on_drag(0.0, 0.0, target_x, target_y)
        after = solver.analyze_rgb(
            solver.decode_rgb(fixture.png()), require_external=False
        )
        self.assertIsNone(after["external"])
        check = solver.check_solution(after, plan)
        self.assertTrue(check["solved"])
        self.assertTrue(check["target_ok"])
        self.assertTrue(check["line_ok"])
        self.assertEqual(check["triple_cols"], [0, 1, 2])
        self.assertEqual(
            after["cells"][1][2]["type"], "plus"
        )

    def test_after_frame_without_the_move_is_not_solved(self) -> None:
        fixture = board_fixture.BoardFixture(
            board_fixture.PLUS_ROW_TILES, "plus"
        )
        before = solver.analyze_rgb(solver.decode_rgb(fixture.png()))
        plan = solver.plan_move(before)
        after = solver.analyze_rgb(
            solver.decode_rgb(fixture.png()), require_external=False
        )
        check = solver.check_solution(after, plan)
        self.assertFalse(check["solved"])
        self.assertFalse(check["target_ok"])

    def test_jitter_offsets_are_small_and_deterministic(self) -> None:
        self.assertEqual(solver.jitter_offset(1, 8), (0.0, 0.0))
        self.assertEqual(solver.jitter_offset(2, 0), (0.0, 0.0))
        first = solver.jitter_offset(2, 8)
        self.assertEqual(first, solver.jitter_offset(2, 8))
        self.assertNotEqual(first, (0.0, 0.0))
        for attempt in range(1, 7):
            dx, dy = solver.jitter_offset(attempt, 6)
            self.assertLessEqual(abs(dx), 6.0)
            self.assertLessEqual(abs(dy), 6.0)

    def test_overlay_is_written(self) -> None:
        png = board_fixture.encode_rgb_png(
            board_fixture.render_board(
                board_fixture.PLUS_ROW_TILES, "plus"
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "canvas.png")
            with open(source, "wb") as handle:
                handle.write(png)
            analysis = solver.analyze_png(source)
            plan = solver.plan_move(analysis)
            out = os.path.join(directory, "overlay.png")
            info = solver.write_overlay(source, analysis, out, plan=plan)
            self.assertTrue(os.path.isfile(info["path"]))
            self.assertIn(info["kind"], {"png", "svg"})


# ---------------------------------------------------------------------------
# MCP stdio integration
# ---------------------------------------------------------------------------


class SolverMcpCase(unittest.TestCase):
    def setUp(self) -> None:
        self.mirror = FakeCaptchaMirror().start()
        self.addCleanup(self.mirror.close)
        self.mcp = CaptchaMcpProcess()
        self.addCleanup(self.mcp.close)
        self.board = None

    def use_board(self, board) -> dict:
        self.board = board
        self.mirror.canvas_rect = {
            "x": 0,
            "y": 0,
            "w": board_fixture.WIDTH,
            "h": board_fixture.HEIGHT,
        }
        self.mirror.root_rect = dict(self.mirror.canvas_rect)
        self.mirror.frame_box = dict(self.mirror.canvas_rect)
        self.mirror.viewport = {
            "w": board_fixture.WIDTH,
            "h": board_fixture.HEIGHT,
        }
        self.mirror.frame_box_override = True
        self.mirror.texture_provider = board.png
        self.mirror.drag_hook = board.on_drag
        self.mirror.pointer_hook = board.note_pointer
        return self.attach()

    def call(self, name: str, arguments: dict) -> tuple[dict, dict]:
        result = self.mcp.call(name, arguments)
        payload = result.get("structuredContent") or {}
        return result, payload

    def ok(self, name: str, arguments: dict) -> dict:
        result, payload = self.call(name, arguments)
        self.assertFalse(result.get("isError"), payload)
        self.assertTrue(payload.get("ok"), payload)
        return payload

    def error(self, name: str, arguments: dict) -> tuple[dict, dict]:
        result, payload = self.call(name, arguments)
        self.assertTrue(result.get("isError"), payload)
        self.assertFalse(payload.get("ok"), payload)
        return result, payload

    def attach(self) -> dict:
        return self.ok("captcha_attach", {"url": self.mirror.url})


@needs_numpy
class SolverToolTests(SolverMcpCase):
    def test_analyze_is_read_only_and_reports_the_plan(self) -> None:
        attached = self.use_board(
            board_fixture.BoardFixture(
                board_fixture.PLUS_ROW_TILES, "plus"
            )
        )
        payload = self.ok(
            "captcha_analyze",
            {"ticket": attached["handle"]["ticket_id"]},
        )
        self.assertTrue(payload["read_only"])
        self.assertFalse(payload["policy"]["posts_input"])
        self.assertFalse(payload["analysis_uncertain"])
        self.assertEqual(payload["grid"]["rows"], 4)
        self.assertEqual(payload["grid"]["cols"], 5)
        self.assertEqual(payload["external"]["type"], "plus")
        self.assertEqual(payload["plan"]["row"], 1)
        self.assertEqual(payload["plan"]["col"], 2)
        self.assertEqual(payload["plan"]["type"], "plus")
        self.assertEqual(payload["tiles_grid"][1][2], "empty")
        self.assertTrue(os.path.isfile(payload["overlay_path"]))
        # Read-only: the capture is a GET, no trusted input was posted.
        self.assertEqual(self.mirror.input_count, 0)
        self.assertEqual(self.mirror.clicks, 0)

    def test_solve_round_completes_three_in_a_row(self) -> None:
        attached = self.use_board(
            board_fixture.BoardFixture(
                board_fixture.PLUS_ROW_TILES, "plus"
            )
        )
        ticket = attached["handle"]["ticket_id"]
        payload = self.ok("captcha_solve_round", {"ticket": ticket})
        self.assertTrue(payload["solved_round"])
        self.assertEqual(payload["attempt"], 1)
        self.assertEqual(payload["next_action"], "captcha_round next")
        self.assertEqual(payload["plan"]["row"], 1)
        self.assertEqual(payload["plan"]["col"], 2)
        self.assertTrue(payload["proof"]["applied"])
        self.assertTrue(payload["proof"]["effective"])
        self.assertTrue(os.path.isfile(payload["proof"]["after_path"]))
        self.assertEqual(
            payload["board_after"]["tiles_grid"][1][:3],
            ["plus", "plus", "plus"],
        )
        self.assertEqual(payload["board_after"]["triple_cols"], [0, 1, 2])
        self.assertTrue(payload["board_after"]["target"]["type"] == "plus")
        # Never auto-verify and never auto-advance the round.
        self.assertFalse(payload["policy"]["auto_verify"])
        self.assertFalse(payload["policy"]["auto_round"])
        self.assertEqual(self.mirror.clicks, 0)
        state = self.ok("captcha_state", {"ticket": ticket})
        self.assertEqual(state["rounds_completed"], 0)
        self.assertEqual(state["phase"], "round1")
        # The recorded proof is a real effective drag, so an explicit
        # captcha_round next stays possible.
        confirmed = self.ok(
            "captcha_round", {"ticket": ticket, "action": "next"}
        )
        self.assertEqual(confirmed["rounds_completed"], 1)
        self.assertEqual(len(confirmed["round_proofs"]), 1)

    def test_solve_round_star_fixture(self) -> None:
        attached = self.use_board(
            board_fixture.BoardFixture(
                board_fixture.STAR_ROW_TILES, "star"
            )
        )
        payload = self.ok(
            "captcha_solve_round",
            {"ticket": attached["handle"]["ticket_id"]},
        )
        self.assertTrue(payload["solved_round"])
        self.assertEqual(payload["plan"]["type"], "star")
        self.assertEqual(
            payload["board_after"]["tiles_grid"][1][:3],
            ["star", "star", "star"],
        )

    def test_solve_round_without_a_plan_fails_closed(self) -> None:
        attached = self.use_board(
            board_fixture.BoardFixture(
                board_fixture.NO_PLAN_TILES, "plus"
            )
        )
        _, payload = self.error(
            "captcha_solve_round",
            {"ticket": attached["handle"]["ticket_id"]},
        )
        self.assertEqual(payload["error_code"], "no_plan")
        self.assertEqual(self.mirror.input_count, 0)

    def test_solve_round_uncertain_canvas_fails_closed(self) -> None:
        blank = np.empty(
            (board_fixture.HEIGHT, board_fixture.WIDTH, 3), dtype=np.uint8
        )
        blank[:, :] = board_fixture.BACKGROUND
        self.mirror.texture_provider = lambda: board_fixture.encode_rgb_png(
            blank
        )
        attached = self.attach()
        _, payload = self.error(
            "captcha_solve_round",
            {"ticket": attached["handle"]["ticket_id"]},
        )
        self.assertEqual(payload["error_code"], "analysis_uncertain")
        self.assertEqual(self.mirror.input_count, 0)

    def test_solve_round_retries_with_jitter_once(self) -> None:
        board = board_fixture.BoardFixture(
            board_fixture.PLUS_ROW_TILES, "plus"
        )
        # The first drag is delivered but has no effect; one jitter retry
        # reaches the target.
        board.ignore_drags = 1
        attached = self.use_board(board)
        payload = self.ok(
            "captcha_solve_round",
            {
                "ticket": attached["handle"]["ticket_id"],
                "auto": True,
                "max_retries": 2,
                "jitter_px": 6,
            },
        )
        self.assertTrue(payload["solved_round"])
        self.assertEqual(payload["attempt"], 2)
        self.assertEqual(payload["attempts"], 2)
        self.assertGreaterEqual(len(board.drag_log), 2)
        first_up = board.drag_log[0][2:]
        retry_up = board.drag_log[1][2:]
        self.assertNotEqual(first_up, retry_up)
        self.assertLessEqual(abs(retry_up[0] - first_up[0]), 6.0)
        self.assertLessEqual(abs(retry_up[1] - first_up[1]), 6.0)

    def test_solve_round_reports_when_the_target_is_not_reached(self) -> None:
        board = board_fixture.BoardFixture(
            board_fixture.PLUS_ROW_TILES, "plus"
        )
        # Every drag is a no-op: the analyser never sees the target tile.
        board.ignore_drags = 99
        attached = self.use_board(board)
        payload = self.ok(
            "captcha_solve_round",
            {
                "ticket": attached["handle"]["ticket_id"],
                "auto": True,
                "max_retries": 1,
                "jitter_px": 4,
            },
        )
        self.assertFalse(payload["solved_round"])
        self.assertEqual(payload["attempt"], 2)
        self.assertEqual(payload["attempts"], 2)
        self.assertEqual(payload["next_action"], "manual_review")
        # It never falls through to an automatic round/verify.
        self.assertEqual(self.mirror.clicks, 0)
        state = self.ok(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        self.assertEqual(state["rounds_completed"], 0)

    def test_solve_round_without_auto_makes_exactly_one_attempt(self) -> None:
        board = board_fixture.BoardFixture(
            board_fixture.PLUS_ROW_TILES, "plus"
        )
        board.ignore_drags = 99
        attached = self.use_board(board)
        payload = self.ok(
            "captcha_solve_round",
            {
                "ticket": attached["handle"]["ticket_id"],
                "max_retries": 3,
                "jitter_px": 8,
            },
        )
        self.assertFalse(payload["solved_round"])
        self.assertEqual(payload["attempt"], 1)
        self.assertEqual(payload["attempts"], 1)

    def test_solve_round_grab_miss_is_not_a_success(self) -> None:
        board = board_fixture.BoardFixture(
            board_fixture.PLUS_ROW_TILES, "plus", highlight=False
        )
        attached = self.use_board(board)
        payload = self.ok(
            "captcha_solve_round",
            {
                "ticket": attached["handle"]["ticket_id"],
                "auto": True,
                "max_retries": 1,
                "jitter_px": 8,
            },
        )
        self.assertFalse(payload["solved_round"])
        self.assertTrue(payload["grab_missed"])
        self.assertFalse(payload["proof"]["applied"])
        self.assertEqual(payload["attempt"], 2)
        self.assertEqual(payload["attempts"], 2)
        self.assertEqual(board.external, "plus")
        self.assertEqual(len(board.drag_log), 2)
        state = self.ok(
            "captcha_state", {"ticket": attached["handle"]["ticket_id"]}
        )
        self.assertEqual(state["rounds_completed"], 0)


if __name__ == "__main__":
    unittest.main()
