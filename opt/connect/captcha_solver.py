#!/usr/bin/env python3
"""Content-driven CV analysis for the "three equal shapes in a row" drag puzzle.

The module is deliberately standalone: it needs only the standard library,
``numpy`` and (for PNG decoding/overlay drawing) ImageMagick.  It never imports
the browser stack, never reads cookies or tokens and never talks to a network.

What it does
------------
* Decode a canvas PNG (``convert … rgb:-``) and separate the puzzle from the
  cream background and the prompt header.
* Find the saturated tile blobs (pink/magenta *plus*, yellow/orange *star*,
  everything else *unknown*) and derive the 5x4 cell lattice from their
  centers (no site coordinates are hardcoded).
* Locate the external "move" tile that sits outside the grid.
* Plan a drag: a row with exactly two tiles of the external type and exactly
  one empty cell, so that dropping the external tile makes three in a row.
* Re-check an after-frame: the target cell carries the external type and the
  row now has three equal contiguous cells.

The caller is responsible for turning image coordinates into frame
coordinates (the canvas node box) and for sending the actual trusted input.
"""

from __future__ import annotations

import base64
import os
import shutil
import struct
import subprocess
from typing import Any

try:  # numpy is already a repository dependency for the pixel work.
    import numpy as np
except Exception:  # pragma: no cover - exercised only on a numpy-less host
    np = None  # type: ignore[assignment]

__all__ = [
    "COLS",
    "ROWS",
    "SCHEMA",
    "SolverError",
    "analyze_png",
    "analyze_rgb",
    "check_solution",
    "jitter_offset",
    "plan_move",
    "write_overlay",
]

SCHEMA = "captcha-cv/1"
ROWS = 4
COLS = 5

MAX_IMAGE_BYTES = 8_000_000
#: A component smaller than this is noise, not a tile.
MIN_COMPONENT_PX = 40
#: Colored pixels below this fraction of a cell are not a tile.
MIN_CELL_FRACTION = 0.03
#: Hue/saturation bands for the two known tiles (degrees, 0..360 and 0..1).
PINK_HUE = (290.0, 355.0)
YELLOW_HUE = (20.0, 75.0)
MIN_SATURATION = 0.30
MIN_VALUE = 0.18


class SolverError(Exception):
    """A bounded solver failure with a stable ``code``."""

    def __init__(
        self,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def payload(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


def _require_numpy() -> None:
    if np is None:  # pragma: no cover - numpy-less host
        raise SolverError(
            "decoder_unavailable",
            "numpy is required for the captcha CV analysis",
        )


def _png_size(data: bytes) -> tuple[int, int]:
    if (
        len(data) < 33
        or not data.startswith(b"\x89PNG\r\n\x1a\n")
        or data[12:16] != b"IHDR"
    ):
        raise SolverError("decode_failed", "frame is not a PNG")
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0:
        raise SolverError("decode_failed", "PNG has an empty size")
    return int(width), int(height)


def decode_rgb(data: bytes) -> "np.ndarray":
    """Decode PNG bytes to an RGB uint8 array via ImageMagick (``rgb:-``)."""
    _require_numpy()
    width, height = _png_size(data)
    command = shutil.which("convert") or shutil.which("magick")
    if not command:
        raise SolverError(
            "decoder_unavailable",
            "ImageMagick is required to decode the canvas PNG",
        )
    argv = [command]
    if os.path.basename(command) == "magick":
        argv.append("convert")
    argv += [
        "png:-",
        "-background",
        "black",
        "-alpha",
        "remove",
        "-alpha",
        "off",
        "-depth",
        "8",
        "RGB:-",
    ]
    try:
        result = subprocess.run(
            argv,
            input=data,
            capture_output=True,
            timeout=15.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SolverError(
            "decoder_unavailable", f"ImageMagick decode failed: {exc}"
        ) from exc
    if result.returncode != 0:
        raise SolverError(
            "decode_failed",
            "ImageMagick could not decode the PNG: "
            + result.stderr.decode("utf-8", "replace")[:200],
        )
    expected = width * height * 3
    if len(result.stdout) != expected:
        raise SolverError(
            "decode_failed",
            f"ImageMagick returned {len(result.stdout)} bytes, expected {expected}",
        )
    return np.frombuffer(result.stdout, dtype=np.uint8).reshape(
        height, width, 3
    )


def analyze_png(
    path: object,
    *,
    rows: int = ROWS,
    cols: int = COLS,
    require_external: bool = True,
) -> dict[str, Any]:
    """Analyse one canvas PNG on disk."""
    if not isinstance(path, str) or not path:
        raise SolverError("bad_argument", "frame path must be a string")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise SolverError(
            "frame_missing", f"frame is not readable: {exc}"
        ) from exc
    if size <= 0 or size > MAX_IMAGE_BYTES:
        raise SolverError("frame_missing", "frame is empty or too large")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_IMAGE_BYTES + 1)
    except OSError as exc:
        raise SolverError(
            "frame_missing", f"frame is not readable: {exc}"
        ) from exc
    if len(data) > MAX_IMAGE_BYTES:
        raise SolverError("frame_missing", "frame is too large")
    return analyze_rgb(
        decode_rgb(data),
        rows=rows,
        cols=cols,
        require_external=require_external,
    )


# ---------------------------------------------------------------------------
# Basic image math
# ---------------------------------------------------------------------------


def _hsv(rgb: "np.ndarray") -> tuple[Any, Any, Any]:
    arr = rgb.astype(np.float32) / 255.0
    r, g, b = arr[..., 0], arr[..., 1], arr[..., 2]
    maximum = arr.max(axis=2)
    minimum = arr.min(axis=2)
    delta = maximum - minimum
    safe = np.maximum(delta, 1e-6)
    with np.errstate(divide="ignore", invalid="ignore"):
        hue = np.where(
            maximum == r,
            ((g - b) / safe) % 6.0,
            np.where(
                maximum == g,
                (b - r) / safe + 2.0,
                (r - g) / safe + 4.0,
            ),
        ) * 60.0
        saturation = np.where(maximum > 1e-6, delta / maximum, 0.0)
    hue = np.where(delta > 1e-6, hue, 0.0)
    return hue, saturation, maximum


def _background_color(rgb: "np.ndarray") -> "np.ndarray":
    quantized = (rgb.astype(np.int32) // 16).reshape(-1, 3)
    keys = (
        quantized[:, 0] * 256
        + quantized[:, 1] * 16
        + quantized[:, 2]
    )
    counts = np.bincount(keys, minlength=4096)
    mode = int(counts.argmax())
    pixels = rgb.reshape(-1, 3)[keys == mode]
    if pixels.size == 0:  # pragma: no cover - defensive
        return rgb.reshape(-1, 3).mean(axis=0)
    return pixels.mean(axis=0)


def _clusters(values: list[float], tolerance: float = 5.0) -> list[float]:
    ordered = sorted(values)
    if not ordered:
        return []
    groups: list[list[float]] = [[ordered[0]]]
    for value in ordered[1:]:
        if value - groups[-1][-1] <= tolerance:
            groups[-1].append(value)
        else:
            groups.append([value])
    return [sum(group) / len(group) for group in groups]


def _components(mask: "np.ndarray", min_area: int) -> list[dict[str, Any]]:
    height, width = mask.shape
    seen = np.zeros((height, width), dtype=bool)
    found: list[dict[str, Any]] = []
    ys, xs = np.nonzero(mask)
    for y0, x0 in zip(ys.tolist(), xs.tolist()):
        if seen[y0, x0]:
            continue
        stack = [(y0, x0)]
        seen[y0, x0] = True
        pixels: list[tuple[int, int]] = []
        while stack:
            y, x = stack.pop()
            pixels.append((y, x))
            for dy, dx in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                ny, nx = y + dy, x + dx
                if (
                    0 <= ny < height
                    and 0 <= nx < width
                    and mask[ny, nx]
                    and not seen[ny, nx]
                ):
                    seen[ny, nx] = True
                    stack.append((ny, nx))
        if len(pixels) < min_area:
            continue
        py = np.array([p[0] for p in pixels], dtype=np.int32)
        px = np.array([p[1] for p in pixels], dtype=np.int32)
        found.append(
            {
                "area": len(pixels),
                "x0": int(px.min()),
                "x1": int(px.max()) + 1,
                "y0": int(py.min()),
                "y1": int(py.max()) + 1,
                "cx": float(px.mean()),
                "cy": float(py.mean()),
                "_ys": py,
                "_xs": px,
            }
        )
    return found


def _estimate_pitch(values: list[float]) -> tuple[float, float] | None:
    """Estimate the cell pitch as the period that fits the center distances."""
    if len(values) < 2:
        return None
    diffs = [
        b - a
        for index, a in enumerate(values)
        for b in values[index + 1 :]
        if 20.0 < b - a < 400.0
    ]
    if not diffs:
        return None
    best: tuple[float, float] | None = None
    for step in range(72, 361):  # 36.0 .. 180.0 px in 0.5 px steps
        pitch = step / 2.0
        error = 0.0
        for diff in diffs:
            remainder = diff % pitch
            error += min(remainder, pitch - remainder) / pitch
        score = error / len(diffs)
        if (
            best is None
            or score < best[0] - 0.01
            or (abs(score - best[0]) <= 0.01 and pitch > best[1])
        ):
            best = (score, pitch)
    if best is None or best[0] > 0.12:
        return None
    return best[1], best[0]


def _align_phase(values: list[float], pitch: float) -> float:
    best_offset = 0.0
    best_score = -1.0
    step = 0.5
    offset = 0.0
    while offset < pitch:
        score = 0.0
        for value in values:
            remainder = (value - offset) % pitch
            distance = min(remainder, pitch - remainder)
            score += max(0.0, 1.0 - distance / (0.30 * pitch))
        if score > best_score + 1e-9:
            best_score = score
            best_offset = offset
        offset += step
    return best_offset


def _cell_type(
    pink: "np.ndarray",
    yellow: "np.ndarray",
    other: "np.ndarray",
    foreground: "np.ndarray",
    *,
    cx: float,
    cy: float,
    pitch: float,
    shape: tuple[int, int],
) -> dict[str, Any]:
    height, width = shape
    half = max(4.0, pitch * 0.30)
    x0 = max(0, int(round(cx - half)))
    x1 = min(width, int(round(cx + half)))
    y0 = max(0, int(round(cy - half)))
    y1 = min(height, int(round(cy + half)))
    if x1 <= x0 or y1 <= y0:
        return {
            "type": "unknown",
            "confidence": 0.0,
            "colored_fraction": 0.0,
        }
    area = float((x1 - x0) * (y1 - y0))
    pink_n = int(pink[y0:y1, x0:x1].sum())
    yellow_n = int(yellow[y0:y1, x0:x1].sum())
    other_n = int(other[y0:y1, x0:x1].sum())
    foreground_n = int(foreground[y0:y1, x0:x1].sum())
    threshold = max(20, int(MIN_CELL_FRACTION * area))
    if pink_n >= threshold and pink_n >= yellow_n:
        return {
            "type": "plus",
            "confidence": round(min(0.99, 0.55 + 2.5 * pink_n / area), 3),
            "colored_fraction": round(pink_n / area, 4),
        }
    if yellow_n >= threshold:
        return {
            "type": "star",
            "confidence": round(min(0.99, 0.55 + 2.5 * yellow_n / area), 3),
            "colored_fraction": round(yellow_n / area, 4),
        }
    if other_n >= threshold:
        return {
            "type": "unknown",
            "confidence": 0.3,
            "colored_fraction": round(other_n / area, 4),
        }
    if foreground_n / area > 0.02:
        return {
            "type": "unknown",
            "confidence": 0.25,
            "colored_fraction": round(foreground_n / area, 4),
        }
    return {
        "type": "empty",
        "confidence": 0.9,
        "colored_fraction": round(foreground_n / area, 4),
    }


def _component_type(
    component: dict[str, Any],
    pink: "np.ndarray",
    yellow: "np.ndarray",
) -> tuple[str, float]:
    ys = component["_ys"]
    xs = component["_xs"]
    area = max(1, component["area"])
    pink_n = int(pink[ys, xs].sum())
    yellow_n = int(yellow[ys, xs].sum())
    if pink_n * 2 >= area:
        return "plus", round(min(0.99, pink_n / area), 3)
    if yellow_n * 2 >= area:
        return "star", round(min(0.99, yellow_n / area), 3)
    return "unknown", round(max(pink_n, yellow_n) / area, 3)


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def analyze_rgb(
    rgb: object,
    *,
    rows: int = ROWS,
    cols: int = COLS,
    require_external: bool = True,
) -> dict[str, Any]:
    """Analyse an RGB canvas array and return the grid, tiles and external tile.

    The result is always a plain JSON-able dict.  ``uncertain`` marks a frame
    whose calibration is not trustworthy (too few tiles, no stable lattice,
    missing external move tile); the caller must fail closed instead of
    guessing.
    """
    _require_numpy()
    array = np.asarray(rgb)
    if array.ndim != 3 or array.shape[2] < 3:
        raise SolverError(
            "analysis_uncertain", "canvas frame is not an RGB image"
        )
    array = array[:, :, :3].astype(np.uint8)
    height, width = array.shape[:2]
    if width < 160 or height < 120:
        raise SolverError(
            "analysis_uncertain",
            "canvas is too small for a 5x4 board",
            {"w": width, "h": height},
        )
    if rows < 1 or cols < 1 or rows * cols > 200:
        raise SolverError("bad_argument", "rows/cols are out of range")

    background = _background_color(array)
    delta = np.abs(
        array.astype(np.int16) - background.astype(np.int16)
    ).max(axis=2)
    foreground = delta > 16
    hue, saturation, value = _hsv(array)

    # The prompt header is dark and desaturated; the puzzle tiles are
    # saturated.  Only a band at the top can be a header.
    dark = foreground & (value < 0.48) & (saturation < 0.28)
    header_limit = max(1, int(height * 0.30))
    dark_rows = np.nonzero(
        dark[:header_limit].sum(axis=1) > max(2, int(width * 0.004))
    )[0]
    header_bottom = 0
    if dark_rows.size:
        last = int(dark_rows[0])
        for row_index in dark_rows.tolist()[1:]:
            if row_index - last > 6:
                break
            last = int(row_index)
        header_bottom = last + 1

    shape_mask = (
        foreground
        & (saturation >= MIN_SATURATION)
        & (value >= MIN_VALUE)
    )
    if header_bottom:
        shape_mask[:header_bottom] = False

    pink = shape_mask & (hue >= PINK_HUE[0]) & (hue <= PINK_HUE[1])
    yellow = shape_mask & (hue >= YELLOW_HUE[0]) & (hue <= YELLOW_HUE[1])
    other = shape_mask & ~pink & ~yellow

    min_area = max(MIN_COMPONENT_PX, int(width * height * 0.00008))
    components = _components(shape_mask, min_area)
    if not components:
        raise SolverError(
            "analysis_uncertain",
            "no saturated puzzle tiles were found",
            {"components": 0, "header_bottom": header_bottom},
        )
    for component in components:
        component["type"], component["type_confidence"] = _component_type(
            component, pink, yellow
        )

    x_clusters = _clusters([c["cx"] for c in components])
    y_clusters = _clusters([c["cy"] for c in components])
    x_pitch = _estimate_pitch(x_clusters)
    y_pitch = _estimate_pitch(y_clusters)
    uncertainty: list[str] = []
    if x_pitch is None and y_pitch is None:
        raise SolverError(
            "analysis_uncertain",
            "the tile positions do not form a stable grid",
            {"components": len(components)},
        )
    if x_pitch is None:
        pitch, pitch_score = y_pitch  # type: ignore[misc]
    elif y_pitch is None:
        pitch, pitch_score = x_pitch
    else:
        pitch = (x_pitch[0] + y_pitch[0]) / 2.0
        pitch_score = max(x_pitch[1], y_pitch[1])
        if abs(x_pitch[0] - y_pitch[0]) > 0.18 * pitch:
            uncertainty.append("grid_pitch_mismatch")
    if pitch_score > 0.10 or not (20.0 <= pitch <= 250.0):
        uncertainty.append("grid_pitch_uncertain")

    offset_x = _align_phase(x_clusters, pitch)
    offset_y = _align_phase(y_clusters, pitch)
    for component in components:
        component["ix"] = int(
            round((component["cx"] - offset_x) / pitch)
        )
        component["iy"] = int(
            round((component["cy"] - offset_y) / pitch)
        )
        residual = max(
            abs(component["cx"] - (offset_x + component["ix"] * pitch)),
            abs(component["cy"] - (offset_y + component["iy"] * pitch)),
        )
        if residual > 0.30 * pitch:
            uncertainty.append("tile_off_lattice")
            break

    min_ix = min(c["ix"] for c in components)
    max_ix = max(c["ix"] for c in components)
    min_iy = min(c["iy"] for c in components)
    max_iy = max(c["iy"] for c in components)
    if max_ix - min_ix + 1 < cols or max_iy - min_iy + 1 < rows:
        raise SolverError(
            "analysis_uncertain",
            "fewer occupied grid lines than the expected 5x4 board",
            {
                "x_lines": max_ix - min_ix + 1,
                "y_lines": max_iy - min_iy + 1,
            },
        )

    def _window_score(axis: str, start: int, size: int) -> int:
        return sum(
            1
            for item in components
            if start <= item[axis] < start + size
        )

    best_col_start = min_ix
    best_score = -1
    for start in range(min_ix, max_ix - cols + 2):
        score = _window_score("ix", start, cols)
        if score > best_score:
            best_score = score
            best_col_start = start
    best_row_start = min_iy
    best_score = -1
    for start in range(min_iy, max_iy - rows + 2):
        score = _window_score("iy", start, rows)
        if score > best_score:
            best_score = score
            best_row_start = start

    origin_x = offset_x + best_col_start * pitch
    origin_y = offset_y + best_row_start * pitch
    grid_x = origin_x - pitch / 2.0
    grid_y = origin_y - pitch / 2.0
    grid_w = pitch * cols
    grid_h = pitch * rows
    if (
        grid_x < -1.0
        or grid_y < -1.0
        or grid_x + grid_w > width + 1.0
        or grid_y + grid_h > height + 1.0
    ):
        uncertainty.append("grid_outside_canvas")

    cells: list[list[dict[str, Any]]] = []
    for row in range(rows):
        row_cells: list[dict[str, Any]] = []
        for col in range(cols):
            cx = origin_x + col * pitch
            cy = origin_y + row * pitch
            kind = _cell_type(
                pink,
                yellow,
                other,
                foreground,
                cx=cx,
                cy=cy,
                pitch=pitch,
                shape=(height, width),
            )
            row_cells.append(
                {
                    "row": row,
                    "col": col,
                    "type": kind["type"],
                    "confidence": kind["confidence"],
                    "colored_fraction": kind["colored_fraction"],
                    "center_image": {
                        "x": round(cx, 2),
                        "y": round(cy, 2),
                    },
                }
            )
        cells.append(row_cells)

    external_candidates = [
        item
        for item in components
        if item["ix"] < best_col_start
        or item["ix"] >= best_col_start + cols
        or item["iy"] < best_row_start
        or item["iy"] >= best_row_start + rows
    ]
    right_side = [
        item
        for item in external_candidates
        if item["ix"] >= best_col_start + cols
    ]
    pool = right_side or external_candidates
    external: dict[str, Any] | None = None
    if pool:
        chosen = max(pool, key=lambda item: (item["area"], item["cx"]))
        external = {
            "type": chosen["type"],
            "confidence": chosen["type_confidence"],
            "center_image": {
                "x": round(chosen["cx"], 2),
                "y": round(chosen["cy"], 2),
            },
            "area": chosen["area"],
        }
    if external is None and require_external:
        uncertainty.append("external_move_tile_not_found")

    typed = [
        cell
        for row_cells in cells
        for cell in row_cells
        if cell["type"] in ("plus", "star")
    ]
    if len(typed) < 2:
        uncertainty.append("too_few_tiles")

    confidence = 0.0
    if typed:
        confidence = min(cell["confidence"] for cell in typed)
    if external is not None:
        confidence = min(confidence or 1.0, external["confidence"])
    if uncertainty:
        confidence = min(confidence, 0.5)

    return {
        "schema": SCHEMA,
        "image": {"w": int(width), "h": int(height)},
        "background": [int(round(v)) for v in background],
        "header": {"bottom": int(header_bottom)},
        "board": {
            "rows": int(rows),
            "cols": int(cols),
            "pitch": round(float(pitch), 2),
            "origin": {
                "x": round(float(origin_x), 2),
                "y": round(float(origin_y), 2),
            },
        },
        "grid_image": {
            "x": round(float(grid_x), 2),
            "y": round(float(grid_y), 2),
            "w": round(float(grid_w), 2),
            "h": round(float(grid_h), 2),
        },
        "cells": cells,
        "external": external,
        "component_count": len(components),
        "uncertain": bool(uncertainty),
        "uncertainty": sorted(set(uncertainty)),
        "confidence": round(float(confidence), 3),
    }


# ---------------------------------------------------------------------------
# Planning and checking
# ---------------------------------------------------------------------------


def _require_analysis(analysis: object) -> dict[str, Any]:
    if not isinstance(analysis, dict) or analysis.get("schema") != SCHEMA:
        raise SolverError(
            "bad_argument", "analysis must be a captcha-cv/1 result"
        )
    if analysis.get("uncertain"):
        raise SolverError(
            "analysis_uncertain",
            "the canvas could not be calibrated with confidence",
            {
                "uncertainty": list(analysis.get("uncertainty") or []),
                "confidence": analysis.get("confidence"),
            },
        )
    if not isinstance(analysis.get("cells"), list):
        raise SolverError("analysis_uncertain", "analysis has no cells")
    return analysis


def plan_move(analysis: object) -> dict[str, Any]:
    """Pick the row/empty cell that completes three equal shapes in a row."""
    data = _require_analysis(analysis)
    external = data.get("external")
    if not isinstance(external, dict):
        raise SolverError(
            "analysis_uncertain", "no external move tile was found"
        )
    external_type = external.get("type")
    if external_type not in ("plus", "star"):
        raise SolverError(
            "no_plan",
            "the external move tile is not a known plus/star tile",
            {"external_type": external_type},
        )
    cells = data["cells"]
    candidates: list[dict[str, Any]] = []
    for row_index, row_cells in enumerate(cells):
        empties: list[dict[str, Any]] = []
        same: list[dict[str, Any]] = []
        unknown = False
        for cell in row_cells:
            kind = cell.get("type")
            if kind == "empty":
                empties.append(cell)
            elif kind == external_type:
                same.append(cell)
            elif kind not in ("plus", "star"):
                unknown = True
        if unknown or len(empties) != 1 or len(same) != 2:
            continue
        target_col = int(empties[0]["col"])
        columns = sorted(
            [int(same[0]["col"]), int(same[1]["col"]), target_col]
        )
        if columns != [columns[0], columns[0] + 1, columns[0] + 2]:
            continue
        confidence = min(
            [
                float(same[0].get("confidence") or 0.0),
                float(same[1].get("confidence") or 0.0),
                float(empties[0].get("confidence") or 0.0),
                float(external.get("confidence") or 0.0),
            ]
        )
        candidates.append(
            {
                "row": row_index,
                "col": target_col,
                "type": external_type,
                "line": "row",
                "triple_cols": columns,
                "source_point_image": dict(external["center_image"]),
                "target_center_image": dict(
                    empties[0]["center_image"]
                ),
                "confidence": round(confidence, 3),
                "row_types": [cell.get("type") for cell in row_cells],
            }
        )
    if not candidates:
        types = [
            [cell.get("type") for cell in row_cells]
            for row_cells in cells
        ]
        raise SolverError(
            "no_plan",
            "no row has exactly two equal tiles and one empty cell that "
            "would become three in a row",
            {"external_type": external_type, "types": types},
        )
    candidates.sort(key=lambda item: (-item["confidence"], item["row"]))
    return candidates[0]


def check_solution(
    analysis: object, plan: object
) -> dict[str, Any]:
    """Check the after-frame against a plan (target type + three in a row)."""
    data = analysis if isinstance(analysis, dict) else {}
    if data.get("schema") != SCHEMA:
        raise SolverError(
            "analysis_uncertain", "the after-frame is not a captcha-cv/1 result"
        )
    if not isinstance(plan, dict) or not isinstance(data.get("cells"), list):
        raise SolverError("bad_argument", "a plan and an analysis are required")
    row_index = plan.get("row")
    col_index = plan.get("col")
    wanted = plan.get("type")
    cells = data["cells"]
    if (
        not isinstance(row_index, int)
        or not isinstance(col_index, int)
        or not (0 <= row_index < len(cells))
        or not (0 <= col_index < len(cells[row_index]))
    ):
        raise SolverError("bad_argument", "the plan is outside the grid")
    row_cells = cells[row_index]
    target = row_cells[col_index]
    row_types = [cell.get("type") for cell in row_cells]
    triple: list[int] | None = None
    for start in (col_index - 2, col_index - 1, col_index):
        if start < 0 or start + 2 >= len(row_types):
            continue
        if all(row_types[start + offset] == wanted for offset in range(3)):
            triple = [start, start + 1, start + 2]
            break
    target_ok = (
        target.get("type") == wanted
        and float(target.get("confidence") or 0.0) >= 0.30
    )
    return {
        "solved": bool(target_ok and triple is not None),
        "target": {
            "row": row_index,
            "col": col_index,
            "type": target.get("type"),
            "confidence": target.get("confidence"),
            "wanted": wanted,
        },
        "row_types": row_types,
        "triple_cols": triple,
        "target_ok": bool(target_ok),
        "line_ok": triple is not None,
        "confidence": data.get("confidence", 0.0),
    }


def jitter_offset(attempt: int, jitter_px: float) -> tuple[float, float]:
    """A deterministic small offset for retry ``attempt`` (1-based).

    Attempt 1 is exact; later attempts move the grab and drop points by
    2, 4, 6, ... pixels (never more than ``jitter_px``), alternating sign.
    """
    if attempt <= 1 or jitter_px <= 0:
        return (0.0, 0.0)
    magnitude = min(float(jitter_px), 2.0 + 2.0 * (attempt - 2))
    if magnitude <= 0:
        return (0.0, 0.0)
    patterns = (
        (1.0, -1.0),
        (-1.0, 1.0),
        (1.0, 1.0),
        (-1.0, -1.0),
        (1.0, 0.0),
        (0.0, 1.0),
    )
    dx, dy = patterns[(attempt - 2) % len(patterns)]
    return (round(dx * magnitude, 2), round(dy * magnitude, 2))


# ---------------------------------------------------------------------------
# Debug overlay
# ---------------------------------------------------------------------------


def _overlay_draw_commands(
    analysis: dict[str, Any], plan: dict[str, Any] | None
) -> tuple[list[str], list[tuple[float, float, str]], int]:
    grid = analysis["grid_image"]
    rows = int(analysis["board"]["rows"])
    cols = int(analysis["board"]["cols"])
    cell_w = float(grid["w"]) / cols
    cell_h = float(grid["h"]) / rows
    lines: list[str] = []
    for col in range(cols + 1):
        x = float(grid["x"]) + col * cell_w
        lines.append(
            f"line {x:.2f},{float(grid['y']):.2f} "
            f"{x:.2f},{float(grid['y']) + float(grid['h']):.2f}"
        )
    for row in range(rows + 1):
        y = float(grid["y"]) + row * cell_h
        lines.append(
            f"line {float(grid['x']):.2f},{y:.2f} "
            f"{float(grid['x']) + float(grid['w']):.2f},{y:.2f}"
        )
    labels: list[tuple[float, float, str]] = []
    for row_cells in analysis["cells"]:
        for cell in row_cells:
            kind = str(cell.get("type") or "?")
            mark = {
                "plus": "P",
                "star": "S",
                "empty": ".",
                "unknown": "?",
            }.get(kind, "?")
            center = cell["center_image"]
            labels.append(
                (
                    float(center["x"]) - cell_w * 0.42,
                    float(center["y"]) + cell_h * 0.38,
                    mark,
                )
            )
    external = analysis.get("external")
    circles: list[str] = []
    if isinstance(external, dict):
        center = external["center_image"]
        circles.append(
            f"circle {float(center['x']):.2f},{float(center['y']):.2f} "
            f"{max(8.0, cell_w * 0.28):.2f},{float(center['y']):.2f}"
        )
        labels.append(
            (
                float(center["x"]) - cell_w * 0.4,
                float(center["y"]) - cell_h * 0.32,
                "E",
            )
        )
    if isinstance(plan, dict):
        source = plan["source_point_image"]
        target = plan["target_center_image"]
        circles.append(
            f"line {float(source['x']):.2f},{float(source['y']):.2f} "
            f"{float(target['x']):.2f},{float(target['y']):.2f}"
        )
        circles.append(
            f"circle {float(target['x']):.2f},{float(target['y']):.2f} "
            f"{max(6.0, cell_w * 0.18):.2f},"
            f"{float(target['y']):.2f}"
        )
    pointsize = max(9, min(20, int(min(cell_w, cell_h) * 0.30)))
    return lines + circles, labels, pointsize


def write_overlay(
    source_path: str,
    analysis: dict[str, Any],
    out_path: str,
    *,
    plan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Draw grid, tile marks, external tile and plan arrow over a canvas PNG."""
    try:
        with open(source_path, "rb") as handle:
            png = handle.read()
    except OSError as exc:
        raise SolverError(
            "capture_failed", f"cannot read the canvas frame: {exc}"
        ) from exc
    width = int(analysis["image"]["w"])
    height = int(analysis["image"]["h"])
    lines, labels, pointsize = _overlay_draw_commands(analysis, plan)
    line_draw = " ".join(lines)
    text_draw = " ".join(
        f"text {x:.2f},{y:.2f} '{mark}'"
        for x, y, mark in labels
    )
    exe = shutil.which("magick") or shutil.which("convert")
    if exe:
        argv = [
            exe,
            source_path,
            "-stroke",
            "#ff2d55",
            "-strokewidth",
            "2",
            "-fill",
            "none",
            "-draw",
            line_draw,
        ]
        if text_draw:
            argv += [
                "-stroke",
                "none",
                "-fill",
                "#ffee00",
                "-pointsize",
                str(pointsize),
                "-draw",
                text_draw,
            ]
        argv.append(out_path)
        try:
            result = subprocess.run(
                argv, capture_output=True, timeout=20.0, check=False
            )
        except (OSError, subprocess.SubprocessError):
            result = None
        if (
            result is not None
            and result.returncode == 0
            and os.path.isfile(out_path)
        ):
            try:
                os.chmod(out_path, 0o600)
            except OSError:
                pass
            return {
                "path": out_path,
                "kind": "png",
                "w": width,
                "h": height,
            }
    # SVG fallback: embed the exact frame and draw the same overlay.
    encoded = base64.b64encode(png).decode("ascii")
    svg_lines = ""
    grid = analysis["grid_image"]
    rows = int(analysis["board"]["rows"])
    cols = int(analysis["board"]["cols"])
    cell_w = float(grid["w"]) / cols
    cell_h = float(grid["h"]) / rows
    for col in range(cols + 1):
        x = float(grid["x"]) + col * cell_w
        svg_lines += (
            f'<line x1="{x:.2f}" y1="{float(grid["y"]):.2f}" '
            f'x2="{x:.2f}" y2="{float(grid["y"]) + float(grid["h"]):.2f}"/>'
        )
    for row in range(rows + 1):
        y = float(grid["y"]) + row * cell_h
        svg_lines += (
            f'<line x1="{float(grid["x"]):.2f}" y1="{y:.2f}" '
            f'x2="{float(grid["x"]) + float(grid["w"]):.2f}" y2="{y:.2f}"/>'
        )
    svg_texts = "".join(
        f'<text x="{x:.2f}" y="{y:.2f}">{mark}</text>'
        for x, y, mark in labels
    )
    body = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}">'
        f'<image href="data:image/png;base64,{encoded}" width="{width}" '
        f'height="{height}"/>'
        f'<g stroke="#ff2d55" stroke-width="2" fill="none">{svg_lines}</g>'
        f'<g fill="#ffee00" font-family="monospace" font-size="{pointsize}">'
        f"{svg_texts}</g></svg>"
    )
    fallback = os.path.splitext(out_path)[0] + ".svg"
    try:
        with open(fallback, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.chmod(fallback, 0o600)
    except OSError as exc:
        raise SolverError(
            "capture_failed", f"cannot write the solver overlay: {exc}"
        ) from exc
    return {"path": fallback, "kind": "svg", "w": width, "h": height}
