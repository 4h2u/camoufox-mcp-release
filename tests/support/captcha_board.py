"""Synthetic 500x470 canvas fixtures for the captcha CV solver tests.

The board is drawn with NumPy (plus/star tiles, cream background) and an
optional prompt header is rendered with ImageMagick when available; a small
NumPy header fallback keeps the fixture deterministic on hosts without it.
No fixture depends on a real site or a real screenshot.
"""

from __future__ import annotations

import math
import shutil
import struct
import subprocess
import zlib
from typing import Any

try:
    import numpy as np
except Exception:  # pragma: no cover - numpy-less host
    np = None  # type: ignore[assignment]

WIDTH = 500
HEIGHT = 470
GRID_X = 30.0
GRID_Y = 80.0
CELL = 76.0
COLS = 5
ROWS = 4
EXTERNAL_X = 450.0
EXTERNAL_ROW = 2
HEADER_Y = 40

BACKGROUND = (244, 241, 232)
PINK = (232, 62, 140)
YELLOW = (247, 190, 57)
DARK = (58, 58, 58)
TURTLE = (40, 160, 70)
FROG = (40, 80, 190)
GRAB = (40, 220, 255)


def cell_center(row: int, col: int) -> tuple[float, float]:
    return (
        GRID_X + col * CELL + CELL / 2.0,
        GRID_Y + row * CELL + CELL / 2.0,
    )


def external_center() -> tuple[float, float]:
    _x, y = cell_center(EXTERNAL_ROW, 0)
    return (EXTERNAL_X, y)


def _chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    )


def encode_rgb_png(rgb: Any) -> bytes:
    if np is None:  # pragma: no cover
        raise RuntimeError("numpy is required for the board fixtures")
    height, width = rgb.shape[:2]
    raw = b"".join(
        b"\x00" + rgb[row].tobytes() for row in range(height)
    )
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", header)
        + _chunk(b"IDAT", zlib.compress(raw, 6))
        + _chunk(b"IEND", b"")
    )


def _fill_rect(
    array: Any,
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    color: tuple[int, int, int],
) -> None:
    height, width = array.shape[:2]
    left = max(0, int(round(x0)))
    top = max(0, int(round(y0)))
    right = min(width, int(round(x1)))
    bottom = min(height, int(round(y1)))
    if right > left and bottom > top:
        array[top:bottom, left:right] = color


def _draw_plus(
    array: Any, cx: float, cy: float, color: tuple[int, int, int]
) -> None:
    half_length = 34.0
    half_width = 11.0
    _fill_rect(
        array,
        cx - half_width,
        cy - half_length,
        cx + half_width,
        cy + half_length,
        color,
    )
    _fill_rect(
        array,
        cx - half_length,
        cy - half_width,
        cx + half_length,
        cy + half_width,
        color,
    )


def _fill_polygon(
    array: Any,
    vertices: list[tuple[float, float]],
    color: tuple[int, int, int],
) -> None:
    height, width = array.shape[:2]
    if not vertices:
        return
    ys = [point[1] for point in vertices]
    y_min = max(0, int(math.floor(min(ys))))
    y_max = min(height - 1, int(math.ceil(max(ys))))
    count = len(vertices)
    for y in range(y_min, y_max + 1):
        center_y = y + 0.5
        crossings: list[float] = []
        for index in range(count):
            x1, y1 = vertices[index]
            x2, y2 = vertices[(index + 1) % count]
            if (y1 <= center_y < y2) or (y2 <= center_y < y1):
                crossings.append(
                    x1 + (center_y - y1) * (x2 - x1) / (y2 - y1)
                )
        crossings.sort()
        for index in range(0, len(crossings) - 1, 2):
            left = max(0, int(round(crossings[index])))
            right = min(width, int(round(crossings[index + 1])))
            if right > left:
                array[y, left:right] = color


def _star_vertices(
    cx: float, cy: float, outer: float = 34.0, inner: float = 14.0
) -> list[tuple[float, float]]:
    vertices: list[tuple[float, float]] = []
    for index in range(10):
        angle = -math.pi / 2.0 + index * math.pi / 5.0
        radius = outer if index % 2 == 0 else inner
        vertices.append(
            (cx + radius * math.cos(angle), cy + radius * math.sin(angle))
        )
    return vertices


def _draw_star(
    array: Any, cx: float, cy: float, color: tuple[int, int, int]
) -> None:
    _fill_polygon(array, _star_vertices(cx, cy), color)


def _draw_header_numpy(array: Any, text: str) -> None:
    x = 24
    for word in text.split()[:8]:
        width = max(18, min(64, 10 * len(word)))
        _fill_rect(array, x, HEADER_Y - 14, x + width, HEADER_Y + 4, DARK)
        x += width + 8
        if x > WIDTH - 40:
            break


def _draw_header_imagemagick(text: str) -> Any | None:
    exe = shutil.which("magick") or shutil.which("convert")
    if not exe or np is None:
        return None
    for font_args in (["-font", "DejaVu-Sans"], []):
        argv = (
            [exe]
            + font_args
            + [
                "-size",
                f"{WIDTH}x{HEIGHT}",
                f"xc:rgb({BACKGROUND[0]},{BACKGROUND[1]},{BACKGROUND[2]})",
                "-fill",
                "#3a3a3a",
                "-pointsize",
                "20",
                "-annotate",
                f"+24+{HEADER_Y}",
                text,
                "png:-",
            ]
        )
        try:
            rendered = subprocess.run(
                argv,
                capture_output=True,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if rendered.returncode != 0 or not rendered.stdout:
            continue
        decoded = subprocess.run(
            [exe, "png:-", "-depth", "8", "rgb:-"],
            input=rendered.stdout,
            capture_output=True,
            timeout=10.0,
            check=False,
        )
        if (
            decoded.returncode == 0
            and len(decoded.stdout) == WIDTH * HEIGHT * 3
        ):
            return np.frombuffer(decoded.stdout, dtype=np.uint8).reshape(
                HEIGHT, WIDTH, 3
            ).copy()
    return None


def render_board(
    tiles: dict[tuple[int, int], str],
    external: str | None,
    *,
    header: str = "Waehle drei gleiche Formen in einer Reihe",
    external_point: tuple[float, float] | None = None,
) -> Any:
    if np is None:  # pragma: no cover
        raise RuntimeError("numpy is required for the board fixtures")
    base = _draw_header_imagemagick(header)
    if base is None:
        base = np.empty((HEIGHT, WIDTH, 3), dtype=np.uint8)
        base[:, :] = BACKGROUND
        _draw_header_numpy(base, header)
    for (row, col), kind in tiles.items():
        if not (0 <= row < ROWS and 0 <= col < COLS):
            continue
        cx, cy = cell_center(row, col)
        if kind == "plus":
            _draw_plus(base, cx, cy, PINK)
        elif kind == "star":
            _draw_star(base, cx, cy, YELLOW)
    if external:
        ex, ey = external_point or external_center()
        if external == "plus":
            _draw_plus(base, ex, ey, PINK)
        elif external == "star":
            _draw_star(base, ex, ey, YELLOW)
    return base


def paint_disk(array, x: float, y: float, color: tuple[int, int, int], radius: int = 16):
    """Fill a disk. Used by tests that need a non-plus/star tile."""
    if np is None:  # pragma: no cover
        raise RuntimeError("numpy is required")
    height, width = array.shape[:2]
    yy, xx = np.ogrid[:height, :width]
    mask = (xx - x) ** 2 + (yy - y) ** 2 <= radius * radius
    array[mask] = color
    return array


def _draw_grab_mark(array, x: float, y: float) -> None:
    paint_disk(array, x, y, GRAB, radius=12)



class BoardFixture:
    """Mutable board state served as the fake mirror's canvas texture."""

    def __init__(
        self,
        tiles: dict[tuple[int, int], str],
        external: str | None,
        *,
        header: str = "Waehle drei gleiche Formen in einer Reihe",
        external_point: tuple[float, float] | None = None,
        highlight: bool = True,
    ) -> None:
        self.tiles = dict(tiles)
        self.external = external
        self.external_point = external_point or external_center()
        self.header = header
        self.highlight = highlight
        self.grabbed = False
        self.pointer: tuple[float, float] | None = None
        self._down: tuple[float, float] | None = None
        self.drag_log: list[tuple[float, float, float, float]] = []
        #: Number of upcoming drags that are delivered but have no effect.
        self.ignore_drags = 0
        self._png: bytes | None = None

    def render(self) -> Any:
        base = render_board(
            self.tiles,
            self.external,
            header=self.header,
            external_point=self.external_point,
        )
        if (
            self.grabbed
            and self.highlight
            and self.pointer is not None
            and np is not None
        ):
            _draw_grab_mark(base, self.pointer[0], self.pointer[1])
        return base

    def note_pointer(self, kind: str, x: float, y: float) -> None:
        """Mirror hook: a short move after down paints the grab highlight."""
        self.pointer = (float(x), float(y))
        if kind == "down":
            self._down = self.pointer
            self.grabbed = False
        elif kind == "move" and self._down is not None:
            dx = self.pointer[0] - self._down[0]
            dy = self.pointer[1] - self._down[1]
            if dx * dx + dy * dy >= 16.0 and not self.grabbed:
                self.grabbed = True
                self._png = None
        elif kind == "up":
            self.grabbed = False
            self._down = None
            self._png = None

    def png(self) -> bytes:
        if self._png is None:
            self._png = encode_rgb_png(self.render())
        return self._png

    def on_drag(self, x0: float, y0: float, x1: float, y1: float) -> None:
        self.drag_log.append((x0, y0, x1, y1))
        if self.ignore_drags > 0:
            self.ignore_drags -= 1
            return
        if not self.external:
            return
        col = int(round((x1 - GRID_X - CELL / 2.0) / CELL))
        row = int(round((y1 - GRID_Y - CELL / 2.0) / CELL))
        if not (0 <= row < ROWS and 0 <= col < COLS):
            return
        self.tiles[(row, col)] = self.external
        self.external = None
        self._png = None

    def types(self) -> list[list[str]]:
        return [
            [
                self.tiles.get((row, col), "empty")
                for col in range(COLS)
            ]
            for row in range(ROWS)
        ]


# Ready-made scenarios used by several tests.
PLUS_ROW_TILES: dict[tuple[int, int], str] = {
    (0, 0): "star",
    (0, 2): "plus",
    (0, 4): "star",
    (1, 0): "plus",
    (1, 1): "plus",
    (1, 3): "star",
    (1, 4): "star",
    (2, 1): "star",
    (2, 3): "plus",
    (2, 4): "star",
    (3, 0): "star",
    (3, 2): "plus",
    (3, 3): "star",
}

STAR_ROW_TILES: dict[tuple[int, int], str] = {
    (0, 0): "plus",
    (0, 2): "star",
    (0, 4): "plus",
    (1, 0): "star",
    (1, 1): "star",
    (1, 3): "plus",
    (1, 4): "plus",
    (2, 0): "star",
    (2, 2): "plus",
    (2, 3): "star",
    (2, 4): "star",
    (3, 1): "plus",
    (3, 2): "star",
    (3, 4): "plus",
}

NO_PLAN_TILES: dict[tuple[int, int], str] = {
    (0, 0): "plus",
    (0, 4): "star",
    (1, 1): "star",
    (1, 3): "plus",
    (2, 2): "plus",
    (2, 4): "star",
    (3, 0): "plus",
    (3, 3): "star",
}
