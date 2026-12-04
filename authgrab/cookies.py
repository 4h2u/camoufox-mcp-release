"""Cookie-Metadaten aus einer Firefox-cookies.sqlite, ohne Cookie-Werte."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CookieDomain:
    host: str
    count: int
    secure: int
    session: int

    def as_dict(self) -> dict:
        return {
            "host": self.host,
            "count": self.count,
            "secure": self.secure,
            "session": self.session,
        }


class CookieStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _copy(self) -> tuple[Path, tempfile.TemporaryDirectory] | None:
        if not self.path.is_file():
            return None
        tmp = tempfile.TemporaryDirectory(prefix="authgrab-cookies-")
        target = Path(tmp.name) / "cookies.sqlite"
        try:
            shutil.copy2(self.path, target)
            for suffix in ("-wal", "-shm"):
                side = Path(str(self.path) + suffix)
                if side.is_file():
                    shutil.copy2(side, Path(str(target) + suffix))
        except OSError:
            tmp.cleanup()
            return None
        return target, tmp

    def domains(self, limit: int = 500) -> list[CookieDomain]:
        copy = self._copy()
        if copy is None:
            return []
        target, tmp = copy
        try:
            conn = sqlite3.connect(target, timeout=5)
            try:
                rows = conn.execute(
                    """
                    SELECT LOWER(LTRIM(host, '.')) AS host,
                           COUNT(*) AS n,
                           SUM(CASE WHEN isSecure THEN 1 ELSE 0 END) AS secure,
                           SUM(CASE WHEN expiry = 0 THEN 1 ELSE 0 END) AS session
                    FROM moz_cookies
                    GROUP BY LOWER(LTRIM(host, '.'))
                    ORDER BY n DESC, host
                    LIMIT ?
                    """,
                    (max(1, min(limit, 5000)),),
                ).fetchall()
            finally:
                conn.close()
            return [
                CookieDomain(str(row[0]), int(row[1]), int(row[2] or 0), int(row[3] or 0))
                for row in rows
                if row[0]
            ]
        except sqlite3.Error:
            return []
        finally:
            tmp.cleanup()

    @staticmethod
    def matches(host: str, domains: tuple[str, ...]) -> bool:
        host = host.lower().lstrip(".")
        return any(host == domain.lstrip(".") or host.endswith("." + domain.lstrip(".")) for domain in domains)
