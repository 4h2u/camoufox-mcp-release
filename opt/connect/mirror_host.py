"""Automatic loopback mirror host for challenge surfaces.

Phase 1 (:mod:`challenge_mirror`) can render one sanitised challenge frame in a
loopback HTTP client.  This module adds the *host* side that the daemon uses to
open that client for a human without turning Camoufox headed:

* one :class:`challenge_mirror.MirrorServer` per ``(context, page, frame)``;
* a bounded compositor texture refresh for opaque nodes (canvas/video/closed
  shadow) that is forwarded to the daemon owner thread, never rendered here;
* an optional one-shot auto-open through ``xdg-open`` / ``webbrowser`` on the
  user's desktop;
* a queue bridge so the HTTP request threads never touch Playwright: the
  daemon's owner thread drains the queue and answers with a bounded timeout;
* lifecycle helpers for solved/cancelled/closed pages and an idle TTL.

The host never logs a mirror URL: the path token is a capability.  It only
returns the URL to the caller that started the mirror.
"""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass
from typing import Any, Callable, Mapping

try:  # Script-Run: opt/connect liegt auf sys.path
    import challenge_mirror
except ImportError:  # importlib-Tests
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent))
    import challenge_mirror

__all__ = [
    "AUTO_OPEN_ENV",
    "BRIDGE_TIMEOUT_ENV",
    "DEFAULT_BRIDGE_TIMEOUT_S",
    "DEFAULT_MIRROR_TTL_S",
    "MIRROR_TTL_ENV",
    "DaemonBridge",
    "DaemonBridgeClosed",
    "DaemonBridgeError",
    "DaemonBridgeTimeout",
    "MirrorHost",
    "MirrorInfo",
    "auto_open_enabled",
    "default_opener",
    "display_available",
]

AUTO_OPEN_ENV = "CAMOUFOX_MIRROR_AUTO_OPEN"
MIRROR_TTL_ENV = "CAMOUFOX_MIRROR_TTL_S"
BRIDGE_TIMEOUT_ENV = "CAMOUFOX_MIRROR_BRIDGE_TIMEOUT_MS"

DEFAULT_MIRROR_TTL_S = 300.0
DEFAULT_BRIDGE_TIMEOUT_S = 10.0

_FALSY = frozenset({"0", "false", "no", "off"})

#: Environment variables that mean a graphical session exists.  A daemon in a
#: headless container has none of them and must not spawn a browser attempt.
_DISPLAY_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS")


def auto_open_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Whether a freshly started mirror should be opened by default.

    ``CAMOUFOX_MIRROR_AUTO_OPEN`` defaults to on.  ``0``/``false``/``no``/
    ``off`` disable it; any other value (including unset or empty) keeps it
    on.
    """
    env = os.environ if environ is None else environ
    raw = env.get(AUTO_OPEN_ENV)
    if raw is None:
        return True
    return str(raw).strip().lower() not in _FALSY


def display_available(
    environ: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> bool:
    """Whether a visible user desktop is plausible on this host.

    Linux needs one of ``DISPLAY``, ``WAYLAND_DISPLAY`` or
    ``DBUS_SESSION_BUS_ADDRESS``.  macOS and Windows always have a window
    server, so they are treated as available.  This is a heuristic to avoid
    opening a browser in CI/headless containers; it never starts a browser by
    itself.
    """
    plat = (sys.platform if platform is None else platform).lower()
    if plat.startswith(("win", "darwin")):
        return True
    env = os.environ if environ is None else environ
    return any(str(env.get(name) or "").strip() for name in _DISPLAY_ENV)


def default_opener(url: str) -> bool:
    """Open *url* in the user's default browser.  Never raises.

    ``xdg-open`` is preferred on Linux because it hands the URL to the desktop
    browser instead of the Python process's idea of a browser.  When it is not
    installed, :func:`webbrowser.open` is the fallback.  A detached
    ``xdg-open`` returns immediately, so ``True`` means "the launch was
    started", not "the browser window rendered".
    """
    try:
        if sys.platform.startswith("linux") and shutil.which("xdg-open"):
            subprocess.Popen(
                ["xdg-open", url],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
    except Exception:  # noqa: BLE001 - auto-open is best effort
        pass
    try:
        return bool(webbrowser.open(url, new=2))
    except Exception:  # noqa: BLE001
        return False


class DaemonBridgeError(RuntimeError):
    """The mirror work could not be handed to the daemon."""


class DaemonBridgeClosed(DaemonBridgeError):
    """The daemon is shutting down; no new work is accepted."""


class DaemonBridgeTimeout(DaemonBridgeError):
    """The daemon owner thread did not answer within the timeout."""


class DaemonBridge:
    """Queue between mirror HTTP threads and the daemon's owner thread.

    ``call`` may run on any thread (the HTTP handler).  It enqueues a work item
    and blocks for the result.  ``drain`` must run on the thread that owns the
    Playwright objects (the daemon's dispatcher); it executes each queued item
    and wakes the waiting caller.  A timeout is bounded and leaves the caller
    with an explicit ``DaemonBridgeTimeout`` instead of a hanging request.
    """

    def __init__(self, timeout_s: float = DEFAULT_BRIDGE_TIMEOUT_S) -> None:
        self.timeout_s = max(0.1, float(timeout_s))
        self._queue: queue.Queue = queue.Queue()
        self._closed = threading.Event()

    # -- caller side -----------------------------------------------------
    def call(
        self,
        kind: str,
        payload: Mapping[str, Any],
        *,
        timeout_s: float | None = None,
    ) -> Any:
        if self._closed.is_set():
            raise DaemonBridgeClosed("daemon bridge is closed")
        done = threading.Event()
        box: dict[str, Any] = {}
        wait = self.timeout_s if timeout_s is None else max(0.1, float(timeout_s))
        self._queue.put(
            (str(kind), dict(payload), done, box, time.monotonic() + wait)
        )
        if not done.wait(wait):
            # Mark the item cancelled so a drain that has not yet picked it up
            # cannot apply the input after the caller already gave up.
            box["cancelled"] = True
            raise DaemonBridgeTimeout(
                f"daemon did not answer the mirror {kind} within {wait:g}s"
            )
        error = box.get("error")
        if error is not None:
            if isinstance(error, BaseException):
                raise error
            raise DaemonBridgeError(str(error))
        return box.get("result")

    # -- owner side ------------------------------------------------------
    def drain(self, handler: Callable[[str, dict[str, Any]], Any]) -> int:
        """Run queued work on the owner thread; returns the item count."""
        count = 0
        while True:
            try:
                kind, payload, done, box, deadline = self._queue.get_nowait()
            except queue.Empty:
                return count
            if box.get("cancelled") is True or time.monotonic() > deadline:
                # The caller already returned a timeout; executing late would
                # apply a click the human made against a stale request.
                box["error"] = DaemonBridgeTimeout(
                    f"mirror {kind} request expired before the daemon ran it"
                )
                done.set()
                count += 1
                continue
            try:
                box["result"] = handler(kind, payload)
            except BaseException as exc:  # noqa: BLE001 - forwarded to caller
                box["error"] = exc
            finally:
                done.set()
            count += 1

    # -- lifecycle -------------------------------------------------------
    def pending(self) -> int:
        return self._queue.qsize()

    def close(self) -> None:
        """Reject new work and wake every queued caller."""
        self._closed.set()
        while True:
            try:
                _kind, _payload, done, box, _deadline = self._queue.get_nowait()
            except queue.Empty:
                break
            box["error"] = DaemonBridgeClosed("daemon is shutting down")
            done.set()


@dataclass
class MirrorInfo:
    """Public view of one running mirror (never contains the path token raw)."""

    key: tuple[str, int, str]
    server: Any
    surface: dict[str, Any]
    created_at: float
    last_used: float
    opened: bool = False
    lease_scope: str = "surface"
    #: Monotonic surface generation for texture/rev matching.  Bumped whenever
    #: the cached DOM is replaced (GET refresh, input reply), never for a
    #: texture-only update.
    rev: int = 0

    def set_surface(self, surface: dict[str, Any], *, bump: bool = True) -> None:
        """Replace the cached surface and stamp the new generation number."""
        if bump:
            self.rev += 1
        self.surface = surface
        if isinstance(surface, dict):
            surface["surface_rev"] = self.rev

    @property
    def page_id(self) -> int:
        return self.key[1]

    @property
    def frame_id(self) -> str:
        return self.key[2]

    def public(self, *, opened: bool | None = None) -> dict[str, Any]:
        return {
            "mirror_url": self.server.url,
            "mirror_opened": self.opened if opened is None else bool(opened),
            "mirror_port": int(self.server.port),
            "mirror_token_required": True,
            "mirror_texture_fps": float(self.server.app.texture_fps),
        }


class MirrorHost:
    """Owns at most one :class:`MirrorServer` per ``(context, page, frame)``.

    The host is deliberately browser-free.  Callers pass the initial surface;
    HTTP reads are served from the cached surface and every input event is
    forwarded through :class:`DaemonBridge` to the owner thread.  The daemon
    returns the re-serialised surface with the input reply (``_surface``), so
    the next read reflects a focus ring or a changed widget without another
    round trip.
    """

    def __init__(
        self,
        *,
        opener: Callable[[str], bool] | None = None,
        auto_open: bool = True,
        display: bool = True,
        clock: Callable[[], float] = time.time,
        ttl_s: float = DEFAULT_MIRROR_TTL_S,
        bridge: DaemonBridge | None = None,
        token_factory: Callable[[], str] | None = None,
        bind_host: str = "127.0.0.1",
        refresh_surface: bool = True,
        texture_fps: float | None = None,
    ) -> None:
        self._opener = opener or default_opener
        self.auto_open = bool(auto_open)
        self.display = bool(display)
        self._clock = clock
        self.ttl_s = max(1.0, float(ttl_s))
        self.bridge = bridge or DaemonBridge()
        self._token_factory = token_factory
        self._bind_host = bind_host
        settings = challenge_mirror.texture_config()
        self.texture_fps = challenge_mirror.normalize_texture_fps(
            texture_fps if texture_fps is not None else settings["fps"]
        )
        # A GET may ask the owner thread for a fresh serialisation instead of
        # trusting the cache.  Tests without a daemon set this to False.
        self.refresh_surface = bool(refresh_surface)
        self._lock = threading.RLock()
        self._mirrors: dict[tuple[str, int, str], MirrorInfo] = {}

    @classmethod
    def from_env(cls, **kwargs: Any) -> "MirrorHost":
        """Build a host from ``CAMOUFOX_MIRROR_*`` environment variables."""
        kwargs.setdefault("auto_open", auto_open_enabled())
        kwargs.setdefault("display", display_available())
        try:
            ttl = float(os.environ.get(MIRROR_TTL_ENV) or DEFAULT_MIRROR_TTL_S)
        except (TypeError, ValueError):
            ttl = DEFAULT_MIRROR_TTL_S
        kwargs.setdefault("ttl_s", ttl)
        try:
            timeout_s = float(
                os.environ.get(BRIDGE_TIMEOUT_ENV) or ""
            ) / 1000.0
        except (TypeError, ValueError):
            timeout_s = DEFAULT_BRIDGE_TIMEOUT_S
        if timeout_s <= 0:
            timeout_s = DEFAULT_BRIDGE_TIMEOUT_S
        kwargs.setdefault("bridge", DaemonBridge(timeout_s))
        kwargs.setdefault(
            "texture_fps", challenge_mirror.texture_config()["fps"]
        )
        return cls(**kwargs)

    # -- keys ------------------------------------------------------------
    @staticmethod
    def key(
        context_id: object, page_id: object, frame_id: object
    ) -> tuple[str, int, str]:
        return (str(context_id or "default"), int(page_id), str(frame_id))

    # -- open ------------------------------------------------------------
    def open(
        self,
        page_id: object,
        frame_id: object,
        *,
        surface: dict[str, Any],
        context_id: object = "default",
        lease_scope: str = "surface",
    ) -> dict[str, Any]:
        """Start or reuse the mirror for one page/frame and return its fields.

        A second call for the same key updates the cached surface and does not
        start a second server and does not call the opener again.  An opener
        failure is swallowed: the surface remains usable through the returned
        URL with ``mirror_opened: false``.
        """
        if not isinstance(surface, dict):
            raise ValueError("surface must be an object")
        key = self.key(context_id, page_id, frame_id)
        now = self._clock()
        with self._lock:
            existing = self._mirrors.get(key)
            if existing is not None:
                existing.set_surface(surface)
                existing.last_used = now
                # Reuse reports the stored state: the browser window may still
                # be open even though this call did not launch it.
                return existing.public()
            info = MirrorInfo(
                key=key,
                server=None,
                surface=surface,
                created_at=now,
                last_used=now,
                lease_scope=str(lease_scope or "surface"),
            )
            info.rev = 1
            info.set_surface(surface, bump=False)
            # Store the record before binding the socket so a request that
            # arrives immediately sees the surface.
            self._mirrors[key] = info
            try:
                token = (
                    self._token_factory() if self._token_factory is not None
                    else None
                )
                server = challenge_mirror.MirrorServer(
                    lambda k=key: self._surface_for(k),
                    lambda event, k=key: self._forward(k, event),
                    host=self._bind_host,
                    token=token,
                    texture_handler=lambda node_id, surface_id, k=key: (
                        self._texture_for(k, node_id, surface_id)
                    ),
                    texture_fps=self.texture_fps,
                )
            except Exception:
                self._mirrors.pop(key, None)
                raise
            info.server = server
            try:
                server.start()
            except Exception:
                self._mirrors.pop(key, None)
                try:
                    server.stop()
                except Exception:
                    pass
                raise
            url = server.url
        # The opener may block (webbrowser backends) and must never hold the
        # host lock: a browser GET needs it to read the cached surface.
        opened = self._maybe_open(url)
        with self._lock:
            current = self._mirrors.get(key)
            if current is not info:
                # Closed while the opener was running; report the closed URL
                # rather than resurrect a stopped socket.
                return info.public(opened=False)
            info.opened = opened
            return info.public()

    def _maybe_open(self, url: str) -> bool:
        if not (self.auto_open and self.display):
            return False
        try:
            return bool(self._opener(url))
        except Exception:  # noqa: BLE001 - opening never blocks the surface
            return False

    # -- request callbacks (HTTP thread) ---------------------------------
    def _surface_for(self, key: tuple[str, int, str]) -> dict[str, Any] | None:
        with self._lock:
            info = self._mirrors.get(key)
            if info is None:
                return None
            cached = info.surface
            info.last_used = self._clock()
        if not self.refresh_surface:
            return cached
        payload = {
            "context_id": key[0],
            "page_id": key[1],
            "frame_id": key[2],
        }
        try:
            fresh = self.bridge.call("surface", payload)
        except Exception:  # noqa: BLE001 - cache is the fallback
            return cached
        if isinstance(fresh, dict) and isinstance(fresh.get("surface_id"), str):
            with self._lock:
                current = self._mirrors.get(key)
                if current is not None:
                    current.set_surface(fresh)
                    current.last_used = self._clock()
            return fresh
        return cached

    def _forward(
        self, key: tuple[str, int, str], event: object
    ) -> dict[str, Any]:
        with self._lock:
            info = self._mirrors.get(key)
        if info is None:
            return {
                "ok": False,
                "error_code": "mirror_closed",
                "error": "the mirror for this surface is no longer open",
            }
        if not isinstance(event, dict):
            return {"ok": False, "error_code": "bad_event",
                    "error": "event must be an object"}
        # Forward the surface id the *event* was rendered against.  Using the
        # cache here would let a parallel GET swap the mirror to surface B
        # after MirrorApp accepted a click on surface A.
        payload = {
            "context_id": key[0],
            "page_id": key[1],
            "frame_id": key[2],
            "surface_id": event.get("surface_id"),
            "event": dict(event),
        }
        try:
            reply = self.bridge.call("input", payload)
        except DaemonBridgeTimeout as exc:
            return {
                "ok": False,
                "error_code": "mirror_timeout",
                "error": str(exc),
                "human_required": True,
            }
        except DaemonBridgeError as exc:
            return {
                "ok": False,
                "error_code": "mirror_bridge_error",
                "error": str(exc),
                "human_required": True,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "error_code": "mirror_bridge_error",
                "error": str(exc),
                "human_required": True,
            }
        if not isinstance(reply, dict):
            return {
                "ok": False,
                "error_code": "mirror_bridge_error",
                "error": "daemon returned no object for the mirror input",
            }
        previous_surface_id = info.surface.get("surface_id")
        new_surface = reply.pop("_surface", None)
        if isinstance(new_surface, dict) and new_surface.get("surface_id"):
            current = None
            with self._lock:
                current = self._mirrors.get(key)
                if current is not None:
                    current.set_surface(new_surface)
                    current.last_used = self._clock()
            # Always hand the fresh DOM back.  A label-only change (Skip ->
            # Weiter) keeps the same surface_id, but the client still has to
            # keyed-patch the new text/control; waiting for a changed id would
            # leave the old button on screen.
            reply["surface"] = new_surface
            reply["surface_changed"] = bool(
                new_surface.get("surface_id") != previous_surface_id
            )
            if current is not None:
                reply["surface_rev"] = current.rev
        return reply

    # -- texture callback (HTTP thread) ---------------------------------
    def _texture_for(
        self,
        key: tuple[str, int, str],
        node_id: str,
        surface_id: object,
    ) -> dict[str, Any]:
        """Forward one texture refresh to the daemon owner thread.

        The cached surface is the geometry the client rendered; the daemon
        re-checks that the addressed frame is still a live challenge frame
        before it takes a single bounded ``page.screenshot(clip=...)``.  A
        client that rendered an older surface gets ``stale_surface`` plus the
        current surface, exactly like an input event.
        """
        with self._lock:
            info = self._mirrors.get(key)
            if info is None:
                return {
                    "ok": False,
                    "error_code": "mirror_closed",
                    "error": "the mirror for this surface is no longer open",
                }
            cached = info.surface
            info.last_used = self._clock()
        current_id = cached.get("surface_id") if isinstance(cached, dict) else None
        cached_rev = (
            cached.get("surface_rev") if isinstance(cached, dict) else None
        )
        requested = surface_id if isinstance(surface_id, str) and surface_id else None
        if requested is not None and requested != current_id:
            stale = {
                "ok": False,
                "error_code": "stale_surface",
                "error": "surface_id does not match the current surface; "
                         "reload the mirror",
                "surface_id": current_id,
                "surface": cached,
                "surface_changed": True,
            }
            if isinstance(cached_rev, int) and not isinstance(cached_rev, bool):
                stale["surface_rev"] = cached_rev
            return stale
        payload = {
            "context_id": key[0],
            "page_id": key[1],
            "frame_id": key[2],
            "node_id": node_id,
            "surface_id": current_id,
            # The daemon must clip against exactly the surface the client
            # rendered; in-process data, never a client-supplied surface.
            "surface": cached,
        }
        try:
            reply = self.bridge.call("texture", payload)
        except DaemonBridgeTimeout as exc:
            return {
                "ok": False,
                "error_code": "mirror_timeout",
                "error": str(exc),
                "human_required": True,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "error_code": "mirror_bridge_error",
                "error": str(exc),
                "human_required": True,
            }
        if not isinstance(reply, dict):
            return {
                "ok": False,
                "error_code": "mirror_bridge_error",
                "error": "daemon returned no object for the mirror texture",
            }
        texture = reply.get("texture")
        if reply.get("ok") is True and isinstance(texture, dict):
            # Keep the cached DOM usable for a later GET without another
            # capture; the texture is not part of the surface_id.
            with self._lock:
                current = self._mirrors.get(key)
                if current is not None and current.surface is cached:
                    node = challenge_mirror.find_node(
                        cached.get("nodes"), node_id
                    )
                    if node is not None:
                        node["texture"] = texture
                        node.pop("texture_error", None)
                        textured = sum(
                            1
                            for item in challenge_mirror.iter_nodes(
                                cached.get("nodes")
                            )
                            if item.get("texture")
                        )
                        cached["textured_count"] = textured
        if isinstance(cached_rev, int) and not isinstance(cached_rev, bool):
            reply["surface_rev"] = cached_rev
        return reply

    # -- lifecycle -------------------------------------------------------
    def close(
        self,
        page_id: object,
        frame_id: object = None,
        *,
        context_id: object = None,
        reason: str = "",
    ) -> int:
        """Stop one mirror (``frame_id`` given) or every mirror of a page."""
        with self._lock:
            keys = [
                key for key in self._mirrors
                if key[1] == int(page_id)
                and (
                    context_id is None
                    or key[0] == str(context_id or "default")
                )
                and (frame_id is None or key[2] == str(frame_id))
            ]
            infos = [self._mirrors.pop(key) for key in keys]
        for info in infos:
            self._stop(info)
        return len(infos)

    def close_all(self) -> int:
        with self._lock:
            infos = list(self._mirrors.values())
            self._mirrors.clear()
        for info in infos:
            self._stop(info)
        self.bridge.close()
        return len(infos)

    def close_context(self, context_id: object, *, reason: str = "") -> int:
        """Stop every mirror of a context (context switch/close)."""
        cid = str(context_id or "default")
        with self._lock:
            keys = [key for key in self._mirrors if key[0] == cid]
            infos = [self._mirrors.pop(key) for key in keys]
        for info in infos:
            self._stop(info)
        return len(infos)

    def reap(
        self,
        live_page_ids: set[int] | frozenset[int],
        *,
        context_id: object = None,
    ) -> int:
        """Stop mirrors whose page is gone (page close / vanished popup)."""
        live = {int(item) for item in live_page_ids}
        with self._lock:
            keys = [
                key for key in self._mirrors
                if key[1] not in live
                and (
                    context_id is None
                    or key[0] == str(context_id or "default")
                )
            ]
            infos = [self._mirrors.pop(key) for key in keys]
        for info in infos:
            self._stop(info)
        return len(infos)

    def pump(self) -> int:
        """Stop mirrors that outlived the idle TTL; returns the count."""
        now = self._clock()
        with self._lock:
            keys = [
                key for key, info in self._mirrors.items()
                if now - info.last_used >= self.ttl_s
            ]
            infos = [self._mirrors.pop(key) for key in keys]
        for info in infos:
            self._stop(info)
        return len(infos)

    def _stop(self, info: MirrorInfo) -> None:
        server = info.server
        if server is None:
            return
        try:
            server.stop()
        except Exception:
            # A stopping error (already closed socket) must not keep another
            # mirror from being reaped.
            pass

    # -- introspection (tests/monitoring) --------------------------------
    def active(self, *, context_id: object = None) -> list[dict[str, Any]]:
        with self._lock:
            infos = [
                info for key, info in self._mirrors.items()
                if context_id is None or key[0] == str(context_id or "default")
            ]
        return [
            {
                "page_id": info.page_id,
                "frame_id": info.frame_id,
                "port": int(info.server.port) if info.server else None,
                "opened": info.opened,
                "lease_scope": info.lease_scope,
            }
            for info in infos
        ]

    def __len__(self) -> int:
        with self._lock:
            return len(self._mirrors)
