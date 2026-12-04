"""Modularer, lokaler Token-/Cookie-Grabber fuer Browser-Sessions."""

from authgrab.adapters.base import SiteAdapter
from authgrab.cookies import CookieDomain, CookieStore
from authgrab.grabber import grab, token_presence
from authgrab.registry import find, load_sites
from authgrab.session import BrowserSession, SessionError

__all__ = [
    "BrowserSession",
    "CookieDomain",
    "CookieStore",
    "SessionError",
    "SiteAdapter",
    "find",
    "token_presence",
    "grab",
    "load_sites",
]
