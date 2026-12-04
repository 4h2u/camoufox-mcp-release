"""Generischer Adapter fuer Seiten ohne eigenen Code."""

from __future__ import annotations

from authgrab.adapters.base import SiteAdapter

def generic(name: str, domains: list[str] | tuple[str, ...], **kwargs: object) -> SiteAdapter:
    return SiteAdapter(
        name=name,
        domains=tuple(domains),
        token_keys=tuple(kwargs.get("token_keys") or ("token",)),
        strategies=tuple(kwargs.get("strategies") or ("local_storage",)),
        login_url=str(kwargs.get("login_url") or ""),
        cookie_domains=tuple(kwargs.get("cookie_domains") or ()),
    )
