"""Grabber: Cookie-Metadaten und Token-Praesenz pro Site-Adapter.

Der Wert eines Tokens verlaesst die Seite nie: die Praesenz wird im Browser zu
einem ``'yes'``/``'no'`` reduziert, bevor etwas ueber den Socket geht.
"""

from __future__ import annotations

import json

from authgrab.adapters.base import SiteAdapter
from authgrab.cookies import CookieStore
from authgrab.session import BrowserSession, SessionError


def _presence_expr(key: str) -> str:
    """JS, das nur 'yes'/'no' zurueckgibt — nie den gespeicherten Wert."""
    return (
        "(() => { const v = localStorage.getItem(" + json.dumps(key) + ");"
        " return (typeof v === 'string' && v.length > 0) ? 'yes' : 'no'; })()"
    )


def token_presence(session: BrowserSession, adapter: SiteAdapter) -> tuple[bool, str]:
    """(vorhanden, Quelle) fuer den ersten nicht-leeren Token-Key der Seite."""
    page = session.page_for(adapter.domains)
    if page is None:
        return False, ""
    for key in adapter.token_keys:
        try:
            value = session.evaluate(_presence_expr(key), page_id=int(page["id"]))
        except SessionError:
            continue
        if value.strip() == "yes":
            return True, f"localStorage:{key}"
    return False, ""


def grab(
    session: BrowserSession | None,
    cookies: CookieStore,
    adapter: SiteAdapter,
) -> dict:
    domains = [
        item.as_dict()
        for item in cookies.domains()
        if CookieStore.matches(item.host, adapter.cookie_scope())
    ]
    present, source = (False, "")
    if session is not None:
        try:
            present, source = token_presence(session, adapter)
        except SessionError:
            present, source = False, ""
    return {
        "site": adapter.name,
        "domains": adapter.cookie_scope(),
        "cookies": domains,
        "token_present": present,
        "token_source": source,
    }
