"""Kommandozeile fuer den modularen Grabber."""

from __future__ import annotations

import argparse
import json

from authgrab.cookies import CookieStore
from authgrab.grabber import grab, token_presence
from authgrab.registry import find, load_sites
from authgrab.session import BrowserSession, SessionError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cookie-Metadaten und Token-Praesenz (lokal)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    listing = sub.add_parser("list")
    listing.add_argument("--config")
    grabber = sub.add_parser("grab")
    grabber.add_argument("--site", required=True)
    grabber.add_argument("--cookies", required=True)
    grabber.add_argument("--socket")
    grabber.add_argument("--session", default="")
    grabber.add_argument("--config")
    grabber.add_argument("--json", action="store_true")
    presence = sub.add_parser("presence")
    presence.add_argument("--site", required=True)
    presence.add_argument("--socket")
    presence.add_argument("--session", default="")
    presence.add_argument("--config")
    args = parser.parse_args(argv)

    try:
        sites = load_sites(args.config)
        if args.cmd == "list":
            for adapter in sites:
                print(f"{adapter.name:<16} {', '.join(adapter.domains):<40} {', '.join(adapter.strategies)}")
            return 0
        adapter = find(args.site, sites)
        if args.cmd == "presence":
            session = BrowserSession(args.socket, args.session)
            present, source = token_presence(session, adapter)
            print(f"token_present={'yes' if present else 'no'} source={source or '-'}")
            return 0 if present else 1
        session = BrowserSession(args.socket, args.session) if args.socket or args.session else None
        result = grab(session, CookieStore(args.cookies), adapter)
        print(json.dumps(result, ensure_ascii=False, indent=2) if args.json else result)
        return 0
    except (KeyError, ValueError, SessionError) as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
