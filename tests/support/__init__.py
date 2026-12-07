"""Reusable, host-independent test helpers.

The modules in this package are not tests themselves.  ``fake_daemon`` is an
AF_UNIX NDJSON server that stands in for ``camoufox-session.py`` and
``mcp_stdio`` starts the real ``camoufox-mcp.py`` subprocess against it.
"""
