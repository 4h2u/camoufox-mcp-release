# MCP compatibility: legacy and stateless

`opt/connect/camoufox-mcp.py` speaks one stdio protocol in two eras.

| Era | Handshake | Answer |
| --- | --- | --- |
| Legacy (`2024-11-05` … `2025-11-25`) | `initialize` + `notifications/initialized` | `initialize` echoes a supported `protocolVersion`; `tools/list` and `tools/call` keep their existing `content` text |
| Stateless (`2026-07-28`) | none | `server/discover` returns versions/capabilities; every tool and discover result carries `resultType` and `_meta`; the client may call `tools/list`/`tools/call` immediately |

Rules that are enforced by `tests/test_mcp_protocol.py`:

* A legacy `initialize` for an unknown version keeps the historical
  `2025-03-26` fallback. This is the only downgrade path.
* `server/discover` and stateless requests that advertise an unknown
  `_meta.io.modelcontextprotocol/protocolVersion` are rejected with JSON-RPC
  `-32600` and the supported version list. They are never silently answered as
  if the version were supported.
* Requests without `_meta` work without any handshake (stateless).
* The legacy `ping` result stays the empty object `{}`; it is not a tool or
  discover result and carries no `resultType`/`_meta`.
* `session_list` has an `outputSchema` and a matching `structuredContent`
  object. Its text block stays as before, so a legacy client loses nothing.
  `list_pages` remains a page-content tool and is deliberately text-only:
  fencing page-controlled data must not be bypassed by structured output.
* `content`, `isError` and tool text answers of existing tools are unchanged;
  `resultType`/`_meta`/`structuredContent` are additive members.

No account or token layer is involved; the socket remains the trust boundary.
