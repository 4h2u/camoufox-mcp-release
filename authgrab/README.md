# authgrab — cookie metadata and token presence

A small, dependency-free Python package that reads **cookie metadata** and
**token presence** from a browser session through the Camoufox daemon.

It never returns a token value: the presence check runs *inside the page* and
comes back as a `yes`/`no` marker, so the secret never crosses the socket.
Cookie values are not read either — only host, count and flags.

## Usage

```bash
# from the repository root (or add it to PYTHONPATH)
python3 -m authgrab list
python3 -m authgrab grab --site example \
  --cookies /path/to/profile/cookies.sqlite \
  --socket /path/to/session.sock
python3 -m authgrab presence --site example --socket ...
```

`grab` returns `token_present`, `token_source`, and the matching cookie
domains. There is no flag that reveals a token.

## Layout

| File | Purpose |
| --- | --- |
| `session.py` | Unix-socket client; reads `CF_SOCK`/`CF_SESSION`; list/eval/goto |
| `cookies.py` | Copies Firefox `cookies.sqlite`, groups by domain, **no values** |
| `adapters/base.py` | `SiteAdapter` (domains, token keys, strategies) |
| `adapters/generic.py` | Helper for config-only adapters |
| `grabber.py` | Cookie filter + presence probe (`local_storage` strategy) |
| `registry.py` | Built-in adapters (none by default) + `sites.json` |
| `cli.py` | `list`, `grab`, `presence` |

## Add a site

Append to `authgrab/sites.json`:

```json
{
  "name": "example",
  "domains": ["example.com"],
  "token_keys": ["session", "token"],
  "strategies": ["local_storage"],
  "login_url": "https://example.com/login",
  "cookie_domains": ["example.com"]
}
```

That is enough. Write a Python adapter in `adapters/` only when a site needs
special handling. Unknown strategies are ignored.

## Security

- The token value is reduced to a boolean inside the page; it is never logged,
  returned, or written.
- Cookie values are never read; only host, count, `Secure`, and session flags.
- Local sockets only; no network calls.
