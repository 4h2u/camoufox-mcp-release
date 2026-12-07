"""Zentrale Redaktion für Daemon- und MCP-Ausgaben.

Das Modul bündelt die Redaktionslogik, die bisher verstreut in
``camoufox-session.py`` lag (``_redact_url``, ``redact_console_text``), in einer
stdlib-only Einheit. Es importiert **kein Playwright**, damit es im Daemon, im
MCP-Wrapper und in Tests ohne Browser geladen werden kann.

Nutzung für MCP-Resultate::

    from redaction import REDACTED, redact_obj, redact_text, redact_url

    result["text"] = redact_text(page_text)
    result["url"] = redact_url(page_url)
    result = redact_obj(raw_result)

Grundsätze:

* Schlüsselnamen bleiben sichtbar (Debugging), nur Werte verschwinden.
* Redaktion ist idempotent: ``redact_text(redact_text(x)) == redact_text(x)``.
* Eingaben werden nicht mutiert; ``redact_obj`` liefert neue Container.

Heuristiken und Grenzen:

* URL-Parameter werden anhand ihres Namens redigiert (``token``,
  ``access_token``, ``password``, ``code`` …), auch percent-encoded.
* Userinfo in absoluten URLs wird vollständig ersetzt:
  ``https://user:pass@host`` -> ``https://<redacted>:<redacted>@host``.
  Host, Port, Pfad, Query und Fragment bleiben erhalten; ein ``@`` ohne
  ``://`` davor (E-Mail-Adressen, Pfade) wird nicht angerührt.
* Query-/Fragment-Werte, die selbst mit ``http://`` oder ``https://``
  beginnen, werden rekursiv redigiert (bis zu drei Verschachtelungsebenen).
  Percent-encodierte verschachtelte URLs werden **nicht** dekodiert und
  deshalb nur nach Label-Regel (``next=`` ist kein Secret-Label) behandelt.
* Header-Werte von ``Authorization``, ``Cookie`` und ``Set-Cookie`` werden
  ersetzt; das Auth-Schema (``bearer``/``Basic``) bleibt lesbar.
* JWTs (drei base64url-Segmente) und lange tokenartige Läufe ab 32 Zeichen
  werden ersetzt.
* Standard-Base64 (Lauf mit ``+``, ``/`` oder Padding ``=``, mindestens 32
  Zeichen) wird als Ganzes ersetzt, damit ``+/=`` nicht als Rest stehen
  bleibt. Ein ``=`` direkt vor einem Wertzeichen gilt als Trenner
  (``key=value``), nicht als Padding.
* Reine Hex-Läufe: 40 und 64 Zeichen in Kleinbuchstaben gelten ohne
  Secret-Label unmittelbar davor als Git-Objekt-ID und bleiben stehen.
  32 Zeichen (MD5-/UUID-Größe) bleiben ebenfalls stehen, solange kein Label
  (``token``, ``secret`` … in ``key=value``-Form) direkt davorsteht. Alle anderen reinen
  Hex-Läufe ab 32 Zeichen werden redigiert.
* Lange Wörter, Slug-Pfade (``klein-mit-zahlen-2026``), reine Zahlen und
  Trennlinien aus Satzzeichen gelten nicht als Secret. Ein Lauf, der nur
  durch Padding ``=`` als Base64 auffällt, muss Buchstaben und Ziffern
  mischen, sonst gilt er als Wort.
* Pfadsegmente absoluter URLs werden nicht per Längen-Heuristik redigiert
  (dort stehen Dateinamen und Commit-IDs); URL-Redaktion bleibt auf Userinfo,
  Query und Fragment begrenzt. Ein Base64-Token im Pfad bleibt deshalb stehen.
* ``code`` gilt als OAuth-Code und wird auch als nackter Key/Value-Parameter
  redigiert; HTTP-Status-Felder heißen üblicherweise ``status``/``status_code``
  und bleiben lesbar.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

__all__ = ["REDACTED", "redact_headers", "redact_obj", "redact_text", "redact_url"]

REDACTED = "<redacted>"

#: Tiefenlimit für ``redact_obj``; schützt vor pathologisch tiefen Bäumen.
_MAX_DEPTH = 64

#: Wie weit vor einem langen Lauf nach einem Secret-Label gesucht wird.
_LABEL_LOOKBACK = 48

#: Header-Caps für die Netzwerk-Ausgabe: genug für Debugging, kein Speicher-
#: oder Antwortgrößen-Risiko durch einen Server mit hunderten Headern.
HEADER_COUNT_CAP = 64
HEADER_VALUE_CAP = 2048

# ---------------------------------------------------------------------------
# Schlüsselnamen
# ---------------------------------------------------------------------------

# Normalisierte Namen (klein, ``-``/``.``/``[]`` -> ``_``, Unterstriche kollabiert).
_SENSITIVE_EXACT = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "xsrf_token",
        "csrf_token",
        "key",
        "api_key",
        "apikey",
        "x_api_key",
        "secret",
        "client_secret",
        "consumer_secret",
        "auth",
        "authorization",
        "cookie",
        "set_cookie",
        "session",
        "sessionid",
        "session_id",
        "code",
        "password",
        "passwd",
        "pwd",
        "sig",
        "signature",
        # Formular-/Storage-Werte: ein Feld namens "value" kann ein Passwort
        # oder ein CSRF-Token tragen. Der Daemon liefert solche Rohwerte nicht
        # mehr aus; das hier ist die zweite Verteidigungslinie.
        "value",
    }
)

#: Fixed machine-readable values for a field named ``code``.  ``code`` is
#: normally an OAuth authorization code and is redacted as a whole; these
#: constants are enum states, never credentials, and survive unchanged.
SAFE_CODE_VALUES = frozenset({"stage_incomplete"})

# Suffixe für zusammengesetzte Namen (``X-Auth-Token``, ``client_secret``).
# Bewusst ohne ``key``/``code``/``auth``/``session``: das würde ``monkey``,
# ``status_code``, ``oauth`` oder ``obsession`` treffen.
_SENSITIVE_SUFFIXES = (
    "token",
    "secret",
    "password",
    "passwd",
    "signature",
    "apikey",
    "api_key",
    "sessionid",
    "session_id",
)

_UNDERSCORES = re.compile(r"_+")


def _normalize_key(name: str) -> str:
    """Normalisiert einen Parameter-/Objektnamen für den Secret-Vergleich.

    Percent-Decoding läuft bis zu dreimal (``%2574oken`` -> ``token``), danach
    wird kleingeschrieben und ``-``, ``.`` sowie Klammernotation auf ``_``
    abgebildet.
    """
    text = name
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = text.strip().lower()
    for char in ("-", ".", "[", "]"):
        text = text.replace(char, "_")
    text = _UNDERSCORES.sub("_", text)
    return text.strip("_")


def _is_sensitive_key(name: object) -> bool:
    """True, wenn ``name`` ein Secret-Feld bezeichnet (case-insensitive)."""
    if not isinstance(name, str) or not name:
        return False
    normalized = _normalize_key(name)
    if not normalized:
        return False
    if normalized in _SENSITIVE_EXACT:
        return True
    return normalized.endswith(_SENSITIVE_SUFFIXES)


# ---------------------------------------------------------------------------
# URLs
# ---------------------------------------------------------------------------

#: Maximale Verschachtelungstiefe für URLs in Query-/Fragment-Werten.
_NESTED_URL_DEPTH = 3

_ABSOLUTE_URL_RE = re.compile(r"(?i)^https?://")


def _redact_userinfo(url: str) -> str:
    """Ersetzt ``user:pass@`` in der Authority absoluter URLs.

    Nur der Authority-Bereich (zwischen ``://`` und dem ersten ``/``, ``?``
    oder ``#``) wird betrachtet; ein ``@`` in Pfad, Query oder Fragment bleibt
    unangetastet. Host, Port und der Rest der URL bleiben erhalten::

        >>> _redact_userinfo("https://u:p@ex.example:8443/x")
        'https://<redacted>:<redacted>@ex.example:8443/x'
    """
    scheme_end = url.find("://")
    if scheme_end < 0:
        return url
    authority_start = scheme_end + 3
    authority_end = len(url)
    for char in "/?#":
        index = url.find(char, authority_start)
        if index != -1 and index < authority_end:
            authority_end = index
    authority = url[authority_start:authority_end]
    at = authority.rfind("@")
    if at <= 0:
        return url
    userinfo = authority[:at]
    host = authority[at + 1 :]
    if not host:
        return url
    masked = f"{REDACTED}:{REDACTED}" if ":" in userinfo else REDACTED
    return url[:authority_start] + masked + "@" + host + url[authority_end:]


def _redact_pair(pair: str, depth: int = 0) -> str:
    """Redigiert ``name=value`` einer Query/eines Fragments.

    Ist der Wert selbst eine absolute URL, wird er bis zu
    :data:`_NESTED_URL_DEPTH` Ebenen tief rekursiv redigiert.
    """
    name, sep, value = pair.partition("=")
    if not sep:
        return pair
    candidate = name.lstrip("?#")
    if _is_sensitive_key(candidate):
        return f"{name}={REDACTED}"
    if depth < _NESTED_URL_DEPTH and _ABSOLUTE_URL_RE.match(value):
        return f"{name}={_redact_url(value, depth + 1)}"
    return pair


def _redact_pairs(blob: str, depth: int = 0) -> str:
    """Redigiert eine ``&``-getrennte Parameterliste."""
    return "&".join(_redact_pair(pair, depth) for pair in blob.split("&"))


def _redact_fragment(fragment: str, depth: int = 0) -> str:
    """Redigiert ein Fragment, auch in Router-Form ``/cb?<key>=…&x=1``.

    Ist der Wert eines Paares eine absolute URL, wird das Paar als Ganzes
    behandelt; sonst wird ein ``?`` als Router-Trennung gelesen.
    """
    parts: list[str] = []
    for pair in fragment.split("&"):
        name, sep, value = pair.partition("=")
        is_nested = bool(sep) and bool(_ABSOLUTE_URL_RE.match(value))
        if "?" in pair and not is_nested:
            head, _, tail = pair.partition("?")
            parts.append(f"{head}?{_redact_pairs(tail, depth)}")
        else:
            parts.append(_redact_pair(pair, depth))
    return "&".join(parts)


def _redact_url(url: str, depth: int = 0) -> str:
    """Interne Umsetzung von :func:`redact_url` mit Verschachtelungstiefe."""
    if not isinstance(url, str) or not url:
        return url
    out = _redact_userinfo(url)
    before_fragment, has_fragment, fragment = out.partition("#")
    base, has_query, query = before_fragment.partition("?")
    out = base
    if has_query:
        out += "?" + _redact_pairs(query, depth)
    if has_fragment:
        out += "#" + _redact_fragment(fragment, depth)
    return out


def redact_url(url: str) -> str:
    """Redigiert Userinfo sowie Secret-Parameter in Query und Fragment.

    Der Rest der URL bleibt unverändert, damit URLs zum Debuggen brauchbar
    bleiben::

        >>> redact_url("https://ex.example/cb?code=abc&state=xyz")
        'https://ex.example/cb?code=<redacted>&state=xyz'
        >>> redact_url("https://u:p@ex.example/x")
        'https://<redacted>:<redacted>@ex.example/x'

    Schlüssel werden case-insensitive und percent-encoded erkannt; Werte werden
    immer vollständig ersetzt, auch wenn sie ``=`` enthalten. Query- und
    Fragment-Werte, die mit ``http(s)://`` beginnen, werden rekursiv
    redigiert (bis zu drei Ebenen).
    """
    return _redact_url(url)


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

_AUTH_SCHEME_RE = re.compile(r"(?i)^[ \t]*(?P<scheme>bearer|basic|digest|negotiate|ntlm|token)[ \t]+")

_HEADER_RE = re.compile(
    r"(?im)\b(?P<name>set-cookie|(?:proxy-)?authorization|cookie)"
    r"(?P<sep>[ \t]*:[ \t]*)(?P<value>[^\r\n]*)"
)


def _redact_auth_value(value: str) -> str:
    """Ersetzt den Wert eines Authorization-Headers, behält das Schema."""
    if not value.strip():
        return value
    match = _AUTH_SCHEME_RE.match(value)
    if match is None:
        return REDACTED
    return value[: match.end()] + REDACTED


def _split_cookie_pairs(value: str) -> list[str]:
    """Teilt Cookie-Werte an ``;``, ohne Anführungszeichen zu zerreißen."""
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    for char in value:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
            current.append(char)
        elif char == ";":
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def _redact_cookie_value(value: str, *, keep_attributes: bool) -> str:
    """Ersetzt Cookie-Werte; bei ``Set-Cookie`` bleiben Attribute lesbar.

    ``Cookie: sid=abc; theme=dark`` bekommt beide Werte ersetzt.
    ``Set-Cookie: sid=abc; Path=/; HttpOnly`` behält ``Path``/``HttpOnly``,
    weil dort keine Secrets stehen und sie beim Debuggen helfen.
    Playwright fasst mehrere ``Set-Cookie``-Header mit ``\\n`` zusammen; jede
    Zeile wird einzeln behandelt, damit ein zweiter Cookie-Wert nicht als
    Attribut des ersten stehen bleibt.
    """
    lines: list[str] = []
    for line in value.split("\n"):
        parts: list[str] = []
        for index, part in enumerate(_split_cookie_pairs(line)):
            name, sep, _value = part.partition("=")
            if sep and (index == 0 or not keep_attributes):
                parts.append(f"{name}={REDACTED}")
            else:
                parts.append(part)
        lines.append(";".join(parts))
    return "\n".join(lines)


def _header_repl(match: re.Match[str]) -> str:
    """Callback für ``_HEADER_RE``."""
    name = match.group("name")
    sep = match.group("sep")
    value = match.group("value")
    lowered = name.lower()
    if "authorization" in lowered:
        redacted = _redact_auth_value(value)
    else:
        redacted = _redact_cookie_value(value, keep_attributes=lowered == "set-cookie")
    return f"{name}{sep}{redacted}"


def redact_headers(
    headers: object,
    *,
    max_headers: int = HEADER_COUNT_CAP,
    value_cap: int = HEADER_VALUE_CAP,
) -> dict[str, str]:
    """Redigiert ``Authorization``, ``Cookie``, ``Set-Cookie`` und Secret-Header.

    Die Funktion arbeitet auf einem Header-Dict (Name -> Wert) und liefert ein
    neues Dict. ``Authorization``/``Proxy-Authorization`` behalten das Schema
    (``bearer <redacted>``), ``Cookie`` verliert alle Werte, ``Set-Cookie``
    behält ``Path``/``HttpOnly``/``SameSite`` und verliert den Cookie-Wert.
    Andere Header laufen durch :func:`redact_text`; sensible Namen (``x-api-key``,
    ``x-csrf-token`` …) werden komplett ersetzt. Werte werden auf ``value_cap``
    Zeichen und die Liste auf ``max_headers`` Einträge gekürzt.

    Der Rückgabewert ist idempotent: bereits redigierte Header bleiben
    unverändert. Nicht-Dicts ergeben ein leeres Dict, damit ein kaputter
    Capture-Eintrag keine Rohdaten durchreicht.
    """
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for name, value in headers.items():
        if len(out) >= max_headers:
            break
        key = name if isinstance(name, str) else str(name)
        text = value if isinstance(value, str) else str(value)
        lowered = key.strip().lower()
        if lowered in ("authorization", "proxy-authorization"):
            redacted = _redact_auth_value(text)
        elif lowered == "set-cookie":
            redacted = _redact_cookie_value(text, keep_attributes=True)
        elif lowered == "cookie":
            redacted = _redact_cookie_value(text, keep_attributes=False)
        elif _is_sensitive_key(key):
            redacted = REDACTED
        else:
            redacted = redact_text(text)
        out[key] = redacted[:value_cap]
    return out


# ---------------------------------------------------------------------------
# Token-Muster
# ---------------------------------------------------------------------------

# Drei durch Punkte getrennte base64url-Segmente (Header/Payload/Signatur).
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]{8,}\.){2}[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
)

# ``bearer <token>`` auch ohne ``Authorization:``-Präfix (Log-Zeilen).
_BEARER_RE = re.compile(r"(?i)\b(bearer)[ \t]+([A-Za-z0-9._~+/=-]{4,})")

_KEY_ALT = (
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|"
    r"xsrf[_-]?token|csrf[_-]?token|api[_-]?key|apikey|client[_-]?secret|"
    r"consumer[_-]?secret|session[_-]?id|sessionid|signature|authorization|"
    r"password|passwd|secret|session|token|sig|auth|key|code"
)

# Key-Value-Paare (``key=value``, ``"key": "value"``, ``X-Api-Key: …``) im Fließtext.
# Der Guard überspringt bereits bearbeitete Header ``Authorization: bearer …``;
# bei JSON-Feldern (``"authorization": "bearer …"``) greift er nicht, weil dort
# ein Anführungszeichen vor dem Doppelpunkt steht.
_KV_RE = re.compile(
    r"(?ix)"
    r"(?!(?:proxy-)?authorization[ \t]*:[ \t]*(?:bearer|basic|digest|negotiate|ntlm|token)\b)"
    r"(?<![A-Za-z0-9_])"
    r"(?P<key>\"?(?:" + _KEY_ALT + r")\"?[ \t]*[:=][ \t]*)"
    r"(?P<val>\"[^\"\r\n]*\"|'[^'\r\n]*'|(?!<redacted>)[^\s,;&#}\]>\r\n]+)"
)


def _kv_repl(match: re.Match[str]) -> str:
    """Callback für ``_KV_RE``; Anführungszeichen des Werts bleiben erhalten."""
    key = match.group("key")
    value = match.group("val")
    if _is_safe_code_pair(key, value):
        # A fixed readiness enum is not an OAuth code; keep the pair byte for
        # byte instead of redacting the value in the JSON text layer.
        return key + value
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        inner = value[1:-1]
        redacted = _redact_url(inner, 1) if _ABSOLUTE_URL_RE.match(inner) else REDACTED
        return f"{key}{value[0]}{redacted}{value[0]}"
    if _ABSOLUTE_URL_RE.match(value):
        # Verschachtelte URL als Wert: nur ihre Secrets ersetzen.
        return key + _redact_url(value, 1)
    return key + REDACTED


def _is_safe_code_pair(key: str, value: str) -> bool:
    """True for ``code = <known readiness enum>`` in text/JSON form."""
    name = key.strip()
    if name.endswith((":", "=")):
        name = name[:-1]
    name = name.strip().strip("\"'")
    if _normalize_key(name) != "code":
        return False
    inner = value
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        inner = value[1:-1]
    return inner in SAFE_CODE_VALUES


# Lange tokenartige Läufe. Reine base64url-/Hex-Läufe deckt
# ``_SECRET_RUN_RE`` ab; ``_B64_RUN_RE`` fasst zusätzlich die Zeichen ``+``,
# ``/`` und Padding ``=`` als einen Lauf zusammen, damit Standard-Base64 nicht
# in kurze, unredigierte Bruchstücke zerfällt. Das Mindestmaß wird im
# Callback auf die Gesamtlänge inklusive Padding geprüft.
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{28,}={0,2}")


def _in_url_path_region(match: re.Match[str]) -> bool:
    """True, wenn der Lauf im Pfad/Authority-Bereich einer absoluten URL liegt.

    Das schützt Dateinamen und Base64-Pfadsegmente davor, per Längen- oder
    Alphabet-Heuristik ersetzt zu werden. Query und Fragment sind davon nicht
    betroffen: dort ist ein ``?``/``#`` vor dem Lauf sichtbar.
    """
    if _in_url_path(match):
        return True
    text = match.string
    start = match.start()
    if "/" not in match.group(0):
        return False
    line_start = text.rfind("\n", 0, start) + 1
    prefix = text[line_start:start]
    scheme = prefix.rfind("://")
    if scheme < 0:
        return False
    tail = prefix[scheme + 3 :]
    if "?" in tail or "#" in tail:
        return False  # Query/Fragment: dort wird redigiert
    if any(char.isspace() for char in tail):
        return False  # Lauf steht hinter der URL, nicht in ihrem Pfad
    return True


def _maybe_redact_b64(match: re.Match[str]) -> str:
    """Ersetzt einen Standard-Base64-Lauf als Ganzes oder lässt ihn stehen."""
    run = match.group(0)
    if len(run) < 32:
        return run  # zu kurz, auch mit Padding
    if not any(char in run for char in "+/="):
        return run  # reiner base64url-/Hex-Lauf: entscheidet _maybe_redact_run
    body = run.rstrip("=")
    if not any(char.isalnum() for char in body):
        return run  # nur Satzzeichen
    if body.isdigit():
        return run  # lange Zahl
    if _in_url_path_region(match):
        return run  # Pfadsegment einer absoluten URL
    text = match.string
    nxt = text[match.end() : match.end() + 1]
    if run.endswith("=") and nxt and (nxt.isalnum() or nxt in "+/_-"):
        # ``key=value``: das ``=`` ist ein Trenner, kein Base64-Padding.
        return run
    if len(set(body)) == 1:
        return REDACTED  # Füllzeichen-Token wie "AAAA…=="
    if "+" not in run and "/" not in run:
        # Nur Padding als Base64-Merkmal: ein reines Wort bleibt Wort.
        if not (any(char.isalpha() for char in body) and any(char.isdigit() for char in body)):
            return run
    return REDACTED


# Lange base64url-/Hex-Läufe. ``/``, ``+`` und ``=`` fehlen bewusst: base64url
# nutzt sie nicht (bis auf Padding), und ohne sie bleiben Schlüsselnamen vor
# ``=`` und URL-Pfade in Segmenten lesbar.
_SECRET_RUN_RE = re.compile(r"[A-Za-z0-9_-]{32,}")
_HEX_RUN_RE = re.compile(r"[0-9a-fA-F]+")
_SLUG_RUN_RE = re.compile(r"[a-z0-9-]+")
_LABEL_TAIL_RE = re.compile(
    r"(?i)(?:token|secret|password|passwd|api[_-]?key|apikey|key|sig|signature|"
    r"auth|session|code)[ \t]*[:=][ \t]*[\"']?$"
)


def _labelled(match: re.Match[str]) -> bool:
    """True, wenn direkt vor dem Lauf ein Secret-Label steht (``key=value``)."""
    prefix = match.string[max(0, match.start() - _LABEL_LOOKBACK) : match.start()]
    return bool(_LABEL_TAIL_RE.search(prefix))


def _in_url_path(match: re.Match[str]) -> bool:
    """True, wenn der Lauf ein Pfadsegment einer absoluten URL ist.

    Pfade bleiben unangetastet: dort stehen Dateinamen, Slugs und
    Commit-IDs, keine Query-Secrets. Die Redaktion von URLs passiert in
    :func:`redact_url` und umfasst Userinfo, Query und Fragment.
    """
    start = match.start()
    text = match.string
    if start == 0 or text[start - 1] != "/":
        return False
    line_start = text.rfind("\n", 0, start) + 1
    return "://" in text[line_start:start]


def _maybe_redact_run(match: re.Match[str]) -> str:
    """Entscheidet pro langem Lauf, ob er ein Secret ist."""
    run = match.group(0)
    if not any(char.isalnum() for char in run):
        return run  # Trennlinie aus Satzzeichen
    if run.isdigit():
        return run  # lange Zahl, kein Secret
    if _in_url_path(match):
        return run  # Pfadsegment einer URL
    if _HEX_RUN_RE.fullmatch(run):
        # Volle Git-Objekt-IDs (SHA-1/SHA-256) und MD5-große IDs sind keine
        # Secrets, solange kein Secret-Label direkt davorsteht.
        if run.islower() and not _labelled(match) and len(run) in (32, 40, 64):
            return run
        return REDACTED
    if len(set(run)) == 1:
        return REDACTED  # Füllzeichen-Token wie "AAAA…"
    has_letter = any(char.isalpha() for char in run)
    has_digit = any(char.isdigit() for char in run)
    if not (has_letter and has_digit):
        return run  # lange Wörter
    if _SLUG_RUN_RE.fullmatch(run) and run.count("-") >= 2:
        return run  # Slug wie "mein-artikel-2026-11-25-ueber-die-lage"
    return REDACTED


# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------

# ``<redacted>`` gehört optional zur URL, damit ein zweiter Durchlauf den
# bereits gesetzten Marker nicht als Satzzeichen abschneidet und verdoppelt.
_URL_RE = re.compile(r"""(?i)\b(?:https?|wss?)://(?:<redacted>|[^\s<>"'`])+""")


def _redact_urls(text: str) -> str:
    """Redigiert alle absoluten URLs im Text (Satzzeichen am Ende bleiben)."""
    def repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        core = raw.rstrip(".,;:!?)]}")
        tail = raw[len(core) :]
        return redact_url(core) + tail

    return _URL_RE.sub(repl, text)


def redact_text(text: str) -> str:
    """Redigiert Secrets in einem beliebigen Text (Console, Page-Text, Fehler).

    Reihenfolge: URLs, Header, ``bearer``-Token, JWTs, Key/Value-Zuweisungen,
    Base64-Läufe, lange Token-Läufe. Die Funktion ist idempotent. Nicht-Strings
    werden mit ``str()`` konvertiert; für strukturierte Daten ist
    :func:`redact_obj` besser.
    """
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return text
    out = _redact_urls(text)
    out = _HEADER_RE.sub(_header_repl, out)
    out = _BEARER_RE.sub(r"\1 " + REDACTED, out)
    out = _JWT_RE.sub(REDACTED, out)
    out = _KV_RE.sub(_kv_repl, out)
    out = _B64_RUN_RE.sub(_maybe_redact_b64, out)
    out = _SECRET_RUN_RE.sub(_maybe_redact_run, out)
    return out


# ---------------------------------------------------------------------------
# Strukturierte Daten
# ---------------------------------------------------------------------------


def _redact_obj(value: Any, seen: set[int], depth: int) -> Any:
    """Rekursive Implementierung von :func:`redact_obj`."""
    if isinstance(value, str):
        return redact_text(value)
    if depth >= _MAX_DEPTH:
        return REDACTED
    if isinstance(value, dict):
        marker = id(value)
        if marker in seen:
            return REDACTED  # Zyklus
        seen.add(marker)
        try:
            result: dict[Any, Any] = {}
            for key, item in value.items():
                if _is_sensitive_key(key):
                    if (
                        isinstance(key, str)
                        and _normalize_key(key) == "code"
                        and isinstance(item, str)
                        and item in SAFE_CODE_VALUES
                    ):
                        result[key] = item
                    else:
                        result[key] = REDACTED
                else:
                    result[key] = _redact_obj(item, seen, depth + 1)
            return result
        finally:
            seen.discard(marker)
    if isinstance(value, list):
        marker = id(value)
        if marker in seen:
            return REDACTED  # Zyklus
        seen.add(marker)
        try:
            return [_redact_obj(item, seen, depth + 1) for item in value]
        finally:
            seen.discard(marker)
    return value


def redact_obj(value: Any) -> Any:
    """Redigiert ``dict``/``list`` rekursiv; alle anderen Typen bleiben unverändert.

    Strings laufen durch :func:`redact_text`. Werte unter sensiblen Schlüsseln
    (``token``, ``password``, ``set-cookie`` …) werden komplett durch
    :data:`REDACTED` ersetzt, unabhängig vom Typ. Schlüssel selbst bleiben
    erhalten, damit Struktur und Snapshot-Refs stabil bleiben.

    Dicts und Listen werden neu aufgebaut, die Eingabe wird nicht mutiert.
    Zyklen und Bäume tiefer als :data:`_MAX_DEPTH` werden zu :data:`REDACTED`.
    """
    return _redact_obj(value, set(), 0)
