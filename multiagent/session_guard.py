#!/usr/bin/env python3
"""One account, one profile, one lease.

The guard exists because a previous agent switched profiles, stopped a live
browser, retried a 401 with a password and had the platform account disabled.
It is deliberately boring: SQLite, no network, no credentials.

Account kinds:
  user  human-only account; token/post automation is refused
  bot   official bot account; token/post allowed inside a lease

Actions:
  acquire / release / auth-failure / human-ready / block / status
  check-action / profile-action
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DB = Path(
    os.environ.get(
        "CAMOUFOX_GUARD_DB",
        str(Path(os.environ.get("CAMOUFOX_HOME") or Path.home()
                 / ".local/share/camoufox-mcp") / "session-guard.db"),
    )
)
LEASE_SECONDS = 900
ACTIONS_AUTOMATION = {"token", "post", "react", "script"}
ACTIONS_PROFILE = {"start", "stop", "restart"}
HUMAN_ONLY = {"login", "reauth", "password-reset"}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class GuardError(RuntimeError):
    pass


class Guard:
    def __init__(self, path: str | Path = DEFAULT_DB) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _init(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS guard_account (
                  account TEXT PRIMARY KEY,
                  profile TEXT NOT NULL UNIQUE,
                  label TEXT NOT NULL DEFAULT '',
                  kind TEXT NOT NULL DEFAULT 'user'
                    CHECK (kind IN ('user', 'bot')),
                  state TEXT NOT NULL DEFAULT 'ready'
                    CHECK (state IN ('ready', 'login_required', 'auth_failed',
                                     'blocked', 'cooldown')),
                  auth_failures INTEGER NOT NULL DEFAULT 0,
                  note TEXT NOT NULL DEFAULT '',
                  updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS guard_lease (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  account TEXT NOT NULL REFERENCES guard_account(account),
                  owner TEXT NOT NULL,
                  purpose TEXT NOT NULL DEFAULT '',
                  created_at TEXT NOT NULL,
                  expires_at TEXT NOT NULL,
                  active INTEGER NOT NULL DEFAULT 1
                    CHECK (active IN (0, 1))
                );
                CREATE INDEX IF NOT EXISTS idx_guard_lease_account
                  ON guard_lease(account, active);
                CREATE TABLE IF NOT EXISTS guard_event (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  account TEXT NOT NULL,
                  action TEXT NOT NULL,
                  actor TEXT NOT NULL DEFAULT '',
                  detail TEXT NOT NULL DEFAULT '',
                  correlation TEXT NOT NULL DEFAULT '',
                  created_at TEXT NOT NULL
                );
                """
            )
            columns = {row[1] for row in conn.execute("PRAGMA table_info(guard_event)")}
            if columns and "correlation" not in columns:
                conn.execute(
                    "ALTER TABLE guard_event ADD COLUMN correlation TEXT NOT NULL DEFAULT ''"
                )
            conn.commit()
            columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(guard_account)")
            }
            if "context" not in columns:
                # Accounts can live in a shared browser context instead of an
                # own profile: one browser, many cookie jars, far less RAM.
                conn.execute(
                    "ALTER TABLE guard_account "
                    "ADD COLUMN context TEXT NOT NULL DEFAULT ''"
                )
            self._migrate_profile_unique(conn)
            conn.commit()

    def _migrate_profile_unique(self, conn: sqlite3.Connection) -> None:
        """Ein Profil kann mehrere Site-Logins halten (z. B. Chat + Shop).

        Die erste Version erzwang UNIQUE(profile). Fuer Cookie-Logins ohne
        eigenen Token ist das falsch: ein Browser-Profil ist voller Sitzungen.
        """
        unique_profile = False
        for row in conn.execute("PRAGMA index_list(guard_account)"):
            name, unique = row[1], row[2]
            if not unique:
                continue
            cols = [info[2] for info in conn.execute(f"PRAGMA index_info({name})")]
            if cols == ["profile"]:
                unique_profile = True
                break
        if not unique_profile:
            return
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.executescript(
            """
            CREATE TABLE guard_account_new (
              account TEXT PRIMARY KEY,
              profile TEXT NOT NULL,
              label TEXT NOT NULL DEFAULT '',
              kind TEXT NOT NULL DEFAULT 'user'
                CHECK (kind IN ('user', 'bot')),
              state TEXT NOT NULL DEFAULT 'ready'
                CHECK (state IN ('ready', 'login_required', 'auth_failed',
                                 'blocked', 'cooldown')),
              auth_failures INTEGER NOT NULL DEFAULT 0,
              note TEXT NOT NULL DEFAULT '',
              updated_at TEXT NOT NULL,
              context TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO guard_account_new
              (account, profile, label, kind, state, auth_failures, note,
               updated_at, context)
            SELECT account, profile, label, kind, state, auth_failures, note,
                   updated_at, COALESCE(context, '')
            FROM guard_account;
            DROP TABLE guard_account;
            ALTER TABLE guard_account_new RENAME TO guard_account;
            """
        )
        conn.commit()
        conn.execute("PRAGMA foreign_keys = ON")

    def _event(self, conn: sqlite3.Connection, account: str, action: str,
               actor: str = "", detail: str = "") -> None:
        correlation = os.environ.get("CAMOUFOX_CID", "")[:12]
        conn.execute(
            "INSERT INTO guard_event "
            "(account, action, actor, detail, correlation, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (account, action, actor, detail[:500], correlation, utc_now()),
        )

    def register(self, account: str, profile: str = "", label: str = "",
                 kind: str = "user", context: str = "") -> dict:
        account = " ".join(str(account or "").split())[:120]
        profile = " ".join(str(profile or "").split())[:80]
        context = " ".join(str(context or "").split())[:80]
        if context and not profile:
            # Synthetic unique key; the account is addressed by its context.
            profile = f"ctx:{context}"
        if not account or not profile:
            raise GuardError("account and (profile or context) are required")
        if kind not in ("user", "bot"):
            raise GuardError("kind must be user or bot")
        with self._conn() as conn:
            try:
                conn.execute(
                    "INSERT INTO guard_account "
                    "(account, profile, label, kind, state, note, updated_at, context) "
                    "VALUES (?, ?, ?, ?, 'ready', '', ?, ?)",
                    (account, profile, label[:120], kind, utc_now(), context),
                )
            except sqlite3.IntegrityError as exc:
                raise GuardError(
                    "account or profile is already registered"
                ) from exc
            target = f"context {context}" if context else f"profile {profile}"
            self._event(conn, account, "register", "human", f"{target} ({kind})")
            conn.commit()
        return self.status(account)

    def bind_context(self, account: str, context: str) -> dict:
        """Move an existing account into a shared browser context."""
        context = " ".join(str(context or "").split())[:80]
        if not context:
            raise GuardError("context is required")
        with self._conn() as conn:
            self._account(conn, account)
            conn.execute(
                "UPDATE guard_account SET context = ?, profile = ?, updated_at = ? "
                "WHERE account = ?",
                (context, f"ctx:{context}", utc_now(), account),
            )
            self._event(conn, account, "bind-context", "human", context)
            conn.commit()
        return self.status(account)

    def status(self, account: str | None = None) -> dict:
        with self._conn() as conn:
            if account:
                row = conn.execute(
                    "SELECT * FROM guard_account WHERE account = ?", (account,)
                ).fetchone()
                if row is None:
                    raise GuardError(f"unknown account {account!r}")
                lease = conn.execute(
                    "SELECT * FROM guard_lease WHERE account = ? AND active = 1 "
                    "ORDER BY id DESC LIMIT 1",
                    (account,),
                ).fetchone()
                return self._row(row, lease)
            rows = conn.execute(
                "SELECT a.*, l.id AS lease_id, l.owner, l.purpose, "
                "l.created_at AS lease_created_at, l.expires_at "
                "FROM guard_account a LEFT JOIN guard_lease l "
                "ON l.account = a.account AND l.active = 1 "
                "ORDER BY a.account"
            ).fetchall()
            accounts = []
            for row in rows:
                item = dict(row)
                item["mode"] = "context" if item.get("context") else "profile"
                lease_id = item.pop("lease_id", None)
                item["lease"] = None if lease_id is None else {
                    "id": int(lease_id),
                    "owner": str(item.get("owner") or ""),
                    "purpose": str(item.get("purpose") or ""),
                    "created_at": str(item.get("lease_created_at") or ""),
                    "expires_at": str(item.get("expires_at") or ""),
                }
                item.pop("lease_created_at", None)
                item.pop("owner", None)
                item.pop("purpose", None)
                item.pop("expires_at", None)
                accounts.append(item)
            return {"accounts": accounts}

    @staticmethod
    def _row(row: sqlite3.Row, lease: sqlite3.Row | None) -> dict:
        return {
            "account": row["account"],
            "profile": row["profile"],
            "context": row["context"],
            "mode": "context" if row["context"] else "profile",
            "label": row["label"],
            "kind": row["kind"],
            "state": row["state"],
            "auth_failures": int(row["auth_failures"]),
            "note": row["note"],
            "lease": None if lease is None else {
                "id": int(lease["id"]),
                "owner": lease["owner"],
                "purpose": lease["purpose"],
                "created_at": lease["created_at"],
                "expires_at": lease["expires_at"],
            },
            "updated_at": row["updated_at"],
        }

    def _account(self, conn: sqlite3.Connection, account: str) -> sqlite3.Row:
        row = conn.execute(
            "SELECT * FROM guard_account WHERE account = ?", (account,)
        ).fetchone()
        if row is None:
            raise GuardError(f"unknown account {account!r}")
        return row

    def _lease(self, conn: sqlite3.Connection, account: str) -> sqlite3.Row | None:
        return conn.execute(
            "SELECT * FROM guard_lease WHERE account = ? AND active = 1 "
            "ORDER BY id DESC LIMIT 1",
            (account,),
        ).fetchone()

    def acquire(self, account: str, owner: str, purpose: str = "",
                ttl: int = LEASE_SECONDS) -> dict:
        owner = " ".join(str(owner or "").split())[:120]
        if not owner:
            raise GuardError("owner is required")
        with self._conn() as conn:
            row = self._account(conn, account)
            if row["state"] != "ready":
                # Ein Login ist die Behebung von login_required, keine Aktion
                # auf einem kaputten Konto. Andere Zwecke bleiben gesperrt.
                if not (row["state"] == "login_required" and "login" in purpose.lower()):
                    raise GuardError(f"account is {row['state']}; human required")
            lease = self._lease(conn, account)
            if lease is not None:
                if lease["owner"] != owner:
                    raise GuardError(f"account leased by {lease['owner']}")
                return {"ok": True, "reused": True, **self.status(account)}
            now = datetime.now(timezone.utc).replace(microsecond=0)
            expires = now + timedelta(seconds=max(60, min(int(ttl), 3600)))
            conn.execute(
                "INSERT INTO guard_lease "
                "(account, owner, purpose, created_at, expires_at, active) "
                "VALUES (?, ?, ?, ?, ?, 1)",
                (account, owner, purpose[:200], now.isoformat(), expires.isoformat()),
            )
            self._event(conn, account, "acquire", owner, purpose[:200])
            conn.commit()
        return {"ok": True, **self.status(account)}

    def release(self, account: str, owner: str, outcome: str = "ok") -> dict:
        with self._conn() as conn:
            lease = self._lease(conn, account)
            if lease is None:
                raise GuardError("no active lease")
            if lease["owner"] != owner:
                raise GuardError(f"lease belongs to {lease['owner']}")
            conn.execute(
                "UPDATE guard_lease SET active = 0 WHERE id = ?", (lease["id"],)
            )
            state = "ready"
            note = ""
            if outcome == "auth_failure":
                state = "login_required"
                note = "auth failure: human login required"
            elif outcome == "human_required":
                state = "login_required"
                note = "human action required"
            conn.execute(
                "UPDATE guard_account SET state = ?, note = ?, updated_at = ? "
                "WHERE account = ?",
                (state, note, utc_now(), account),
            )
            self._event(conn, account, f"release:{outcome}", owner, "")
            conn.commit()
        return {"ok": True, **self.status(account)}

    def auth_failure(self, account: str, actor: str = "agent",
                     reason: str = "401") -> dict:
        with self._conn() as conn:
            row = self._account(conn, account)
            lease = self._lease(conn, account)
            if lease is not None:
                conn.execute(
                    "UPDATE guard_lease SET active = 0 WHERE id = ?", (lease["id"],)
                )
            conn.execute(
                "UPDATE guard_account SET state = 'login_required', "
                "auth_failures = auth_failures + 1, note = ?, updated_at = ? "
                "WHERE account = ?",
                (f"auth failure: {reason[:200]}", utc_now(), account),
            )
            self._event(conn, account, "auth_failure", actor, reason[:200])
            conn.commit()
        return {"ok": True, **self.status(account)}

    def human_ready(self, account: str, actor: str = "human",
                    note: str = "human logged in") -> dict:
        with self._conn() as conn:
            self._account(conn, account)
            conn.execute(
                "UPDATE guard_account SET state = 'ready', note = ?, updated_at = ? "
                "WHERE account = ?",
                (note[:200], utc_now(), account),
            )
            self._event(conn, account, "human_ready", actor, note[:200])
            conn.commit()
        return {"ok": True, **self.status(account)}

    def block(self, account: str, reason: str, actor: str = "human") -> dict:
        with self._conn() as conn:
            self._account(conn, account)
            lease = self._lease(conn, account)
            if lease is not None:
                conn.execute(
                    "UPDATE guard_lease SET active = 0 WHERE id = ?", (lease["id"],)
                )
            conn.execute(
                "UPDATE guard_account SET state = 'blocked', note = ?, updated_at = ? "
                "WHERE account = ?",
                (reason[:200], utc_now(), account),
            )
            self._event(conn, account, "block", actor, reason[:200])
            conn.commit()
        return {"ok": True, **self.status(account)}

    def check_action(self, account: str, action: str, owner: str = "") -> dict:
        with self._conn() as conn:
            row = self._account(conn, account)
            if action in HUMAN_ONLY:
                raise GuardError("human-only action; agent must not perform it")
            if row["kind"] == "user" and action in ACTIONS_AUTOMATION:
                raise GuardError("user account: automated token/post is forbidden")
            if row["state"] != "ready":
                raise GuardError(f"account is {row['state']}; human required")
            lease = self._lease(conn, account)
            if action in ACTIONS_PROFILE:
                if lease is not None:
                    raise GuardError(
                        f"profile is leased by {lease['owner']}; stop/start refused"
                    )
                return {"ok": True, "action": action, "lease": False}
            if lease is None:
                raise GuardError("automation requires an active lease")
            if owner and lease["owner"] != owner:
                raise GuardError(f"lease belongs to {lease['owner']}")
            return {"ok": True, "action": action, "lease": True}

    def profile_action(self, profile: str, action: str) -> dict:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM guard_account WHERE profile = ?", (profile,)
            ).fetchone()
            if row is None:
                return {"ok": True, "managed": False}
            if row["context"]:
                raise GuardError(
                    f"account {row['account']} runs in browser context "
                    f"{row['context']!r}; profile start/stop does not apply"
                )
            lease = self._lease(conn, row["account"])
            if action in ACTIONS_PROFILE and lease is not None:
                raise GuardError(
                    f"profile {profile} is leased by {lease['owner']}; {action} refused"
                )
            # A blocked account is stopped for a reason: no start/stop, not even
            # to "just look". login_required may still open the browser for the
            # human login; automation stays blocked by check_action.
            if row["state"] == "blocked":
                raise GuardError(
                    f"account {row['account']} is blocked; profile {action} refused"
                )
            return {"ok": True, "managed": True, "profile": profile, "action": action}


def _json(obj: object) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="session_guard")
    parser.add_argument("--db", default=str(DEFAULT_DB))
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("register")
    p.add_argument("--account", required=True)
    p.add_argument("--profile", default="")
    p.add_argument("--context", default="",
                   help="browser context in the shared browser instead of an own profile")
    p.add_argument("--label", default="")
    p.add_argument("--kind", choices=("user", "bot"), default="user")

    p = sub.add_parser("bind-context")
    p.add_argument("--account", required=True)
    p.add_argument("--context", required=True)

    p = sub.add_parser("status")
    p.add_argument("--account", default="")

    p = sub.add_parser("acquire")
    p.add_argument("--account", required=True)
    p.add_argument("--owner", required=True)
    p.add_argument("--purpose", default="")
    p.add_argument("--ttl", type=int, default=LEASE_SECONDS)

    p = sub.add_parser("release")
    p.add_argument("--account", required=True)
    p.add_argument("--owner", required=True)
    p.add_argument("--outcome", choices=("ok", "auth_failure", "human_required"),
                   default="ok")

    p = sub.add_parser("auth-failure")
    p.add_argument("--account", required=True)
    p.add_argument("--actor", default="agent")
    p.add_argument("--reason", default="401")

    p = sub.add_parser("human-ready")
    p.add_argument("--account", required=True)
    p.add_argument("--note", default="human logged in")

    p = sub.add_parser("block")
    p.add_argument("--account", required=True)
    p.add_argument("--reason", required=True)

    p = sub.add_parser("check-action")
    p.add_argument("--account", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--owner", default="")

    p = sub.add_parser("profile-action")
    p.add_argument("--profile", required=True)
    p.add_argument("--action", required=True)

    args = parser.parse_args(argv)
    guard = Guard(args.db)
    try:
        if args.cmd == "register":
            result = guard.register(
                args.account, args.profile, args.label, args.kind, args.context
            )
        elif args.cmd == "bind-context":
            result = guard.bind_context(args.account, args.context)
        elif args.cmd == "status":
            result = guard.status(args.account or None)
        elif args.cmd == "acquire":
            result = guard.acquire(args.account, args.owner, args.purpose, args.ttl)
        elif args.cmd == "release":
            result = guard.release(args.account, args.owner, args.outcome)
        elif args.cmd == "auth-failure":
            result = guard.auth_failure(args.account, args.actor, args.reason)
        elif args.cmd == "human-ready":
            result = guard.human_ready(args.account, note=args.note)
        elif args.cmd == "block":
            result = guard.block(args.account, args.reason)
        elif args.cmd == "check-action":
            result = guard.check_action(args.account, args.action, args.owner)
        elif args.cmd == "profile-action":
            result = guard.profile_action(args.profile, args.action)
        else:
            raise GuardError("unknown command")
    except GuardError as exc:
        _json({"ok": False, "error": str(exc)})
        return 2
    _json(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
