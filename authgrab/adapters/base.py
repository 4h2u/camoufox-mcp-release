"""Basis fuer modular konfigurierbare Seiten-Adapter."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SiteAdapter:
    name: str
    domains: tuple[str, ...]
    token_keys: tuple[str, ...] = ("token",)
    strategies: tuple[str, ...] = ("local_storage",)
    login_url: str = ""
    cookie_domains: tuple[str, ...] = field(default_factory=tuple)

    def matches(self, host: str) -> bool:
        host = host.lower().lstrip(".")
        return any(
            host == domain.lstrip(".") or host.endswith("." + domain.lstrip("."))
            for domain in self.domains
        )

    def cookie_scope(self) -> tuple[str, ...]:
        return self.cookie_domains or self.domains

    @classmethod
    def from_config(cls, entry: dict) -> "SiteAdapter":
        name = str(entry.get("name") or "").strip()
        domains = tuple(str(item) for item in entry.get("domains") or [] if str(item).strip())
        if not name or not domains:
            raise ValueError("name und domains sind Pflicht")
        return cls(
            name=name,
            domains=domains,
            token_keys=tuple(str(item) for item in entry.get("token_keys") or ["token"]),
            strategies=tuple(str(item) for item in entry.get("strategies") or ["local_storage"]),
            login_url=str(entry.get("login_url") or ""),
            cookie_domains=tuple(str(item) for item in entry.get("cookie_domains") or []),
        )
