"""Host policy: which hosts are public and which scopes a host belongs to."""

from __future__ import annotations

from .config import Config


class ConfigPolicy:
    """Policy read from the seed-file host map held on Config."""

    def __init__(self, cfg: Config):
        self.cfg = cfg

    def is_public(self, host: str) -> bool:
        return self.cfg.is_public(host)

    def scopes_for(self, host: str) -> set[str]:
        scope = self.cfg.scope_for(host)
        return set() if scope == "*" else {scope}

    def scopes_for_regex(self, regex: str) -> set[str]:
        return set()
