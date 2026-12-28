"""Support for the attempt-limit tests (FR-003, FR-004)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from audit.core.config import Account, AuditConfig
from audit.core.evidence import CURRENT
from audit.core.models import Attempt


@dataclass
class CounterGuard:
    """Makes sure every limit test starts with the counter clear: waits out the lockout/window
    since the last use of the same key (user, IP or both, per limits.key)."""

    cfg: AuditConfig
    last_use: dict[str, float] = field(default_factory=dict)

    def _keys(self, account: Account) -> list[str]:
        k = self.cfg.limits["key"]
        keys = []
        if "user" in k:
            keys.append(f"user:{account.brand}/{account.label}")
        if "ip" in k:
            keys.append("ip:self")
        return keys

    def ensure_fresh(self, account: Account) -> None:
        wait_s = max(self.cfg.limits["lockout_seconds"], self.cfg.limits["window_seconds"]) + 2
        last = max((self.last_use.get(k, 0.0) for k in self._keys(account)), default=0.0)
        remaining = last + wait_s - time.monotonic() if last else 0
        if remaining > 0:
            sess = CURRENT.get()
            if sess:
                sess.observe(f"aguardando {remaining:.0f}s para zerar o contador (bloqueio/janela)")
            time.sleep(remaining)

    def used(self, account: Account) -> None:
        now = time.monotonic()
        for k in self._keys(account):
            self.last_use[k] = now


def replica_distribution(attempts: list[Attempt]) -> dict[str, dict[str, int]]:
    dist: dict[str, dict[str, int]] = {}
    for a in attempts:
        d = dist.setdefault(a.replica, {"processed": 0, "rate_limited": 0, "error": 0})
        d[a.outcome] += 1
    return dist
