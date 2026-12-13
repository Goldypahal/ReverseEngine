import logging
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("reversescope.scope_proxy")


class ScopeEnforcingProxy:
    """Enforces SR-02: network probes may only reach hosts in investigation scope; blocks are logged."""

    def __init__(self, scope_hosts: list[str], rate_limit_rps: float = 2.0):
        self.allowed_hosts = {h.lower() for h in scope_hosts}
        self.rate_limit_rps = max(0.1, rate_limit_rps)
        self.blocked_log: list[dict[str, Any]] = []

    def is_allowed(self, url: str) -> tuple[bool, str]:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        host = (parsed.hostname or "").lower()
        if not host or host not in self.allowed_hosts:
            msg = f"Blocked by SR-02 scope proxy: host '{host}' not in {sorted(self.allowed_hosts)}"
            self.blocked_log.append({"url": url, "host": host, "reason": msg})
            logger.warning(msg)
            return False, msg
        return True, ""

    def forward(self, method: str, url: str, headers: dict[str, str] | None = None, body: str | None = None) -> dict[str, Any]:
        ok, err = self.is_allowed(url)
        if not ok:
            return {"blocked": True, "status_code": 403, "error": err}
        with httpx.Client(timeout=10.0) as client:
            resp = client.request(method, url, headers=headers or {}, content=body or None)
            return {
                "blocked": False,
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text,
            }
