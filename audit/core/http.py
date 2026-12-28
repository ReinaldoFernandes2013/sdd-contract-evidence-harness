"""Instrumented HTTP client (sync and async) — every request/response becomes an `Exchange`
in the current evidence session (audit.core.evidence.CURRENT).

`AsyncAuditHTTP.burst` fires N requests in the same instant (research R1): every coroutine
builds its request ahead of time, waits on one `asyncio.Event`, and the event is set once,
with a pool of >= N connections already warmed up.
"""

from __future__ import annotations

import asyncio
import json as _json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from audit.core.config import AuditConfig
from audit.core.evidence import CURRENT
from audit.core.hashing import sha256_bytes
from audit.core.models import Exchange

MAX_BODY = 64 * 1024


@dataclass
class RequestSpec:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    json: Any = None
    data: dict[str, Any] | None = None
    files: dict[str, tuple[str, bytes, str]] | None = None
    params: dict[str, Any] | None = None

    def describe_body(self) -> Any:
        body: dict[str, Any] = {}
        if self.json is not None:
            body["json"] = self.json
        if self.data:
            body["form"] = dict(self.data)
        if self.files:
            body["files"] = {
                name: {
                    "filename": fn,
                    "content_type": ct,
                    "sha256": sha256_bytes(content),
                    "bytes": len(content),
                }
                for name, (fn, content, ct) in self.files.items()
            }
        return body or None

    def httpx_kwargs(self) -> dict[str, Any]:
        kw: dict[str, Any] = {"headers": self.headers}
        if self.json is not None:
            kw["json"] = self.json
        if self.data is not None:
            kw["data"] = self.data
        if self.files is not None:
            kw["files"] = self.files
        if self.params is not None:
            kw["params"] = self.params
        return kw


@dataclass
class BurstResult:
    index: int
    response: httpx.Response | None
    error: Exception | None
    sent_at: datetime
    elapsed_ms: float
    replica: str


def response_body(resp: httpx.Response) -> Any:
    ctype = resp.headers.get("content-type", "").lower()
    raw = resp.content
    if "json" in ctype:
        try:
            return resp.json()
        except ValueError:
            pass
    if ctype.startswith(("text/", "application/xml")) or "html" in ctype or "json" in ctype or not ctype:
        text = raw.decode(resp.encoding or "utf-8", errors="replace")
        return text if len(text) <= MAX_BODY else text[:MAX_BODY] + f"... <truncado, {len(text)} chars>"
    return {"sha256": sha256_bytes(raw), "bytes": len(raw), "content_type": ctype}


class _Base:
    def __init__(self, cfg: AuditConfig) -> None:
        self.cfg = cfg
        self.replica_header = cfg.replicas.get("replica_header")
        self.affinity_cookie = cfg.replicas.get("affinity_cookie")

    def url(self, path_or_url: str) -> str:
        if path_or_url.startswith(("http://", "https://")):
            return path_or_url
        return self.cfg.api_base + path_or_url

    def replica_of(self, resp: httpx.Response) -> str:
        if self.replica_header and self.replica_header in resp.headers:
            return resp.headers[self.replica_header]
        return "unknown"

    def _record(self, spec: RequestSpec, resp: httpx.Response, elapsed_ms: float, replica: str) -> Exchange:
        ex = Exchange(
            method=spec.method,
            url=str(resp.request.url) if resp.request else spec.url,
            request_headers={k: v for k, v in (resp.request.headers.items() if resp.request else spec.headers.items())},
            request_body=spec.describe_body(),
            status=resp.status_code,
            response_headers=dict(resp.headers.items()),
            response_body=response_body(resp),
            elapsed_ms=round(elapsed_ms, 2),
            replica=replica,
        )
        sess = CURRENT.get()
        if sess is not None:
            sess.add_exchange(ex)
        return ex

    @staticmethod
    def _record_error(spec: RequestSpec, exc: Exception) -> None:
        sess = CURRENT.get()
        if sess is not None:
            sess.observe(f"erro de transporte em {spec.method} {spec.url}: {type(exc).__name__}: {exc}")

    def _drop_affinity(self, client: httpx.Client | httpx.AsyncClient) -> None:
        if self.affinity_cookie:
            for c in list(client.cookies.jar):
                if c.name == self.affinity_cookie:
                    client.cookies.jar.clear(c.domain, c.path, c.name)


class AuditHTTP(_Base):
    """Synchronous client. `fresh_connections=True` disables keep-alive, so each request
    opens a new connection (spreads load across replicas behind the load balancer)."""

    def __init__(self, cfg: AuditConfig, *, fresh_connections: bool = False, timeout: float = 30) -> None:
        super().__init__(cfg)
        limits = httpx.Limits(max_keepalive_connections=0) if fresh_connections else httpx.Limits()
        self.client = httpx.Client(timeout=timeout, limits=limits, follow_redirects=False)

    def send(self, spec: RequestSpec) -> httpx.Response:
        spec.url = self.url(spec.url)
        t0 = time.perf_counter()
        try:
            resp = self.client.request(spec.method, spec.url, **spec.httpx_kwargs())
        except httpx.HTTPError as exc:
            self._record_error(spec, exc)
            raise
        elapsed = (time.perf_counter() - t0) * 1000
        self._record(spec, resp, elapsed, self.replica_of(resp))
        self._drop_affinity(self.client)
        return resp

    def request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        return self.send(RequestSpec(method=method, url=path, **kw))

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> AuditHTTP:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncAuditHTTP(_Base):
    def __init__(self, cfg: AuditConfig, *, pool: int = 100, timeout: float = 60, http2: bool = False) -> None:
        super().__init__(cfg)
        self.pool = pool
        self.client = httpx.AsyncClient(
            timeout=timeout,
            http2=http2,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=pool, max_keepalive_connections=pool),
        )

    async def send(self, spec: RequestSpec) -> httpx.Response:
        spec.url = self.url(spec.url)
        t0 = time.perf_counter()
        try:
            resp = await self.client.request(spec.method, spec.url, **spec.httpx_kwargs())
        except httpx.HTTPError as exc:
            self._record_error(spec, exc)
            raise
        self._record(spec, resp, (time.perf_counter() - t0) * 1000, self.replica_of(resp))
        self._drop_affinity(self.client)
        return resp

    async def warmup(self, path: str, n: int) -> None:
        """Opens up to n connections ahead of time (not recorded: no audit value)."""
        url = self.url(path)
        await asyncio.gather(*(self.client.get(url) for _ in range(n)), return_exceptions=True)
        self._drop_affinity(self.client)

    async def burst(self, specs: list[RequestSpec], *, warmup_path: str | None = None) -> list[BurstResult]:
        """Fires every spec at once behind a barrier. Every response is recorded."""
        n = len(specs)
        if n > self.pool:
            raise ValueError(f"pool ({self.pool}) menor que a rajada ({n}); aumente pool")
        if warmup_path:
            await self.warmup(warmup_path, n)
        gate = asyncio.Event()
        ready = 0
        all_ready = asyncio.Event()

        for s in specs:
            s.url = self.url(s.url)

        async def one(i: int, spec: RequestSpec) -> BurstResult:
            nonlocal ready
            req = self.client.build_request(spec.method, spec.url, **spec.httpx_kwargs())
            ready += 1
            if ready == n:
                all_ready.set()
            await gate.wait()
            sent = datetime.now(UTC)
            t0 = time.perf_counter()
            try:
                resp = await self.client.send(req)
                await resp.aread()
            except httpx.HTTPError as exc:
                return BurstResult(i, None, exc, sent, (time.perf_counter() - t0) * 1000, "unknown")
            return BurstResult(i, resp, None, sent, (time.perf_counter() - t0) * 1000, self.replica_of(resp))

        tasks = [asyncio.create_task(one(i, s)) for i, s in enumerate(specs)]
        await all_ready.wait()
        gate.set()
        results = await asyncio.gather(*tasks)

        spread = (max(r.sent_at for r in results) - min(r.sent_at for r in results)).total_seconds()
        sess = CURRENT.get()
        for r in results:
            if r.response is not None:
                self._record(specs[r.index], r.response, r.elapsed_ms, r.replica)
            else:
                self._record_error(specs[r.index], r.error)  # type: ignore[arg-type]
        if sess is not None:
            sess.observe(f"rajada: {n} requisições, dispersão de disparo {spread * 1000:.1f} ms")
        self._drop_affinity(self.client)
        return list(results)

    async def aclose(self) -> None:
        await self.client.aclose()


def dumps_compact(obj: Any) -> str:
    return _json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)
