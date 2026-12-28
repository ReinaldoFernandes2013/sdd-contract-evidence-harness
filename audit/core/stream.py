"""Flow A (research R10): portal session -> capture ticket -> WebSocket stream.

Only the opening of the channel is covered. It says nothing about liveness (FR-001).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import websocket

from audit.core.api import NotVerifiable, safe_json
from audit.core.config import AuditConfig
from audit.core.evidence import CURRENT
from audit.core.hashing import sha256_text
from audit.core.http import AuditHTTP, RequestSpec
from audit.core.models import Exchange, StreamTicket

CLOSE_GRACE_S = 3.0


@dataclass
class IssuedTicket:
    value: str = field(repr=False)
    model: StreamTicket


@dataclass
class ChannelResult:
    """`opened`: handshake 101 and the server did not close the channel within the grace period."""

    status: int
    opened: bool
    close_code: int | None = None

    def describe(self) -> str:
        if self.opened:
            return "canal aberto (HTTP 101)"
        closed = f", fechado pelo servidor (código {self.close_code})" if self.status == 101 else ""
        return f"canal recusado (HTTP {self.status}{closed})"


class PortalStream:
    def __init__(self, cfg: AuditConfig, http: AuditHTTP) -> None:
        self.cfg = cfg
        self.http = http

    def _portal_headers(self) -> dict[str, str]:
        portal = self.cfg.portal
        headers = {"Origin": portal["origin"], "Referer": portal["origin"] + "/"}
        if portal.get("user_agent"):
            headers["User-Agent"] = portal["user_agent"]
        return headers

    # ------------------------------------------------------------------ ticket
    def request_ticket(self) -> httpx.Response:
        headers = {
            **self._portal_headers(),
            "Authorization": f"Bearer {self.cfg.portal_jwt}",
            "Accept": "application/json, text/plain, */*",
        }
        return self.http.send(RequestSpec(method="POST", url=self.cfg.portal["ticket_url"], headers=headers, json={}))

    def parse_ticket(self, resp: httpx.Response) -> IssuedTicket:
        """AssertionError when a 200 response does not carry a usable ticket."""
        body = safe_json(resp)
        assert isinstance(body, dict), "resposta do ticket não é um objeto JSON"
        value, url, expires = body.get("ticket"), body.get("url"), body.get("expiresIn")
        assert isinstance(value, str) and value, "ticket ausente na resposta"
        assert isinstance(expires, (int, float)) and not isinstance(expires, bool) and expires > 0, (
            "expiresIn ausente ou inválido"
        )
        parts = urlsplit(url if isinstance(url, str) else "")
        assert parts.scheme == "wss", f"canal sem TLS ou url ausente (esquema '{parts.scheme}')"
        api_host = urlsplit(self.cfg.api_base).hostname
        assert parts.hostname == api_host, f"canal em host inesperado: {parts.hostname} (esperado {api_host})"
        model = StreamTicket(value_sha256=sha256_text(value), expires_in=expires, stream_url=url)
        _observe(f"ticket emitido: sha256:{model.value_sha256} expires_in={expires}s stream_url={model.stream_url}")
        return IssuedTicket(value=value, model=model)

    def issue(self) -> IssuedTicket:
        """Fresh ticket as a precondition: any failure means the case was not executed."""
        resp = self.request_ticket()
        if resp.status_code != 200:
            raise NotVerifiable(f"emissão do ticket falhou: HTTP {resp.status_code}")
        try:
            return self.parse_ticket(resp)
        except AssertionError as exc:
            raise NotVerifiable(f"emissão do ticket falhou: {exc}") from exc

    # ------------------------------------------------------------------ channel
    def open(self, ticket: IssuedTicket, *, timeout: float = 10, grace: float = CLOSE_GRACE_S) -> ChannelResult:
        url = f"{ticket.model.stream_url}?ticket={quote(ticket.value, safe='')}"
        headers = {**self._portal_headers(), "Authorization": f"Bearer {ticket.value}"}
        extra = [f"{k}: {v}" for k, v in headers.items() if k != "Origin"]
        t0 = time.perf_counter()
        try:
            ws = websocket.create_connection(url, timeout=timeout, origin=headers["Origin"], header=extra,
                                             redirect_limit=0)
        except websocket.WebSocketBadStatusException as exc:
            result = ChannelResult(status=exc.status_code, opened=False)
            body = (exc.resp_body or b"").decode("utf-8", errors="replace")
            self._record(url, headers, result, dict(exc.resp_headers or {}), body, t0)
            return result
        except (websocket.WebSocketException, OSError) as exc:
            # `from None` and type only: the message/traceback could carry the URL with the ticket
            _observe(f"erro de transporte no WebSocket: {type(exc).__name__}")
            raise NotVerifiable(f"canal não alcançado: {type(exc).__name__}") from None
        try:
            closed, code, messages = _wait_close(ws, grace)
            result = ChannelResult(status=ws.getstatus(), opened=not closed, close_code=code)
            self._record(url, headers, result, dict(ws.getheaders() or {}),
                         {"messages": messages, "close_code": code}, t0)
            return result
        finally:
            ws.close(timeout=2)

    @staticmethod
    def _record(url: str, headers: dict[str, str], result: ChannelResult, resp_headers: dict[str, Any],
                body: Any, t0: float) -> None:
        sess = CURRENT.get()
        if sess is not None:
            sess.add_exchange(Exchange(
                method="GET", url=url, request_headers=headers, status=result.status,
                response_headers={str(k): str(v) for k, v in resp_headers.items()}, response_body=body,
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            ))
            sess.observe(result.describe())


def _observe(text: str) -> None:
    sess = CURRENT.get()
    if sess is not None:
        sess.observe(text)


def _wait_close(ws: websocket.WebSocket, grace: float) -> tuple[bool, int | None, list[Any]]:
    """Some servers accept the handshake and refuse right after, with a close frame."""
    messages: list[Any] = []
    deadline = time.monotonic() + grace
    while (left := deadline - time.monotonic()) > 0:
        ws.settimeout(left)
        try:
            opcode, data = ws.recv_data(control_frame=True)
        except websocket.WebSocketTimeoutException:
            break
        except (websocket.WebSocketConnectionClosedException, OSError):
            return True, None, messages
        if opcode == websocket.ABNF.OPCODE_CLOSE:
            return True, int.from_bytes(data[:2], "big") if len(data) >= 2 else None, messages
        if opcode == websocket.ABNF.OPCODE_TEXT and len(messages) < 5:
            text = data.decode("utf-8", errors="replace")
            messages.append(_decode(text))
    return False, None, messages


def _decode(text: str) -> Any:
    try:
        return json.loads(text)  # decoded so that masking works by key
    except ValueError:
        return text
