"""T066/T067: PortalStream against a local WebSocket server (no environment needed)."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

from audit.core.api import NotVerifiable
from audit.core.config import AuditConfig, ConfigError, load_config
from audit.core.evidence import EvidenceSession, verify
from audit.core.http import AuditHTTP
from audit.core.models import AuditCase, StreamTicket
from audit.core.stream import IssuedTicket, PortalStream

TICKET = "tk_opaque+value/9f8e7d6c5b4a"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEyMyJ9.c2lnbmF0dXJlLXNlY3JldA"


@pytest.fixture
def cfg(monkeypatch: pytest.MonkeyPatch) -> AuditConfig:
    monkeypatch.setenv("AUDIT_TEST_JWT", JWT)
    data = load_config("config/homolog.example.yaml").data
    data["portal"]["jwt_env"] = "AUDIT_TEST_JWT"
    return AuditConfig(data)


@pytest.fixture
def ws_server() -> Iterator[Callable[[str], str]]:
    """One connection per server. mode: open | refuse (HTTP 403) | close (101 + close 1008)."""
    socks: list[socket.socket] = []
    done = threading.Event()

    def _serve(sock: socket.socket, mode: str) -> None:
        conn, _ = sock.accept()
        with conn:
            raw = b""
            while b"\r\n\r\n" not in raw:
                raw += conn.recv(4096)
            if mode == "refuse":
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied")
                return
            lines = raw.split(b"\r\n")
            key = next(ln.split(b": ", 1)[1] for ln in lines if ln.lower().startswith(b"sec-websocket-key"))
            accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            if mode == "close":
                conn.sendall(b"\x88\x02" + (1008).to_bytes(2, "big"))
            done.wait(3)

    def _start(mode: str) -> str:
        sock = socket.create_server(("127.0.0.1", 0))
        socks.append(sock)
        threading.Thread(target=_serve, args=(sock, mode), daemon=True).start()
        return f"ws://127.0.0.1:{sock.getsockname()[1]}/v1/stream"

    yield _start
    done.set()
    for s in socks:
        s.close()


def _ticket(url: str) -> IssuedTicket:
    return IssuedTicket(TICKET, StreamTicket(value_sha256="a" * 64, expires_in=60, stream_url=url))


def _portal(cfg: AuditConfig, status: int = 200, body: object = None) -> PortalStream:
    http = AuditHTTP(cfg)
    http.client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(status, json=body)))
    return PortalStream(cfg, http)


@pytest.mark.parametrize(
    ("mode", "status", "opened", "code"),
    [("open", 101, True, None), ("refuse", 403, False, None), ("close", 101, False, 1008)],
)
def test_channel_result(cfg, ws_server, mode, status, opened, code) -> None:  # noqa: ANN001
    result = _portal(cfg).open(_ticket(ws_server(mode)), grace=0.3)
    assert (result.status, result.opened, result.close_code) == (status, opened, code)


def test_unreachable_channel_is_not_verifiable(cfg) -> None:  # noqa: ANN001
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    with pytest.raises(NotVerifiable) as exc:
        _portal(cfg).open(_ticket(f"ws://127.0.0.1:{port}/v1/stream"), timeout=5)
    assert TICKET not in str(exc.value)


def test_evidence_never_has_ticket_or_jwt(cfg, ws_server, tmp_path: Path) -> None:  # noqa: ANN001
    case = AuditCase(id="US4-08", requirements=["FR-005a"], principles=["I"], battery="api",
                     severity_on_fail="high", expected="abre")
    portal = _portal(cfg, 200, {"ticket": TICKET, "expiresIn": 60, "url": "wss://api.homolog.example.invalid/v1/stream"})
    with EvidenceSession(evidence_root=tmp_path, environment="t", build="1", case=case, auditor="qa") as sess:
        issued = portal.issue()
        portal.open(_ticket(ws_server("open")), grace=0.2)
        sess.observe(f"url wss://h/v1/stream?ticket={TICKET}")
        out = sess.finalize("pass", "ok")
    assert TICKET not in repr(issued)
    for f in out.iterdir():
        text = f.read_text(encoding="utf-8")
        assert TICKET not in text and "opaque" not in text and JWT not in text, f.name
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    assert meta["verdict"] == "pass" and [r["status"] for r in meta["requests"]] == [200, 101]
    assert verify(tmp_path, "t", "1")["secrets"] == []


@pytest.mark.parametrize("url", ["ws://api.homolog.example.invalid/v1/stream", "wss://outro.example.invalid/x", None])
def test_unexpected_stream_url_rejected(cfg, url) -> None:  # noqa: ANN001
    portal = _portal(cfg, 200, {"ticket": TICKET, "expiresIn": 60, "url": url})
    with pytest.raises(AssertionError):
        portal.parse_ticket(portal.request_ticket())


def test_missing_jwt_blocks_case(cfg, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.delenv("AUDIT_TEST_JWT")
    with pytest.raises(ConfigError):
        _portal(cfg).request_ticket()
