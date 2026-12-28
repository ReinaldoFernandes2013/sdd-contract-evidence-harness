"""US4-08 / EC-13 — Flow A: portal session -> capture ticket -> WebSocket (research R10) — T066/T067.

Proves only that the channel opens (or is refused). Liveness (FR-001) is NOT covered here.
Run with `--env homolog` and the portal session JWT in the variable named by `portal.jwt_env`.
"""

from __future__ import annotations

import time

import pytest

from audit.core.api import NotVerifiable
from audit.core.models import audit_case
from audit.core.stream import ChannelResult, PortalStream

FLOW_A = dict(requirements=["FR-005a"], principles=["I", "V"], battery="api", severity_on_fail="high")
MAX_WAIT_S = 300


@pytest.fixture
def portal(env, http, brand) -> PortalStream:  # noqa: ANN001
    if brand != env.portal["brand"]:
        pytest.skip(f"n/a: portal configurado só para {env.portal['brand']}")
    return PortalStream(env, http)


def _require_open(result: ChannelResult, what: str) -> None:
    if not result.opened:
        raise NotVerifiable(f"pré-condição: {what} não abriu o canal: {result.describe()}")


def _assert_refused(result: ChannelResult, what: str) -> None:
    assert not result.opened, f"{what} ACEITO: {result.describe()}"
    if result.status == 429 or result.status >= 500:
        raise NotVerifiable(f"recusa inconclusiva para {what}: {result.describe()}")


# ----------------------------------------------------------------------------- US4-08 (T066)
@audit_case(id="US4-08", **FLOW_A,
            expected="a sessão do portal emite um ticket de captura (HTTP 200) e o ticket abre o canal "
                     "WebSocket no host do Face Gate")
def test_face_gate_ticket_and_stream_handshake(portal, evidence) -> None:  # noqa: ANN001
    resp = portal.request_ticket()
    if resp.status_code in (401, 403):
        raise NotVerifiable(f"emissão recusada (HTTP {resp.status_code}): JWT expirado ou bloqueio do WAF")
    assert resp.status_code == 200, f"emissão do ticket: HTTP {resp.status_code}"
    ticket = portal.parse_ticket(resp)
    result = portal.open(ticket)
    assert result.opened, f"ticket recém-emitido não abriu o canal: {result.describe()}"
    evidence.actual = f"ticket emitido (expires_in={ticket.model.expires_in:g}s); {result.describe()}"


# ----------------------------------------------------------------------------- EC-13 (T067)
@pytest.mark.parametrize("variant", ["reutilizado", "expirado"])
@audit_case(id="EC-13", **FLOW_A,
            expected="ticket de captura já usado, ou usado após expires_in, é recusado na abertura do canal")
def test_ticket_reuse_and_expiry(variant, portal, evidence) -> None:  # noqa: ANN001
    ticket = portal.issue()
    if variant == "reutilizado":
        _require_open(portal.open(ticket), "o 1º uso do ticket")
        result = portal.open(ticket)
        _assert_refused(result, "ticket reutilizado")
        evidence.actual = f"1º uso abriu o canal; 2º uso: {result.describe()}"
        return
    wait = ticket.model.expires_in + 3
    if wait > MAX_WAIT_S:
        raise NotVerifiable(f"expires_in={ticket.model.expires_in:g}s acima do limite de espera do teste")
    time.sleep(wait)
    result = portal.open(ticket)
    _assert_refused(result, "ticket expirado")
    # control: a fresh ticket still opens, so the refusal comes from the expiry and not from a WAF/session block
    _require_open(portal.open(portal.issue()), "o ticket de controle")
    evidence.actual = f"após {wait:g}s: {result.describe()}; ticket novo de controle abriu o canal"
