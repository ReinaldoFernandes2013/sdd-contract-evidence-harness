"""API battery fixtures: attempt counter, attempt builder and valid receipt factory."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
import pytest

from audit.core.api import FaceGateAPI, NotVerifiable, Session, attempt_media
from audit.core.config import AuditConfig, ConfigError
from audit.core.evidence import CURRENT
from audit.core.hashing import sha256_text
from audit.core.http import RequestSpec
from audit.core.limits import CounterGuard
from audit.core.models import Attempt, ValidationReceipt, classify_attempt


# ----------------------------------------------------------------------------- counter
@pytest.fixture(scope="session")
def counter_guard(env: AuditConfig) -> CounterGuard:
    return CounterGuard(env)


# ----------------------------------------------------------------------------- attempts
@pytest.fixture
def attempt_spec(env: AuditConfig, api: FaceGateAPI) -> Callable[[Session], RequestSpec]:
    """Request that counts as one attempt against the limited endpoint (limits.attempt_endpoint)."""
    target = env.limits["attempt_endpoint"]
    media = attempt_media(env)

    def _build(session: Session) -> RequestSpec:
        if target == "face_validate":
            return api.validate_spec(session, media)
        if target == "login":
            ep = env.endpoint("login")
            payload = {ep.opt("username_field", "username"): session.account.username,
                       ep.opt("password_field", "password"): "senha-incorreta-auditoria"}
            spec = RequestSpec(method=ep.method, url=ep.path)
            if ep.opt("body", "json") == "form":
                spec.data = payload
            else:
                spec.json = payload
            return spec
        raise NotVerifiable(f"attempt_endpoint '{target}' não suportado (use face_validate ou login)")

    return _build


@pytest.fixture
def to_attempt(env: AuditConfig) -> Callable[[httpx.Response | None, Session], Attempt]:
    lim = env.limits

    def _conv(resp: httpx.Response | None, session: Session, replica: str = "unknown") -> Attempt:
        if resp is None:
            return Attempt(user=session.user_id, client_ip_real=env.client_public_ip,
                           timestamp=datetime.now(UTC), replica=replica, outcome="error", status=599)
        try:
            body = resp.json()
        except ValueError:
            body = None
        outcome = classify_attempt(resp.status_code, body, lim["rate_limited_status"], lim.get("rate_limited_code"))
        header = env.replicas.get("replica_header")
        rep = replica if replica != "unknown" else (resp.headers.get(header, "unknown") if header else "unknown")
        return Attempt(user=session.user_id, client_ip_real=env.client_public_ip, timestamp=datetime.now(UTC),
                       replica=rep, outcome=outcome, status=resp.status_code)

    return _conv


# ----------------------------------------------------------------------------- receipts
@dataclass
class IssuedReceipt:
    value: str
    model: ValidationReceipt


@pytest.fixture(scope="session")
def _receipt_pool(env: AuditConfig) -> list[str]:
    env_name = env.receipt_source.get("pool_env")
    raw = os.environ.get(env_name, "") if env_name else ""
    return [r.strip() for r in raw.split(",") if r.strip()]


@pytest.fixture
def receipt_factory(env: AuditConfig, api: FaceGateAPI, _receipt_pool: list[str]) -> Callable[[Session], IssuedReceipt]:
    """Fresh valid receipt (single use). Source: receipt_source.media_id (positive_control
    media submitted to face_validate) or the manual pool in receipt_source.pool_env."""

    def _issue(session: Session) -> IssuedReceipt:
        media_id = env.receipt_source.get("media_id")
        value: str | None = None
        if media_id:
            from audit.core.media import load_manifest

            try:
                item = load_manifest().get(media_id)
            except ConfigError as exc:
                raise NotVerifiable(str(exc)) from exc
            if item.pending:
                raise NotVerifiable(f"receipt_source.media_id {media_id} pendente no manifesto")
            result = api.validate(session, item.load())
            if not result.accepted or not result.receipt:
                raise NotVerifiable(f"pré-condição: mídia positiva {media_id} não gerou recibo (HTTP {result.status})")
            value = result.receipt
        elif _receipt_pool:
            value = _receipt_pool.pop(0)
        else:
            raise NotVerifiable("sem fonte de recibo válido: configure receipt_source.media_id ou o pool "
                                f"{env.receipt_source.get('pool_env', '(pool_env)')}")
        model = ValidationReceipt(value_sha256=sha256_text(value), user=session.user_id,
                                  tenant=env.brand(session.account.brand)["tenant"],
                                  issued_at=datetime.now(UTC), ttl=env.limits["receipt_ttl_seconds"])
        sess = CURRENT.get()
        if sess:
            sess.observe(f"recibo válido obtido: sha256:{model.value_sha256} (usuário {session.user_id})")
        return IssuedReceipt(value=value, model=model)

    return _issue


@pytest.fixture
def save_media(env: AuditConfig):  # noqa: ANN201
    return attempt_media(env)
