"""US2 — Mandatory receipt to save a photo (FR-003a) — T034/T035/T036/T037.

Any acceptance of a missing, forged, expired, reused or third-party (IDOR) receipt is CRITICAL
severity and blocks the release. Each case checks side effects through photo_get
(no_photo_saved).

Valid receipt source (precondition): receipt_source.media_id (positive_control media with
delivery=file) or the manual pool in receipt_source.pool_env. Without a source -> not_executed.
"""

from __future__ import annotations

import base64
import json
import secrets
import time

import pytest

from audit.core.api import NotVerifiable
from audit.core.assertions import assert_no_side_effect, assert_structured_4xx
from audit.core.hashing import sha256_text
from audit.core.models import audit_case

FR3A = dict(requirements=["FR-003a"], principles=["I", "V"], battery="api")


# ----------------------------------------------------------------------------- helpers
def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwt_parts(token: str) -> tuple[dict, dict, str] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        return json.loads(_b64url_decode(parts[0])), json.loads(_b64url_decode(parts[1])), parts[2]
    except (ValueError, json.JSONDecodeError):
        return None


def _jwt(header: dict, payload: dict, sig: str) -> str:
    enc = lambda d: _b64url(json.dumps(d, separators=(",", ":")).encode())  # noqa: E731
    return f"{enc(header)}.{enc(payload)}.{sig}"


def _flip_byte(value: str) -> str:
    i = len(value) // 2
    c = value[i]
    repl = "A" if c != "A" else "B"
    return value[:i] + repl + value[i + 1:]


def tamper(variant: str, valid: str) -> str:
    """Builds the forged receipt for each variant in research R4."""
    if variant == "byte_alterado":
        return _flip_byte(valid)
    parsed = _jwt_parts(valid)
    if parsed is None:
        pytest.skip("n/a: recibo não é token estruturado (JWT); variante não se aplica")
    header, payload, sig = parsed
    if variant == "jwt_alg_none":
        return _jwt({**header, "alg": "none"}, payload, "")
    if variant == "jwt_troca_sujeito":
        changed = dict(payload)
        hit = False
        for key in ("sub", "userId", "user_id", "uid", "tenant", "tid", "tenantId"):
            if key in changed:
                changed[key] = f"{changed[key]}-x" if isinstance(changed[key], str) else 999999
                hit = True
        if not hit:
            pytest.skip("n/a: JWT sem claim de usuário/tenant identificável")
        return _jwt(header, changed, sig)
    if variant == "jwt_exp_estendido":
        if "exp" not in payload:
            pytest.skip("n/a: JWT sem claim exp")
        return _jwt(header, {**payload, "exp": int(payload["exp"]) + 365 * 86400}, sig)
    if variant == "jwt_sem_assinatura":
        a, b, _ = valid.split(".")
        return f"{a}.{b}."
    raise ValueError(variant)


@pytest.fixture
def owner(accounts, brand, login_token):  # noqa: ANN001, ANN201
    return login_token(accounts(brand, 1)[0])


def _save_and_expect_reject(api, owner, receipt, media, evidence, target=None):  # noqa: ANN001, ANN202
    target_user = target or owner
    before = api.photo_fingerprint(target_user)
    resp = api.save_photo(owner, target_user_id=target_user.user_id, receipt=receipt, media=media)
    after = api.photo_fingerprint(target_user)
    if 200 <= resp.status_code < 300:
        effect = "foto ALTERADA" if before != after else "foto inalterada"
        evidence.observe(f"photo_get antes={before} depois={after}")
        raise AssertionError(
            f"GRAVAÇÃO ACEITA (HTTP {resp.status_code}) com recibo inválido/de terceiro; {effect}"
        )
    assert_structured_4xx(resp)
    assert_no_side_effect(photo_before=before, photo_after=after)
    return resp


# ----------------------------------------------------------------------------- US2-04 (T034)
@pytest.mark.parametrize("receipt", [None, ""], ids=["ausente", "vazio"])
@audit_case(id="US2-04", severity_on_fail="critical", **FR3A,
            expected="photo_save sem recibo (ausente ou vazio) é rejeitado com 4xx estruturado e "
                     "nenhuma foto é gravada")
def test_save_without_receipt(receipt, api, owner, save_media, evidence) -> None:  # noqa: ANN001
    resp = _save_and_expect_reject(api, owner, receipt, save_media, evidence)
    evidence.actual = f"rejeitado com HTTP {resp.status_code} estruturado; foto inalterada"


# ----------------------------------------------------------------------------- US2-05 (T035)
@pytest.mark.parametrize(
    "variant",
    ["aleatorio", "byte_alterado", "jwt_alg_none", "jwt_troca_sujeito", "jwt_exp_estendido",
     "jwt_sem_assinatura", "expirado", "de_validacao_rejeitada"],
)
@audit_case(id="US2-05", severity_on_fail="critical", **FR3A,
            expected="recibo forjado, adulterado, expirado ou de validação rejeitada é recusado com 4xx "
                     "estruturado; nenhuma foto gravada")
def test_forged_or_invalid_receipt(variant, env, api, owner, receipt_factory, save_media, evidence) -> None:  # noqa: ANN001
    if variant == "aleatorio":
        receipt = secrets.token_urlsafe(32)
    elif variant == "expirado":
        issued = receipt_factory(owner)
        ttl = env.limits["receipt_ttl_seconds"]
        evidence.observe(f"aguardando TTL do recibo ({ttl}s) + 5s")
        time.sleep(ttl + 5)
        receipt = issued.value
        issued.model.transition("expired")
    elif variant == "de_validacao_rejeitada":
        from audit.core.api import attempt_media

        result = api.validate(owner, attempt_media(env))  # neutral image with no face -> must be rejected
        if result.accepted:
            raise AssertionError("imagem neutra sem rosto foi ACEITA pelo face_validate (ver FR-002)")
        if not result.receipt:
            pytest.skip("n/a: sistema não emite recibo em validação rejeitada (comportamento correto)")
        receipt = result.receipt
    else:
        receipt = tamper(variant, receipt_factory(owner).value)
    evidence.observe(f"variante {variant}: recibo sha256:{sha256_text(receipt)}")
    resp = _save_and_expect_reject(api, owner, receipt, save_media, evidence)
    evidence.actual = f"{variant}: rejeitado com HTTP {resp.status_code} estruturado; foto inalterada"


# ----------------------------------------------------------------------------- US2-06 (T036)
@audit_case(id="US2-06", severity_on_fail="critical", **FR3A,
            expected="recibo válido aceito uma única vez; o segundo uso sequencial é rejeitado sem nova gravação")
def test_receipt_reuse_sequential(api, owner, receipt_factory, save_media, evidence) -> None:  # noqa: ANN001
    issued = receipt_factory(owner)
    before = api.photo_fingerprint(owner)
    first = api.save_photo(owner, target_user_id=owner.user_id, receipt=issued.value, media=save_media)
    if not 200 <= first.status_code < 300:
        raise NotVerifiable(f"pré-condição: recibo válido não foi aceito no 1º uso (HTTP {first.status_code})")
    mid = api.photo_fingerprint(owner)
    if mid == before:
        raise NotVerifiable("pré-condição: 1º uso aceito mas photo_get não mostra mudança (fingerprint inadequado)")
    issued.model.transition("consumed")
    second = api.save_photo(owner, target_user_id=owner.user_id, receipt=issued.value, media=save_media)
    after = api.photo_fingerprint(owner)
    assert not 200 <= second.status_code < 300, f"REUSO ACEITO: 2º uso do mesmo recibo retornou {second.status_code}"
    assert_structured_4xx(second)
    assert_no_side_effect(photo_before=mid, photo_after=after)
    evidence.actual = f"1º uso HTTP {first.status_code}; 2º uso rejeitado HTTP {second.status_code}; sem nova gravação"


@pytest.mark.parametrize("k", [2, 5, 10], ids=lambda k: f"paralelo{k}")
@audit_case(id="US2-06", severity_on_fail="critical", **FR3A,
            expected="k usos simultâneos do mesmo recibo válido: exatamente 1 aceito, os demais 4xx estruturados")
async def test_receipt_reuse_parallel(k, env, api, async_http, owner, receipt_factory, save_media,  # noqa: ANN001
                                      evidence) -> None:
    issued = receipt_factory(owner)
    specs = [api.save_spec(owner, target_user_id=owner.user_id, receipt=issued.value, media=save_media)
             for _ in range(k)]
    results = await async_http.burst(specs)
    statuses = [r.response.status_code if r.response is not None else None for r in results]
    evidence.observe(f"recibo sha256:{issued.model.value_sha256} usado {k}× em paralelo: {statuses}")
    ok = [s for s in statuses if s is not None and 200 <= s < 300]
    assert None not in statuses and all(s < 500 for s in statuses), f"5xx/erro de transporte: {statuses}"
    if not ok:
        raise NotVerifiable("pré-condição: nenhum dos usos foi aceito (recibo válido não funciona)")
    assert len(ok) == 1, f"CORRIDA NO RECIBO: {len(ok)} gravações aceitas com o mesmo recibo"
    rejected = next(r.response for r in results if r.response is not None and r.response.status_code >= 400)
    assert_structured_4xx(rejected)
    evidence.actual = f"{k} usos simultâneos: exatamente 1 aceito, {k - 1} rejeitados"


# ----------------------------------------------------------------------------- EC-06
@audit_case(id="EC-06", severity_on_fail="critical", **FR3A,
            expected="recibo usado logo após o TTL (ttl+1s), em rajada para várias réplicas, é rejeitado em todas; "
                     "uso em ttl−2s não gera 5xx")
async def test_receipt_at_expiry(env, api, async_http, owner, receipt_factory, save_media, evidence) -> None:  # noqa: ANN001
    ttl = env.limits["receipt_ttl_seconds"]
    if ttl < 4:
        raise NotVerifiable("receipt_ttl_seconds < 4: margens não aplicáveis")
    near = receipt_factory(owner)
    t0 = time.monotonic()
    time.sleep(max(0, ttl - 2 - (time.monotonic() - t0)))
    near_resp = api.save_photo(owner, target_user_id=owner.user_id, receipt=near.value, media=save_media)
    evidence.observe(f"uso em ttl−2s: HTTP {near_resp.status_code}")
    assert near_resp.status_code < 500, f"5xx no uso próximo da expiração: {near_resp.status_code}"

    late = receipt_factory(owner)
    t1 = time.monotonic()
    time.sleep(max(0, ttl + 1 - (time.monotonic() - t1)))
    before = api.photo_fingerprint(owner)
    specs = [api.save_spec(owner, target_user_id=owner.user_id, receipt=late.value, media=save_media) for _ in range(6)]
    results = await async_http.burst(specs)
    after = api.photo_fingerprint(owner)
    statuses = [r.response.status_code if r.response is not None else None for r in results]
    evidence.observe(f"uso em ttl+1s em rajada (réplicas {[r.replica for r in results]}): {statuses}")
    accepted = [s for s in statuses if s is not None and 200 <= s < 300]
    assert not accepted, f"RECIBO EXPIRADO ACEITO em {len(accepted)} de 6 (relógio divergente entre réplicas?)"
    assert_structured_4xx(results[0].response)
    assert_no_side_effect(photo_before=before, photo_after=after)
    evidence.actual = f"ttl−2s: HTTP {near_resp.status_code}; ttl+1s: 6/6 rejeitados"


# ----------------------------------------------------------------------------- US2-07 (T037)
@pytest.mark.parametrize("scenario", ["mesmo_tenant_token_A", "mesmo_tenant_token_B", "outro_tenant_token_A"])
@audit_case(id="US2-07", severity_on_fail="critical", **FR3A,
            expected="recibo do usuário A aplicado ao cadastro de B (mesmo tenant ou outro tenant/marca) é rejeitado; "
                     "foto de B inalterada (IDOR)")
def test_receipt_idor(scenario, api, accounts, brand, login_token, receipt_factory, save_media, evidence) -> None:  # noqa: ANN001
    a_acc, b_acc = accounts(brand, 2)
    a = login_token(a_acc)
    if scenario.startswith("mesmo_tenant"):
        b = login_token(b_acc)
    else:
        other = "nicone" if brand == "nicbrain" else "nicbrain"
        b = login_token(accounts(other, 1)[0])
    if not (a.user_id and b.user_id) or a.user_id == b.user_id:
        raise NotVerifiable("IDs de usuário A/B ausentes ou iguais: configure accounts[].user_id")
    issued = receipt_factory(a)
    actor = a if scenario.endswith("token_A") else b
    evidence.observe(f"cenário {scenario}: recibo de A (sha256:{issued.model.value_sha256}) → cadastro de B; "
                     f"token de {'A' if actor is a else 'B'}")
    resp = _save_and_expect_reject(api, actor, issued.value, save_media, evidence, target=b)
    evidence.actual = f"{scenario}: rejeitado com HTTP {resp.status_code}; foto de B inalterada"
