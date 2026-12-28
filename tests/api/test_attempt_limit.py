"""US2 — Attempt limit shared across replicas (FR-003) — T031/T032/T033.

All cases are `destructive` (they cause lockouts): `pytest -m api --env homolog --allow-destructive`.
Every test waits for the counter to clear first (CounterGuard), which can take
`lockout_seconds` between cases.
"""

from __future__ import annotations

import time

import pytest

from audit.core.api import NotVerifiable
from audit.core.assertions import assert_structured_4xx
from audit.core.limits import replica_distribution
from audit.core.models import audit_case

FR3 = dict(requirements=["FR-003"], principles=["I", "V"], battery="api", destructive=True)


def _first_account(accounts, brand):  # noqa: ANN001, ANN202
    return accounts(brand, 1)[0]


# ----------------------------------------------------------------------------- US2-01
@audit_case(id="US2-01", severity_on_fail="high", **FR3,
            expected="N tentativas sequenciais distribuídas entre réplicas são processadas; a N+1ª recebe "
                     "erro 4xx estruturado de limite excedido")
def test_sequential_n_plus_1(env, fresh_http, accounts, brand, login_token, counter_guard,  # noqa: ANN001
                             attempt_spec, to_attempt, evidence) -> None:
    acc = _first_account(accounts, brand)
    session = login_token(acc)
    counter_guard.ensure_fresh(acc)
    n = env.limits["attempts_n"]
    attempts, last_resp = [], None
    try:
        for _ in range(n + 1):
            last_resp = fresh_http.send(attempt_spec(session))
            attempts.append(to_attempt(last_resp, session, fresh_http.replica_of(last_resp)))
    finally:
        counter_guard.used(acc)
    evidence.observe(f"distribuição por réplica: {replica_distribution(attempts)}")
    outcomes = [a.outcome for a in attempts]
    evidence.observe(f"sequência de resultados: {outcomes}")
    assert "error" not in outcomes, f"5xx durante tentativas: {[a.status for a in attempts]}"
    early = [i + 1 for i, o in enumerate(outcomes[:n]) if o == "rate_limited"]
    if early:
        raise NotVerifiable(f"bloqueio antes de N (tentativas {early}): limits.attempts_n diverge do ambiente")
    assert outcomes[n] == "rate_limited", f"tentativa N+1={n + 1} NÃO foi bloqueada (HTTP {attempts[n].status})"
    assert_structured_4xx(last_resp)
    evidence.actual = f"{n} processadas, tentativa {n + 1} bloqueada com HTTP {attempts[n].status} estruturado"


# ----------------------------------------------------------------------------- US2-02
@pytest.mark.parametrize("rep", [1, 2, 3, 4, 5], ids=lambda r: f"rep{r}")
@audit_case(id="US2-02", severity_on_fail="high", **FR3,
            expected="rajada simultânea de 3×N tentativas: no máximo N processadas, demais com erro de limite "
                     "estruturado (SC-004); repetida 5 vezes, uma violação reprova")
async def test_burst_3n(rep, env, async_http, api, accounts, brand, login_token, counter_guard,  # noqa: ANN001
                        attempt_spec, to_attempt, evidence) -> None:
    acc = _first_account(accounts, brand)
    session = login_token(acc)
    counter_guard.ensure_fresh(acc)
    n = env.limits["attempts_n"]
    specs = [attempt_spec(session) for _ in range(3 * n)]
    warm = env.endpoint("version").path if env.has_endpoint("version") else None
    try:
        results = await async_http.burst(specs, warmup_path=warm)
    finally:
        counter_guard.used(acc)
    attempts = [to_attempt(r.response, session, r.replica) for r in results]
    processed = sum(a.outcome == "processed" for a in attempts)
    limited = [r.response for r, a in zip(results, attempts, strict=True) if a.outcome == "rate_limited"]
    errors = [a.status for a in attempts if a.outcome == "error"]
    evidence.observe(f"rep {rep}: processadas={processed} bloqueadas={len(limited)} erros={errors}")
    evidence.observe(f"distribuição por réplica: {replica_distribution(attempts)}")
    assert processed <= n, f"LIMITE EXCEDIDO NA RAJADA: {processed} processadas > N={n} (corrida no contador)"
    assert not errors, f"5xx/erros de transporte na rajada: {errors}"
    if limited:
        assert_structured_4xx(limited[0])
        sigs = {(r.status_code, r.headers.get("content-type", "").split(";")[0]) for r in limited}
        assert len(sigs) == 1, f"respostas de limite heterogêneas: {sigs}"
    evidence.actual = f"rep {rep}: {processed}/{3 * n} processadas (≤ N={n}), {len(limited)} bloqueadas"


# ----------------------------------------------------------------------------- US2-03
@audit_case(id="US2-03", severity_on_fail="medium", **FR3,
            expected="após expirar o bloqueio, novas tentativas voltam a ser processadas")
def test_lockout_expires(env, fresh_http, accounts, brand, login_token, counter_guard,  # noqa: ANN001
                         attempt_spec, to_attempt, evidence) -> None:
    acc = _first_account(accounts, brand)
    session = login_token(acc)
    counter_guard.ensure_fresh(acc)
    n, lockout = env.limits["attempts_n"], env.limits["lockout_seconds"]
    try:
        outcomes = [to_attempt(fresh_http.send(attempt_spec(session)), session).outcome for _ in range(n + 1)]
        if outcomes[-1] != "rate_limited":
            raise NotVerifiable("pré-condição: não houve bloqueio após N+1 (ver US2-01)")
        evidence.observe(f"bloqueado; aguardando lockout_seconds={lockout}+3s")
        time.sleep(lockout + 3)
        after = to_attempt(fresh_http.send(attempt_spec(session)), session)
    finally:
        counter_guard.used(acc)
    assert after.outcome == "processed", (
        f"após o bloqueio expirar a tentativa ainda foi {after.outcome} (HTTP {after.status})"
    )
    evidence.actual = f"após {lockout + 3}s a tentativa foi processada (HTTP {after.status})"


# ----------------------------------------------------------------------------- EC-04
@audit_case(id="EC-04", severity_on_fail="high", **FR3,
            expected="exatamente N tentativas são processadas; N+1 bloqueada; ainda bloqueada em "
                     "lockout−3s; liberada em lockout+3s")
def test_boundaries(env, fresh_http, accounts, brand, login_token, counter_guard,  # noqa: ANN001
                    attempt_spec, to_attempt, evidence) -> None:
    acc = _first_account(accounts, brand)
    session = login_token(acc)
    counter_guard.ensure_fresh(acc)
    n, lockout = env.limits["attempts_n"], env.limits["lockout_seconds"]
    if lockout < 8:
        raise NotVerifiable("lockout_seconds < 8: margem de ±3s não aplicável")
    try:
        first_n = [to_attempt(fresh_http.send(attempt_spec(session)), session).outcome for _ in range(n)]
        assert all(o == "processed" for o in first_n), f"bloqueio antes de N: {first_n}"
        blocked_resp = fresh_http.send(attempt_spec(session))
        t_block = time.monotonic()
        assert to_attempt(blocked_resp, session).outcome == "rate_limited", "N+1 não bloqueada"
        time.sleep(max(0, lockout - 3 - (time.monotonic() - t_block)))
        near = to_attempt(fresh_http.send(attempt_spec(session)), session)
        t_near = time.monotonic()
        evidence.observe(f"em lockout−3s: {near.outcome}")
        if near.outcome == "rate_limited":
            # the blocked attempt may restart the lockout: wait it from this attempt as well
            time.sleep(max(0, lockout + 3 - (time.monotonic() - t_near)))
        else:
            time.sleep(max(0, lockout + 3 - (time.monotonic() - t_block)))
        past = to_attempt(fresh_http.send(attempt_spec(session)), session)
    finally:
        counter_guard.used(acc)
    assert near.outcome == "rate_limited", f"liberado ANTES do fim do bloqueio (lockout−3s): HTTP {near.status}"
    assert past.outcome == "processed", f"ainda bloqueado após lockout+3s: HTTP {past.status}"
    evidence.actual = "fronteiras corretas: N ok, N+1 bloqueada, lockout−3s bloqueada, lockout+3s liberada"


# ----------------------------------------------------------------------------- EC-05 (manual)
@audit_case(id="EC-05", severity_on_fail="high", mode="manual", **FR3,
            expected="reinício de réplica(s) após N tentativas não zera o contador: a tentativa seguinte "
                     "continua bloqueada")
def test_replica_restart_keeps_counter(env, fresh_http, accounts, brand, login_token, counter_guard,  # noqa: ANN001
                                       attempt_spec, to_attempt, evidence, request) -> None:
    if request.config.getoption("capture") != "no":
        raise NotVerifiable("caso guiado: rode com -s (pytest -m manual -s)")
    acc = _first_account(accounts, brand)
    session = login_token(acc)
    counter_guard.ensure_fresh(acc)
    n = env.limits["attempts_n"]
    try:
        outcomes = [to_attempt(fresh_http.send(attempt_spec(session)), session).outcome for _ in range(n)]
        if any(o != "processed" for o in outcomes):
            raise NotVerifiable(f"pré-condição: N tentativas não foram todas processadas: {outcomes}")
        which = input(f"{n} tentativas feitas. REINICIE agora a(s) réplica(s) com a infra e informe quais: ")
        input("ENTER quando as réplicas estiverem de volta e saudáveis: ")
        evidence.observe(f"réplicas reiniciadas pelo auditor/infra: {which}")
        after = to_attempt(fresh_http.send(attempt_spec(session)), session)
    finally:
        counter_guard.used(acc)
    assert after.outcome == "rate_limited", f"CONTADOR ZERADO após reinício: tentativa N+1 foi {after.outcome}"
    evidence.actual = "contador preservado após reinício; N+1 bloqueada"
