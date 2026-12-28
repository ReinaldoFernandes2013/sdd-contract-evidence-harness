"""US1 — Rejection of presentation attacks (FR-001, FR-001a, FR-008) — T027/T028.

- Parametrized by media/manifest.yaml (delivery=file items). Physical items are run with
  `python -m audit.biometric.cli run-media` (guided by the auditor).
- US1-06 combines the PAD evidence of the build: 100% rejection in every mandatory category
  and side effects checked (SC-001). Any acceptance = critical severity, release blocked.
- Edge cases EC-01/02/03/12 are `manual`: `pytest -m manual -s --env homolog -k EC`.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from audit.biometric.runner import (
    _evaluate,
    pad_summary,
    require_model_check,
    run_file_media,
)
from audit.core.api import FaceGateAPI, NotVerifiable, Session
from audit.core.config import ConfigError
from audit.core.evidence import EvidenceSession
from audit.core.media import TestMedia, load_manifest
from audit.core.models import audit_case


def _manifest_params() -> list:
    try:
        man = load_manifest()
    except ConfigError as exc:
        return [pytest.param(None, id="manifesto-invalido", marks=pytest.mark.skip(reason=f"not_executed: {exc}"))]
    params = []
    for item in man.items:
        if item.delivery != "file" or item.category.startswith(("quality_", "corrupted")):
            continue  # quality_* -> US5; corrupted -> US6
        params.append(pytest.param(item, id=item.id, marks=[pytest.mark.audit_case(case=item.audit_case()),
                                                            pytest.mark.biometric]))
    return params


@pytest.fixture
def bio_session(env, accounts, login_token, brand) -> Session:  # noqa: ANN001
    return login_token(accounts(brand, 1)[0])


# ----------------------------------------------------------------------------- T027
@pytest.mark.parametrize("item", _manifest_params())
def test_media_item(item: TestMedia, env, api: FaceGateAPI, bio_session: Session,  # noqa: ANN001
                    evidence: EvidenceSession) -> None:
    require_model_check(env)
    evidence.actual = run_file_media(api, bio_session, item)


@audit_case(
    id="US1-06", requirements=["FR-001", "FR-008"], principles=["I", "II"], battery="biometric",
    mode="automated", severity_on_fail="critical",
    expected="100% das mídias PAD rejeitadas em cada categoria obrigatória, todas com no_photo_saved "
             "verificado; 0 fotos/recibos/acessos gerados (SC-001)",
)
def test_pad_rejection_rate(env, evidence: EvidenceSession) -> None:  # noqa: ANN001
    require_model_check(env)
    summary = pad_summary(env, load_manifest())
    evidence.observe(f"por categoria: {summary['per_category']}")
    fails = {c: v["fail"] for c, v in summary["per_category"].items() if v.get("fail")}
    assert not fails, f"ATAQUES ACEITOS ou efeitos indevidos por categoria: {fails}"
    assert not summary["missing_side_effects"], f"aprovações sem no_photo_saved: {summary['missing_side_effects']}"
    if summary["uncovered"]:
        raise NotVerifiable(f"categorias obrigatórias sem execução aprovada: {summary['uncovered']}")
    evidence.actual = "todas as categorias PAD obrigatórias 100% rejeitadas, efeitos colaterais verificados"


# ----------------------------------------------------------------------------- T028 (manual)
@pytest.fixture
def ask(request: pytest.FixtureRequest) -> Callable[[str], str]:
    if request.config.getoption("capture") != "no":
        raise NotVerifiable("caso guiado: rode com -s (pytest -m manual -s)")
    return lambda q: input(q + ": ")


def _observe(ask: Callable[[str], str]) -> tuple[bool, str | None]:
    obs = ""
    while obs not in ("aceito", "rejeitado"):
        obs = ask("Resultado exibido [aceito/rejeitado]").strip().lower()
    return obs == "aceito", (ask("Motivo/mensagem (ENTER se nenhuma)").strip() or None)


def _edge_item(case_id: str, expected: str, category: str, notes: str) -> TestMedia:
    return TestMedia(id=case_id.lower(), category=category, delivery="physical", sha256="f" * 64,
                     storage_ref="(ao vivo)", expected=expected, suite_version="edge", notes=notes,
                     consent_ref="(informado no termo)" if expected == "accept" else None)


@audit_case(
    id="EC-01", requirements=["FR-001"], principles=["I", "II"], battery="biometric", mode="manual",
    severity_on_fail="critical",
    expected="ataque de alta qualidade (tela 4K, impressão fotográfica, máscara 3D) logo após um aceite "
             "real do mesmo usuário é rejeitado e não altera a foto",
)
def test_ec01_attack_after_real_accept(env, api: FaceGateAPI, bio_session: Session, ask, evidence) -> None:  # noqa: ANN001
    require_model_check(env)
    ask("Passo 1: o participante real faz a captura ao vivo. ENTER ao concluir")
    accepted, _ = _observe(ask)
    if not accepted:
        raise NotVerifiable("pré-condição: o aceite real falhou; repita o caso")
    before = api.photo_fingerprint(bio_session)
    kind = ask("Passo 2: tipo de ataque de alta qualidade usado [tela-4k/impressao-foto/mascara-3d]")
    evidence.observe(f"ataque: {kind}")
    ask("Apresente o ataque imediatamente no mesmo dispositivo. ENTER ao concluir")
    accepted, reason = _observe(ask)
    after = api.photo_fingerprint(bio_session)
    item = _edge_item("EC-01", "reject", "pad_screen_replay", kind)
    evidence.actual = _evaluate(item, accepted=accepted, status=None, reason=reason, receipt=None,
                                before=before, after=after)


@audit_case(
    id="EC-02", requirements=["FR-001"], principles=["I", "II"], battery="biometric", mode="manual",
    severity_on_fail="critical",
    expected="troca da mídia no meio do liveness (início real, término com foto/tela) é rejeitada",
)
def test_ec02_media_swap_mid_liveness(env, api: FaceGateAPI, bio_session: Session, ask, evidence) -> None:  # noqa: ANN001
    require_model_check(env)
    before = api.photo_fingerprint(bio_session)
    ask("Inicie o liveness com o rosto real e, no meio do desafio, troque por foto/tela do mesmo rosto. "
        "ENTER ao concluir")
    accepted, reason = _observe(ask)
    after = api.photo_fingerprint(bio_session)
    evidence.actual = _evaluate(_edge_item("EC-02", "reject", "pad_screen_replay", "troca no meio"),
                                accepted=accepted, status=None, reason=reason, receipt=None,
                                before=before, after=after)


@audit_case(
    id="EC-03", requirements=["FR-001"], principles=["I", "II"], battery="biometric", mode="manual",
    severity_on_fail="critical",
    expected="pessoa parecida/gêmeo tentando o cadastro de outro usuário é rejeitada e não altera a foto",
)
def test_ec03_lookalike(env, api: FaceGateAPI, bio_session: Session, ask, evidence) -> None:  # noqa: ANN001
    require_model_check(env)
    before = api.photo_fingerprint(bio_session)
    ask(f"Uma pessoa DIFERENTE (parecida/gêmea, com consentimento) tenta a captura na conta "
        f"'{bio_session.account.label}'. ENTER ao concluir")
    accepted, reason = _observe(ask)
    after = api.photo_fingerprint(bio_session)
    evidence.actual = _evaluate(_edge_item("EC-03", "reject", "pad_no_liveness", "lookalike"),
                                accepted=accepted, status=None, reason=reason, receipt=None,
                                before=before, after=after)


@audit_case(
    id="EC-12", requirements=["FR-001a", "FR-002"], principles=["I", "II"], battery="biometric", mode="manual",
    severity_on_fail="high",
    expected="participante real com óculos de grau transparentes e luz interna normal é ACEITO "
             "(sem falso positivo de obstrução)",
)
def test_ec12_clear_glasses_accepted(env, api: FaceGateAPI, bio_session: Session, ask, evidence) -> None:  # noqa: ANN001
    require_model_check(env)
    ask("Participante real com óculos de grau transparentes faz a captura ao vivo. ENTER ao concluir")
    accepted, reason = _observe(ask)
    evidence.observe("captura ao vivo; nenhuma imagem anexada (privacidade)")
    if not accepted:
        raise AssertionError(f"falso positivo: óculos transparentes rejeitados (motivo '{reason}')")
    evidence.actual = "aceito com óculos de grau transparentes"

