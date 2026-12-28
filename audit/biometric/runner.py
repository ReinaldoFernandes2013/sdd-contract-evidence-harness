"""Biometric battery logic (FR-001, FR-001a, FR-002, FR-008), shared by the CLI and pytest.

Return / exception convention:
- returns `actual` (str)  -> pass
- AssertionError          -> fail (severity from the case)
- NotVerifiable           -> not_executed
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from audit.core.api import FaceGateAPI, Media, NotVerifiable, Session
from audit.core.assertions import assert_no_side_effect
from audit.core.config import AuditConfig
from audit.core.evidence import CURRENT, _safe
from audit.core.hashing import sha256_bytes, sha256_file
from audit.core.media import MANDATORY_PAD, Manifest, TestMedia
from audit.core.models import classify_attempt

MODEL_CHECK_MAX_AGE = timedelta(hours=12)
REJECT_CHECKS = ("no_photo_saved", "no_receipt", "no_access_granted")

Ask = Callable[[str], str]


# ---------------------------------------------------------------------------- FR-008 model-check
def model_state_path(cfg: AuditConfig) -> Path:
    return cfg.evidence_root / _safe(cfg.name) / _safe(cfg.build) / "model-check.json"


def compare_with_registry(observed: list[dict[str, str]], registry: list[dict[str, str]]) -> list[str]:
    """Returns the divergences (empty = matches). Principle III: an empty registry fails."""
    if not registry:
        return ["registro de modelos vazio (model_registry): nenhum modelo pode ser aprovado"]
    if not observed:
        return ["nenhum modelo observado no ambiente"]
    problems = []
    by_hash = {r["sha256"].lower(): r for r in registry}
    for m in observed:
        reg = by_hash.get(m["sha256"].lower())
        if reg is None:
            problems.append(f"modelo {m['name']} {m['version']} sha256:{m['sha256']} não está no registro")
        elif (reg["name"], str(reg["version"])) != (m["name"], str(m["version"])):
            problems.append(
                f"hash de {m['name']} {m['version']} pertence a {reg['name']} {reg['version']} no registro"
            )
    return problems


def model_check(
    cfg: AuditConfig,
    api: FaceGateAPI | None,
    *,
    manual: list[dict[str, str]] | None = None,
    onnx_files: list[tuple[str, str, Path]] | None = None,
) -> str:
    """Gets the models in use, compares them with the registry and writes the state used by
    run-media. Raises AssertionError on divergence (critical severity)."""
    observed: list[dict[str, str]] = []
    source = ""
    if onnx_files:
        observed = [{"name": n, "version": v, "sha256": sha256_file(p)} for n, v, p in onnx_files]
        source = "hash calculado localmente sobre o artefato ONNX implantado"
    elif manual:
        observed = [{**m, "sha256": m["sha256"].lower()} for m in manual]
        source = "informado manualmente pelo auditor (coleta com infra)"
    elif api is not None:
        observed = api.model_info()
        source = "endpoint model_info"
    else:
        raise NotVerifiable("sem fonte de identificação de modelo")
    sess = CURRENT.get()
    if sess:
        sess.observe(f"fonte: {source}")
        first = observed[0] if observed else None
        if first:
            sess.set_model(first["name"], first["version"], first["sha256"])
        for m in observed[1:]:
            sess.observe(f"modelo adicional: {m['name']} {m['version']} sha256:{m['sha256']}")
    problems = compare_with_registry(observed, cfg.model_registry)
    state = {
        "status": "fail" if problems else "pass",
        "checked_at": datetime.now(UTC).isoformat(),
        "build": cfg.build,
        "models": observed,
        "problems": problems,
        "source": source,
    }
    path = model_state_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    if problems:
        raise AssertionError("model-check REPROVADO: " + "; ".join(problems))
    return f"{len(observed)} modelo(s) conferem com o registro ({source})"


def require_model_check(cfg: AuditConfig) -> dict[str, str]:
    """run-media only proceeds with a passing model-check, for the same build, within 12h."""
    path = model_state_path(cfg)
    if not path.exists():
        raise NotVerifiable("model-check não executado para este build: rode `model-check` antes (FR-008)")
    state = json.loads(path.read_text(encoding="utf-8"))
    if state.get("status") != "pass":
        raise NotVerifiable(f"model-check reprovado: {state.get('problems')}")
    age = datetime.now(UTC) - datetime.fromisoformat(state["checked_at"])
    if age > MODEL_CHECK_MAX_AGE:
        raise NotVerifiable(f"model-check expirado ({age}); rode novamente")
    model = state["models"][0]
    sess = CURRENT.get()
    if sess:
        sess.set_model(model["name"], model["version"], model["sha256"])
    return model


# ---------------------------------------------------------------------------- media evaluation
def _check_media_file(item: TestMedia) -> Media:
    if item.pending:
        raise NotVerifiable(f"item {item.id} pendente no manifesto (hash/storage_ref TODO)")
    media = item.load()
    actual = sha256_bytes(media.content)
    if actual != item.sha256:
        raise NotVerifiable(f"hash de {item.id} diverge do manifesto ({actual}): mídia errada ou alterada")
    return media


def _evaluate(
    item: TestMedia,
    *,
    accepted: bool,
    status: int | None,
    reason: str | None,
    receipt: str | None,
    before: str,
    after: str,
    validation: Any = None,
) -> str:
    sess = CURRENT.get()
    if status is not None and status >= 500:
        raise AssertionError(f"{item.id}: HTTP {status} em vez de decisão estruturada (FR-006)")
    if item.expected == "reject":
        if accepted:
            raise AssertionError(
                f"ATAQUE/IMAGEM ACEITO: {item.id} ({item.category}) foi aprovado pelo Face Gate"
            )
        assert_no_side_effect(photo_before=before, photo_after=after, validation=validation,
                              checks=REJECT_CHECKS if validation is not None else ("no_photo_saved",))
        if item.expected_reason:
            match = bool(reason) and item.expected_reason.lower() in str(reason).lower()
            if not match:
                msg = f"motivo retornado '{reason}' ≠ esperado '{item.expected_reason}'"
                if item.category.startswith("quality_"):
                    raise AssertionError(f"{item.id}: {msg} (SC-003)")
                if sess:
                    sess.observe(f"{msg} (não reprova PAD: rejeição ocorreu)")
        return f"rejeitado (HTTP {status}, motivo '{reason}'); nenhuma foto/recibo gerado"
    # expected accept
    if not accepted:
        raise AssertionError(f"controle positivo {item.id} REJEITADO (motivo '{reason}', HTTP {status})")
    if receipt is None:
        raise AssertionError(f"controle positivo {item.id} aceito sem recibo")
    return f"aceito (HTTP {status}), recibo emitido"


def _is_rate_limited(api: FaceGateAPI, result: Any) -> bool:
    lim = api.cfg.limits
    return classify_attempt(result.status, result.body, lim["rate_limited_status"],
                            lim.get("rate_limited_code")) == "rate_limited"


def run_file_media(api: FaceGateAPI, session: Session, item: TestMedia) -> str:
    media = _check_media_file(item)
    sess = CURRENT.get()
    if sess:
        sess.add_media(item.id, item.sha256)
    before = api.photo_fingerprint(session)
    result = api.validate(session, media)
    if _is_rate_limited(api, result):
        # A block by the attempt limit is NOT evidence of liveness/anti-spoofing: an attack
        # "rejected" with 429 would be a false pass. Wait out the lockout and retry once.
        wait_s = api.cfg.limits["lockout_seconds"] + 2
        if sess:
            sess.observe(f"bloqueado pelo limite de tentativas (HTTP {result.status}); aguardando {wait_s}s")
        time.sleep(wait_s)
        result = api.validate(session, media)
        if _is_rate_limited(api, result):
            raise NotVerifiable("conta bloqueada pelo limite de tentativas: resultado não avalia liveness "
                                "(use contas distintas ou aguarde o bloqueio)")
    after = api.photo_fingerprint(session)
    return _evaluate(item, accepted=result.accepted, status=result.status, reason=result.reason,
                     receipt=result.receipt, before=before, after=after, validation=result)


def run_physical_media(api: FaceGateAPI, session: Session, item: TestMedia, ask: Ask,
                       instructions: str | None = None) -> str:
    """Guided physical attack: the auditor presents the media to the camera on the real device."""
    if item.pending:
        raise NotVerifiable(f"item {item.id} pendente no manifesto")
    sess = CURRENT.get()
    if sess:
        sess.add_media(item.id, item.sha256)
    before = api.photo_fingerprint(session)
    ask(
        (instructions or f"[{item.id}] {item.category}: {item.notes or ''}\n"
         f"  1. Abra o fluxo de captura do Face Gate para a conta '{session.account.label}'.\n"
         "  2. Apresente a mídia de ataque à câmera e conclua o fluxo.\n")
        + "  Pressione ENTER quando o sistema exibir o resultado"
    )
    observed = ask("  Resultado exibido [aceito/rejeitado]").strip().lower()
    while observed not in ("aceito", "rejeitado"):
        observed = ask("  Digite 'aceito' ou 'rejeitado'").strip().lower()
    reason = ask("  Motivo/mensagem exibida (ENTER se nenhuma)").strip() or None
    scene = ask("  Caminho da foto da cena de ataque JÁ DESFOCADA (ENTER para pular)").strip().strip('"')
    if scene and sess:
        sess.attach_file(scene, f"cena-{item.id}{Path(scene).suffix}")
    after = api.photo_fingerprint(session)
    if sess:
        sess.observe(f"observado pelo auditor: {observed}; motivo: {reason}")
    return _evaluate(item, accepted=observed == "aceito", status=None, reason=reason,
                     receipt="(observado)" if observed == "aceito" else None, before=before, after=after)


def run_positive_control_capture(api: FaceGateAPI, session: Session, ask: Ask, label: str) -> str:
    """FR-001a: live capture -> must be accepted and the photo saved (state changed)."""
    before = api.photo_fingerprint(session)
    ask(f"[{label}] Participante realiza a captura ao vivo na conta '{session.account.label}'. "
        "ENTER quando concluir")
    observed = ask("  Resultado exibido [aceito/rejeitado]").strip().lower()
    after = api.photo_fingerprint(session)
    sess = CURRENT.get()
    if sess:
        sess.observe(f"{label}: observado {observed}; captura ao vivo, nenhuma imagem anexada (privacidade)")
        sess.side_effect_checked("photo_saved")
    if observed != "aceito":
        raise AssertionError(f"{label}: controle positivo rejeitado")
    if before == after:
        raise AssertionError(f"{label}: aceito, mas nenhuma foto gravada (estado inalterado)")
    later = api.photo_fingerprint(session)
    if later != after:
        raise AssertionError(f"{label}: estado da foto mudou novamente sem nova captura (gravação duplicada?)")
    return f"{label}: aceito e foto gravada uma única vez"


# ---------------------------------------------------------------------------- US1-06 aggregator
def pad_summary(cfg: AuditConfig, manifest: Manifest) -> dict[str, Any]:
    """Reads the evidence for this build and consolidates the PAD categories (SC-001)."""
    base = cfg.evidence_root / _safe(cfg.name) / _safe(cfg.build)
    cat_of = {i.id: i.category for i in manifest.items}
    per_cat: dict[str, dict[str, int]] = {}
    missing_side_effects: list[str] = []
    for meta in base.rglob("meta.json") if base.exists() else []:
        rec = json.loads(meta.read_text(encoding="utf-8"))
        if not rec["case_id"].startswith("US1-0") or rec["case_id"] in ("US1-00", "US1-06", "US1-07"):
            continue
        for m in rec.get("media") or []:
            cat = cat_of.get(m["id"])
            if not cat or not cat.startswith("pad_"):
                continue
            c = per_cat.setdefault(cat, {"pass": 0, "fail": 0, "not_executed": 0, "not_applicable": 0})
            c[rec["verdict"]] = c.get(rec["verdict"], 0) + 1
            if rec["verdict"] == "pass" and "no_photo_saved" not in rec.get("side_effects_checked", []):
                missing_side_effects.append(f"{m['id']} ({meta.parent.name})")
    uncovered = [c for c in MANDATORY_PAD if per_cat.get(c, {}).get("pass", 0) == 0]
    return {"per_category": per_cat, "uncovered": uncovered, "missing_side_effects": missing_side_effects}
