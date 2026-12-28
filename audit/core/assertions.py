"""Shared assertions (research R9 and side effects for FR-001/FR-003a)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import jsonschema

from audit.core.api import ValidationResult
from audit.core.config import load_schema
from audit.core.evidence import CURRENT

_ERR_SCHEMA = load_schema("error-response.schema.json")
FORBIDDEN_BODY_PATTERNS: list[str] = _ERR_SCHEMA["x-audit-rules"]["forbidden_body_patterns"]
ALLOWED_CTYPES: list[str] = _ERR_SCHEMA["x-audit-rules"]["content_type"]


def find_forbidden(text: str) -> list[str]:
    patterns = [p.replace("\\\\", "\\") for p in FORBIDDEN_BODY_PATTERNS]
    return [p for p in patterns if p in text]


def assert_structured_4xx(resp: httpx.Response, *, statuses: set[int] | None = None) -> dict[str, Any]:
    """Principle VI / FR-006: status 4xx, JSON Content-Type, body matching the error contract,
    no internal details in the body. Returns the decoded body."""
    problems: list[str] = []
    status = resp.status_code
    if not 400 <= status < 500:
        problems.append(f"status {status} (esperado 4xx)")
    if statuses and status not in statuses:
        problems.append(f"status {status} fora de {sorted(statuses)}")
    ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype not in ALLOWED_CTYPES:
        problems.append(f"Content-Type '{ctype or '(vazio)'}' (esperado {ALLOWED_CTYPES})")
    body: Any = None
    try:
        body = resp.json()
    except (ValueError, json.JSONDecodeError):
        problems.append("corpo não é JSON")
    if body is not None:
        errs = list(jsonschema.Draft202012Validator(_ERR_SCHEMA).iter_errors(body))
        if errs:
            problems.append(f"corpo fora do contrato de erro: {errs[0].message[:200]}")
    leaks = find_forbidden(resp.text)
    if leaks:
        problems.append(f"detalhes internos no corpo: {leaks}")
    sess = CURRENT.get()
    if problems:
        if sess:
            sess.observe(f"assert_structured_4xx falhou: {problems}")
        raise AssertionError("erro não estruturado: " + "; ".join(problems))
    if sess:
        sess.observe(f"erro estruturado OK: HTTP {status} {ctype}")
    return body


def assert_no_side_effect(
    *,
    photo_before: str | None = None,
    photo_after: str | None = None,
    validation: ValidationResult | None = None,
    checks: tuple[str, ...] = ("no_photo_saved",),
) -> None:
    """Checks for the absence of side effects and records each check in
    `EvidenceRecord.side_effects_checked`. A check that cannot be done must be expressed by
    the caller as NotVerifiable (case = not_executed), never omitted in silence."""
    sess = CURRENT.get()
    failures: list[str] = []
    for check in checks:
        if check == "no_photo_saved":
            if photo_before is None or photo_after is None:
                raise ValueError("no_photo_saved exige photo_before e photo_after")
            if photo_before != photo_after:
                failures.append(f"foto alterada ({photo_before} -> {photo_after})")
        elif check == "no_receipt":
            if validation is None:
                raise ValueError("no_receipt exige validation")
            if validation.receipt:
                failures.append("recibo emitido apesar da rejeição")
        elif check == "no_access_granted":
            if validation is None or validation.access_granted is None:
                if sess:
                    sess.observe("no_access_granted: API não expõe acesso liberado; verificar no controlador de acesso")
                continue
            if validation.access_granted:
                failures.append("acesso liberado apesar da rejeição")
        else:
            raise ValueError(f"verificação desconhecida: {check}")
        if sess:
            sess.side_effect_checked(check)
    if failures:
        if sess:
            sess.observe("EFEITO COLATERAL INDEVIDO: " + "; ".join(failures))
        raise AssertionError("efeito colateral indevido: " + "; ".join(failures))
