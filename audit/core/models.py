"""Audit entities (specs/001-facegate-qa-audit/data-model.md)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

import pytest
from pydantic import BaseModel, Field, field_validator, model_validator

CASE_ID_RE = re.compile(r"^(US[0-9]+-[0-9]{2}|EC-[0-9]{2})$")
REQ_RE = re.compile(r"^FR-00[1-8]a?$")
PRINCIPLES = {"I", "II", "III", "IV", "V", "VI"}

Severity = Literal["critical", "high", "medium", "low"]
Verdict = Literal["pass", "fail", "not_applicable", "not_executed"]


# --------------------------------------------------------------------------- AuditCase
class AuditCase(BaseModel):
    """data-model.md AuditCase.*"""

    id: str
    requirements: list[str] = Field(min_length=1)
    principles: list[str] = Field(min_length=1)
    battery: Literal["api", "ui", "biometric"]
    mode: Literal["automated", "semi-automated", "manual", "exploratory"] = "automated"
    destructive: bool = False
    severity_on_fail: Severity
    expected: str = Field(min_length=1)

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not CASE_ID_RE.match(v):
            raise ValueError(f"AuditCase.id inválido: {v}")
        return v

    @field_validator("requirements")
    @classmethod
    def _reqs(cls, v: list[str]) -> list[str]:
        bad = [r for r in v if not REQ_RE.match(r)]
        if bad:
            raise ValueError(f"requisitos inválidos: {bad}")
        return v

    @field_validator("principles")
    @classmethod
    def _principles(cls, v: list[str]) -> list[str]:
        bad = [p for p in v if p not in PRINCIPLES]
        if bad:
            raise ValueError(f"princípios inválidos: {bad}")
        return v


def audit_case(**kwargs: Any):
    """Decorator: attaches the AuditCase metadata to the pytest test.

    Adds the `audit_case` marker (read by the evidence fixture), plus `destructive` when
    applicable and the battery marker.
    """
    case = AuditCase(**kwargs)

    def deco(fn):
        fn = pytest.mark.audit_case(case=case)(fn)
        fn = getattr(pytest.mark, case.battery)(fn)
        if case.destructive:
            fn = pytest.mark.destructive(fn)
        if case.mode == "manual":
            fn = pytest.mark.manual(fn)
        return fn

    return deco


# --------------------------------------------------------------------------- Evidence
class Exchange(BaseModel):
    """data-model.md Exchange.*"""

    method: str
    url: str
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: Any = None
    status: int = Field(ge=100, le=599)
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: Any = None
    elapsed_ms: float = Field(default=0, ge=0)
    replica: str = "unknown"


class MediaRef(BaseModel):
    id: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class ModelRef(BaseModel):
    name: str
    version: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class EvidenceRecord(BaseModel):
    """data-model.md EvidenceRecord.* — aligned with contracts/evidence.schema.json."""

    case_id: str
    run_id: str = Field(min_length=8)
    timestamp: datetime
    environment: str
    build: str = Field(min_length=1)
    brand: Literal["nicone", "nicbrain"] | None = None
    replica: str = "unknown"
    client_public_ip: str = "unknown"
    requirements: list[str] = Field(default_factory=list)
    requests: list[Exchange] = Field(default_factory=list)
    media: list[MediaRef] | None = None
    model: ModelRef | None = None
    side_effects_checked: list[str] = Field(default_factory=list)
    observations: str = ""
    attachments: list[str] = Field(default_factory=list)
    expected: str = Field(min_length=1)
    actual: str = Field(min_length=1)
    verdict: Verdict
    auditor: str = Field(min_length=1)

    @field_validator("case_id")
    @classmethod
    def _case(cls, v: str) -> str:
        if not CASE_ID_RE.match(v):
            raise ValueError(f"EvidenceRecord.case_id inválido: {v}")
        return v


# --------------------------------------------------------------------------- Finding
class Finding(BaseModel):
    """data-model.md Finding.*"""

    id: str = Field(pattern=r"^F-[0-9]{3}$")
    case_id: str
    evidence_paths: list[str] = Field(min_length=1)
    severity: Severity
    status: Literal["open", "fixed", "retested_pass", "retested_fail"] = "open"
    regression_case_id: str | None = None
    gitlab_issue: str | None = None

    @model_validator(mode="after")
    def _regression_required(self) -> Finding:
        if (
            self.severity in ("critical", "high")
            and self.status.startswith("retested_")
            and not self.regression_case_id
        ):
            raise ValueError(
                f"{self.id}: achado {self.severity} exige regression_case_id antes do reteste"
            )
        return self


# --------------------------------------------------------------------------- US2: observed objects
class Attempt(BaseModel):
    """data-model.md Attempt.* — an observed attempt against the limited endpoint."""

    user: str | None = None
    client_ip_real: str = "unknown"
    timestamp: datetime
    replica: str = "unknown"
    outcome: Literal["processed", "rate_limited", "error"]
    status: int


def classify_attempt(
    status: int, body: Any, rate_limited_status: list[int], rate_limited_code: str | None
) -> Literal["processed", "rate_limited", "error"]:
    """processed = the system analyzed the attempt (success or validation failure);
    rate_limited = blocked by the limit; error = 5xx (counts as neither)."""
    if status >= 500:
        return "error"
    if status in rate_limited_status:
        return "rate_limited"
    if rate_limited_code and isinstance(body, dict):
        code = body.get("code") or body.get("type") or body.get("error")
        if code and rate_limited_code in str(code):
            return "rate_limited"
    return "processed"


class ValidationReceipt(BaseModel):
    """data-model.md ValidationReceipt.* — the value is NEVER kept in plain text."""

    value_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    user: str | None = None
    tenant: str | None = None
    issued_at: datetime
    ttl: int
    state: Literal["issued", "consumed", "expired"] = "issued"

    def transition(self, new_state: Literal["consumed", "expired"]) -> None:
        if self.state != "issued":
            raise ValueError(f"recibo já está em '{self.state}': transição única e irreversível")
        self.state = new_state


# --------------------------------------------------------------------------- Flow A: capture ticket
class StreamTicket(BaseModel):
    """data-model.md StreamTicket.* — the value is NEVER kept in plain text."""

    value_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    expires_in: float = Field(gt=0)
    stream_url: str

    @field_validator("stream_url")
    @classmethod
    def _no_query(cls, v: str) -> str:
        return v.partition("?")[0]
