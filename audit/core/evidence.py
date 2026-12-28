"""Evidence recorder (FR-007, constitution Principle I) and secret masking.

Layout (research R8):
    evidence/<env>/<build>/<YYYY-MM-DD>/<case-id>/<run-id>/
        request.json  response.json  meta.json  summary.md  [attachments]

A record whose meta.json fails schema validation, or that has no record at all, counts as
`not_executed`, never `pass`.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import jsonschema

from audit.core.config import load_schema
from audit.core.hashing import sha256_bytes, sha256_text
from audit.core.models import AuditCase, EvidenceRecord, Exchange

# ------------------------------------------------------------------------------ masking
SENSITIVE_KEY_RE = re.compile(
    r"(token|receipt|recibo|password|passwd|senha|secret|api[-_]?key|authorization|cookie|"
    r"session|credential|ticket)",
    re.IGNORECASE,
)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
TICKET_QUERY_RE = re.compile(r"([?&]ticket=)(?!\*\*\*)([^&\s\"'<>]+)", re.IGNORECASE)
B64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{256,}={0,2}")
DATA_URI_RE = re.compile(r"^data:[\w/+.-]+;base64,", re.IGNORECASE)
MAX_TEXT = 64 * 1024


def mask_secret(value: Any) -> str:
    """'***<last 6 chars> sha256:<hash>': lets you prove two exchanges used the same
    secret (e.g. receipt reuse) without exposing it. Short values show no suffix."""
    s = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    if s.startswith("***"):
        return s
    tail = s[-6:] if len(s) >= 16 else ""
    return f"***{tail} sha256:{sha256_text(s)}"


def _mask_header_value(key: str, value: str) -> str:
    if not SENSITIVE_KEY_RE.search(key):
        return _mask_text(value)
    if key.lower() in ("authorization", "proxy-authorization") and " " in value:
        scheme, _, cred = value.partition(" ")
        return f"{scheme} {mask_secret(cred)}"
    return mask_secret(value)


def mask_headers(headers: dict[str, str] | None) -> dict[str, str]:
    return {k: _mask_header_value(k, str(v)) for k, v in (headers or {}).items()}


def _looks_like_b64_blob(s: str) -> bool:
    return bool(DATA_URI_RE.match(s)) or (len(s) >= 256 and B64_RUN_RE.fullmatch(s) is not None)


def _mask_text(s: str) -> str:
    if s.startswith("***"):
        return s
    s = JWT_RE.sub(lambda m: mask_secret(m.group(0)), s)
    s = TICKET_QUERY_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), s)
    s = B64_RUN_RE.sub(lambda m: f"<base64 sha256:{sha256_text(m.group(0))} len:{len(m.group(0))}>", s)
    if len(s) > MAX_TEXT:
        s = s[:MAX_TEXT] + f"... <truncado, {len(s)} chars>"
    return s


def mask_obj(obj: Any) -> Any:
    """Recursively masks secrets in JSON-like structures."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if SENSITIVE_KEY_RE.search(str(k)) and v not in (None, "", [], {}):
                out[k] = mask_secret(v)
            else:
                out[k] = mask_obj(v)
        return out
    if isinstance(obj, list):
        return [mask_obj(v) for v in obj]
    if isinstance(obj, str):
        if _looks_like_b64_blob(obj):
            return {"sha256": sha256_text(obj), "length": len(obj), "masked": "base64"}
        return _mask_text(obj)
    if isinstance(obj, (bytes, bytearray)):
        return {"sha256": sha256_bytes(bytes(obj)), "bytes": len(obj)}
    return obj


def mask_url(url: str) -> str:
    parts = urlsplit(url)
    if not parts.query:
        return url
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    q = [(k, mask_secret(v) if SENSITIVE_KEY_RE.search(k) else v) for k, v in pairs]
    return urlunsplit(parts._replace(query=urlencode(q, safe="*: ")))


def mask_exchange(ex: Exchange) -> dict[str, Any]:
    d = ex.model_dump()
    d["url"] = mask_url(d["url"])
    d["request_headers"] = mask_headers(d["request_headers"])
    d["response_headers"] = mask_headers(d["response_headers"])
    d["request_body"] = mask_obj(d["request_body"])
    d["response_body"] = mask_obj(d["response_body"])
    return d


# ------------------------------------------------------------------------------ session
CURRENT: ContextVar[EvidenceSession | None] = ContextVar("audit_evidence", default=None)


def _safe(part: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", part)[:80] or "_"


def new_run_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(3)


class EvidenceSession:
    """One case execution. Collects exchanges, media, model, side effects and attachments,
    and writes the package when finalized."""

    def __init__(
        self,
        *,
        evidence_root: Path,
        environment: str,
        build: str,
        case: AuditCase,
        auditor: str,
        brand: str | None = None,
        client_public_ip: str = "unknown",
    ) -> None:
        self.case = case
        self.environment = environment
        self.build = build
        self.brand = brand
        self.auditor = auditor
        self.client_public_ip = client_public_ip
        self.run_id = new_run_id()
        self.started = datetime.now(UTC).astimezone()
        self.dir = (
            Path(evidence_root)
            / _safe(environment)
            / _safe(build)
            / self.started.strftime("%Y-%m-%d")
            / case.id
            / self.run_id
        )
        self.exchanges: list[Exchange] = []
        self.media: list[dict[str, str]] = []
        self.model: dict[str, str] | None = None
        self.side_effects: list[str] = []
        self.notes: list[str] = []
        self.attachments: list[str] = []
        self.actual: str | None = None
        self.variant: str | None = None  # pytest parameter / media id
        self.finalized_path: Path | None = None
        self._token = None

    # -- context -------------------------------------------------------------
    def __enter__(self) -> EvidenceSession:
        self._token = CURRENT.set(self)
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._token is not None:
            CURRENT.reset(self._token)
            self._token = None

    # -- collection ----------------------------------------------------------------
    def add_exchange(self, ex: Exchange) -> None:
        self.exchanges.append(ex)

    def add_media(self, media_id: str, sha256: str) -> None:
        self.media.append({"id": media_id, "sha256": sha256})

    def set_model(self, name: str, version: str, sha256: str) -> None:
        self.model = {"name": name, "version": version, "sha256": sha256}

    def side_effect_checked(self, name: str) -> None:
        if name not in self.side_effects:
            self.side_effects.append(name)

    def observe(self, text: str) -> None:
        self.notes.append(_mask_text(text))

    def attach_file(self, src: str | Path, name: str | None = None) -> str:
        self.dir.mkdir(parents=True, exist_ok=True)
        dest = self.dir / _safe(name or Path(src).name)
        shutil.copyfile(src, dest)
        self.attachments.append(dest.name)
        return dest.name

    def attach_bytes(self, data: bytes, name: str) -> str:
        self.dir.mkdir(parents=True, exist_ok=True)
        dest = self.dir / _safe(name)
        dest.write_bytes(data)
        self.attachments.append(dest.name)
        return dest.name

    # -- replica -------------------------------------------------------------------
    def _replica_summary(self) -> str:
        reps = {e.replica for e in self.exchanges if e.replica and e.replica != "unknown"}
        if not reps:
            return "unknown"
        if len(reps) == 1:
            return next(iter(reps))
        return "multiple:" + ",".join(sorted(reps))

    # -- finalization -------------------------------------------------------------------
    def finalize(self, verdict: str, actual: str | None = None) -> Path:
        if self.finalized_path is not None:
            return self.finalized_path
        actual = actual or self.actual or "(resultado não descrito)"
        masked_ex = [mask_exchange(e) for e in self.exchanges]
        record = {
            "case_id": self.case.id,
            "run_id": self.run_id,
            "timestamp": self.started.isoformat(),
            "environment": self.environment,
            "build": self.build,
            "replica": self._replica_summary(),
            "client_public_ip": self.client_public_ip,
            "requirements": self.case.requirements,
            "requests": masked_ex,
            "side_effects_checked": self.side_effects,
            "observations": "\n".join(self.notes),
            "attachments": self.attachments,
            "expected": self.case.expected,
            "actual": _mask_text(actual),
            "verdict": verdict,
            "auditor": self.auditor,
            "x_variant": self.variant or "",
            "x_case": {
                "principles": self.case.principles,
                "battery": self.case.battery,
                "mode": self.case.mode,
                "severity_on_fail": self.case.severity_on_fail,
            },
        }
        if self.brand:
            record["brand"] = self.brand
        if self.media or self.case.battery == "biometric":
            record["media"] = self.media
        if self.model:
            record["model"] = self.model

        errors = validate_meta(record)
        if errors:
            # Principle I: invalid evidence = not executed.
            record["verdict"] = "not_executed"
            record["observations"] = (
                record["observations"] + "\n[evidência inválida] " + "; ".join(errors)
            ).strip()

        self.dir.mkdir(parents=True, exist_ok=True)
        _dump(self.dir / "request.json", [
            {k: e[k] for k in ("method", "url", "request_headers", "request_body")}
            for e in masked_ex
        ])
        _dump(self.dir / "response.json", [
            {k: e[k] for k in ("status", "response_headers", "response_body", "elapsed_ms", "replica")}
            for e in masked_ex
        ])
        _dump(self.dir / "meta.json", record)
        (self.dir / "summary.md").write_text(_summary_md(record), encoding="utf-8")
        self.finalized_path = self.dir
        return self.dir


def validate_meta(record: dict[str, Any]) -> list[str]:
    validator = jsonschema.Draft202012Validator(load_schema("evidence.schema.json"))
    errs = [f"{'/'.join(map(str, e.path)) or '<raiz>'}: {e.message}" for e in validator.iter_errors(record)]
    try:
        EvidenceRecord.model_validate(record)
    except Exception as exc:  # pydantic ValidationError
        errs.append(str(exc).splitlines()[0])
    return errs


def _dump(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


_VERDICT_LABEL = {
    "pass": "✅ APROVADO",
    "fail": "❌ REPROVADO",
    "not_applicable": "➖ NÃO APLICÁVEL",
    "not_executed": "⚠️ NÃO EXECUTADO",
}


def _summary_md(r: dict[str, Any]) -> str:
    sev = r["x_case"]["severity_on_fail"]
    lines = [
        f"### {r['case_id']} — {_VERDICT_LABEL.get(r['verdict'], r['verdict'])}",
        "",
        f"- **Requisitos**: {', '.join(r['requirements'])} | **Princípios**: {', '.join(r['x_case']['principles'])}",
        f"- **Severidade se reprovar**: {sev}",
        f"- **Ambiente/Build**: {r['environment']} / {r['build']} | **Marca**: {r.get('brand', '-')}",
        f"- **Réplica**: {r['replica']} | **IP de saída**: {r['client_public_ip']}",
        f"- **Timestamp**: {r['timestamp']} | **Run**: {r['run_id']} | **Auditor**: {r['auditor']}",
        "",
        f"**Esperado**: {r['expected']}",
        "",
        f"**Obtido**: {r['actual']}",
        "",
    ]
    if r.get("model"):
        m = r["model"]
        lines.append(f"**Modelo**: {m['name']} {m['version']} `sha256:{m['sha256']}`")
        lines.append("")
    if r.get("media"):
        lines.append("**Mídias**:")
        lines += [f"- {m['id']} `sha256:{m['sha256']}`" for m in r["media"]]
        lines.append("")
    if r["side_effects_checked"]:
        lines.append("**Efeitos colaterais verificados**: " + ", ".join(r["side_effects_checked"]))
        lines.append("")
    if r["requests"]:
        lines.append(f"**Trocas HTTP**: {len(r['requests'])} (ver request.json / response.json)")
        statuses: dict[int, int] = {}
        for e in r["requests"]:
            statuses[e["status"]] = statuses.get(e["status"], 0) + 1
        lines.append("Status: " + ", ".join(f"{k}×{v}" for k, v in sorted(statuses.items())))
        lines.append("")
    if r["observations"]:
        lines += ["**Observações**:", "", "```", r["observations"], "```", ""]
    if r["attachments"]:
        lines.append("**Anexos**: " + ", ".join(r["attachments"]))
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------ verify (Gate de Evidência)
CLEAR_SECRET_PATTERNS = [
    ("jwt", JWT_RE),
    ("bearer", re.compile(r"Bearer (?!\*\*\*)[A-Za-z0-9._~+/-]{8,}")),
    ("password-field", re.compile(r'"(password|senha|passwd)"\s*:\s*"(?!\*\*\*)[^"]+"', re.I)),
    ("ticket-query", TICKET_QUERY_RE),
    ("ticket-field", re.compile(r'"ticket"\s*:\s*"(?!\*\*\*)[^"]+"', re.I)),
]


_SEVERITY_ORDER = {"fail": 0, "not_executed": 1, "pass": 2, "not_applicable": 3}


def scan_for_secrets(path: Path) -> list[str]:
    hits = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for name, rx in CLEAR_SECRET_PATTERNS:
        if rx.search(text):
            hits.append(name)
    return hits


def verify(evidence_root: Path, env: str, build: str) -> dict[str, Any]:
    base = Path(evidence_root) / _safe(env) / _safe(build)
    latest: dict[tuple[str, str], tuple[str, str, Path]] = {}
    invalid: list[str] = []
    secrets_found: list[str] = []
    if base.exists():
        for meta in sorted(base.rglob("meta.json")):
            run_dir = meta.parent
            for f in run_dir.glob("*.json"):
                for hit in scan_for_secrets(f):
                    secrets_found.append(f"{f.relative_to(base)}: {hit}")
            try:
                record = json.loads(meta.read_text(encoding="utf-8"))
            except ValueError:
                invalid.append(str(meta.relative_to(base)))
                continue
            errs = validate_meta(record)
            case_id = record.get("case_id") or run_dir.parent.name
            verdict = "not_executed" if errs else record["verdict"]
            if errs:
                invalid.append(f"{meta.relative_to(base)}: {errs[0]}")
            ts = record.get("timestamp", "")
            key = (case_id, record.get("x_variant", ""))
            if key not in latest or ts >= latest[key][0]:
                latest[key] = (ts, verdict, run_dir)
    # latest run per (case, variant); the case takes the worst verdict among its variants
    cases: dict[str, str] = {}
    for (case_id, _), (_, verdict, _) in latest.items():
        cur = cases.get(case_id)
        if cur is None or _SEVERITY_ORDER[verdict] < _SEVERITY_ORDER[cur]:
            cases[case_id] = verdict
    by_verdict: dict[str, list[str]] = {}
    for case_id, verdict in sorted(cases.items()):
        by_verdict.setdefault(verdict, []).append(case_id)
    return {
        "base": str(base),
        "cases": dict(sorted(cases.items())),
        "variants": {f"{c}[{v}]" if v else c: r[1] for (c, v), r in sorted(latest.items())},
        "by_verdict": by_verdict,
        "invalid": invalid,
        "secrets": secrets_found,
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m audit.core.evidence")
    sub = parser.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="Gate de Evidência (SC-010)")
    v.add_argument("--env", required=True)
    v.add_argument("--build", required=True)
    v.add_argument("--root", default=None, help="raiz de evidência (padrão: evidence/)")
    args = parser.parse_args(argv)

    from audit.core.config import REPO_ROOT

    root = Path(args.root) if args.root else REPO_ROOT / "evidence"
    res = verify(root, args.env, args.build)
    print(f"Evidência em {res['base']}: {len(res['cases'])} casos")
    for verdict, cases in res["by_verdict"].items():
        print(f"  {verdict}: {len(cases)} -> {', '.join(cases)}")
    for item in res["invalid"]:
        print(f"  [INVÁLIDA] {item}")
    for item in res["secrets"]:
        print(f"  [SEGREDO EM CLARO] {item}")
    not_exec = res["by_verdict"].get("not_executed", [])
    ok = not not_exec and not res["secrets"] and not res["invalid"] and res["cases"]
    print("Gate de Evidência:", "APROVADO" if ok else "REPROVADO",
          "(avalia completude da evidência; reprovações são tratadas pelos gates de cada princípio)")
    fails = res["by_verdict"].get("fail", [])
    if fails:
        print(f"ATENÇÃO: {len(fails)} caso(s) REPROVADO(S): {', '.join(fails)}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(_main())
