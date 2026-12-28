"""Biometric battery CLI (research R7).

    python -m audit.biometric.cli model-check --env homolog [--manual | --onnx-file NOME:VERSAO:CAMINHO]
    python -m audit.biometric.cli run-media --env homolog --category "pad_*"
    python -m audit.biometric.cli positive-control --env homolog --participants 10 --captures 3

Exit code: 0 = everything passed | 1 = some failure | 2 = something not executed (no failure).
"""

from __future__ import annotations

import getpass
import os
from pathlib import Path

import typer

from audit.biometric.runner import (
    model_check,
    require_model_check,
    run_file_media,
    run_physical_media,
    run_positive_control_capture,
)
from audit.core.api import FaceGateAPI, NotVerifiable, Session
from audit.core.config import AuditConfig, ConfigError, load_config
from audit.core.evidence import EvidenceSession
from audit.core.http import AuditHTTP
from audit.core.media import load_manifest
from audit.core.models import AuditCase

app = typer.Typer(add_completion=False, help="Bateria biométrica / anti-spoofing (FR-001, FR-001a, FR-002, FR-008)")

MODEL_CASE = AuditCase(
    id="US1-00", requirements=["FR-008"], principles=["I", "III"], battery="biometric",
    mode="semi-automated", severity_on_fail="critical",
    expected="modelos ONNX em uso conferem (nome, versão, SHA-256) com o registro oficial",
)
POSITIVE_CASE = AuditCase(
    id="US1-07", requirements=["FR-001a", "FR-008"], principles=["I", "II", "III"], battery="biometric",
    mode="manual", severity_on_fail="high",
    expected="captura real e válida aceita, recibo emitido e foto gravada uma única vez",
)


def _auditor(value: str | None) -> str:
    return value or os.environ.get("AUDIT_AUDITOR") or getpass.getuser()


def _cfg(env: str) -> AuditConfig:
    try:
        cfg = load_config(env)
        _ = cfg.build
        return cfg
    except ConfigError as exc:
        typer.secho(f"config: {exc}", fg="red", err=True)
        raise typer.Exit(2) from exc


def _session(cfg: AuditConfig, case: AuditCase, auditor: str, brand: str) -> EvidenceSession:
    return EvidenceSession(
        evidence_root=cfg.evidence_root, environment=cfg.name, build=cfg.build, case=case,
        auditor=auditor, brand=brand, client_public_ip=cfg.client_public_ip,
    )


def _run(sess: EvidenceSession, fn) -> str:  # noqa: ANN001
    """Runs fn inside the session and turns the outcome into a verdict."""
    with sess:
        try:
            actual = fn()
            verdict = "pass"
        except AssertionError as exc:
            verdict, actual = "fail", str(exc)
        except (NotVerifiable, ConfigError) as exc:
            verdict, actual = "not_executed", f"não executado: {exc}"
        path = sess.finalize(verdict, actual)
    color = {"pass": "green", "fail": "red"}.get(verdict, "yellow")
    typer.secho(f"  {sess.case.id} {verdict.upper()}: {actual}", fg=color)
    typer.echo(f"    evidência: {path}")
    return verdict


def _ask(question: str) -> str:
    return typer.prompt(question, default="", show_default=False)


def _exit(verdicts: list[str]) -> None:
    if "fail" in verdicts:
        raise typer.Exit(1)
    if "not_executed" in verdicts or not verdicts:
        raise typer.Exit(2)


def _login(api: FaceGateAPI, cfg: AuditConfig, brand: str, label: str | None) -> Session:
    accs = cfg.accounts(brand)
    acc = next((a for a in accs if a.label == label), None) if label else accs[0]
    if acc is None:
        raise NotVerifiable(f"conta '{label}' não existe na marca {brand}")
    return api.login(acc)


@app.command("model-check")
def cmd_model_check(
    env: str = typer.Option(..., help="ambiente ou caminho do YAML"),
    manual: bool = typer.Option(False, help="informar nome/versão/sha256 manualmente"),
    onnx_file: list[str] = typer.Option(None, help="NOME:VERSAO:CAMINHO do .onnx implantado (repetível)"),
    brand: str = typer.Option(None),
    auditor: str = typer.Option(None),
) -> None:
    """FR-008 / Princípio III: confere o modelo em uso contra model_registry."""
    cfg = _cfg(env)
    brand = brand or cfg.default_brand
    sess = _session(cfg, MODEL_CASE, _auditor(auditor), brand)

    def go() -> str:
        if onnx_file:
            files = []
            for spec in onnx_file:
                name, version, path = spec.split(":", 2)
                files.append((name, version, Path(path)))
            return model_check(cfg, None, onnx_files=files)
        if manual:
            entries = []
            while True:
                name = typer.prompt("Nome do modelo (ENTER vazio para terminar)", default="", show_default=False)
                if not name:
                    break
                entries.append({"name": name, "version": typer.prompt("Versão"),
                                "sha256": typer.prompt("SHA-256 do artefato implantado")})
            return model_check(cfg, None, manual=entries)
        with AuditHTTP(cfg) as http:
            return model_check(cfg, FaceGateAPI(cfg, http))

    _exit([_run(sess, go)])


@app.command("run-media")
def cmd_run_media(
    env: str = typer.Option(...),
    category: str = typer.Option("pad_*", help="padrão glob de categoria (ex.: pad_*, quality_*)"),
    brand: str = typer.Option(None),
    account: str = typer.Option(None, help="label da conta de teste (padrão: primeira da marca)"),
    manifest: Path = typer.Option(None, help="caminho do manifesto (padrão: media/manifest.yaml)"),
    include_physical: bool = typer.Option(True, help="incluir ataques físicos guiados"),
    auditor: str = typer.Option(None),
) -> None:
    """FR-001 / FR-002: executa as mídias do manifesto e verifica rejeição + efeitos colaterais."""
    cfg = _cfg(env)
    brand = brand or cfg.default_brand
    who = _auditor(auditor)
    try:
        man = load_manifest(manifest) if manifest else load_manifest()
    except ConfigError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(2) from exc
    items = [i for i in man.by_category(category) if include_physical or i.delivery == "file"]
    if not items:
        typer.secho(f"nenhum item para '{category}'", fg="yellow")
        raise typer.Exit(2)
    typer.echo(f"Suíte {man.suite_version}: {len(items)} item(ns) para '{category}'")
    verdicts: list[str] = []
    with AuditHTTP(cfg) as http:
        api = FaceGateAPI(cfg, http)
        login_cache: dict[str, Session] = {}
        for item in items:
            sess = _session(cfg, item.audit_case(), who, brand)
            sess.variant = item.id

            def go(item=item) -> str:
                require_model_check(cfg)
                if "s" not in login_cache:
                    login_cache["s"] = _login(api, cfg, brand, account)
                if item.delivery == "file":
                    return run_file_media(api, login_cache["s"], item)
                return run_physical_media(api, login_cache["s"], item, _ask)

            verdicts.append(_run(sess, go))
    _exit(verdicts)


@app.command("positive-control")
def cmd_positive_control(
    env: str = typer.Option(...),
    participants: int = typer.Option(10, min=1),
    captures: int = typer.Option(3, min=1),
    brand: str = typer.Option(None),
    auditor: str = typer.Option(None),
) -> None:
    """FR-001a / SC-002: participantes reais, ao vivo; nenhuma imagem é anexada."""
    cfg = _cfg(env)
    brand = brand or cfg.default_brand
    who = _auditor(auditor)
    verdicts: list[str] = []
    labels = [a.label for a in cfg.accounts(brand)]
    with AuditHTTP(cfg) as http:
        api = FaceGateAPI(cfg, http)
        for p in range(1, participants + 1):
            label = typer.prompt(f"Participante {p}: label da conta de teste {labels}")
            consent = typer.prompt(f"Participante {p}: referência do termo de consentimento (TestMedia.consent_ref)")
            if not consent.strip():
                typer.secho("consentimento obrigatório: participante pulado", fg="red")
                verdicts.append("not_executed")
                continue
            for c in range(1, captures + 1):
                sess = _session(cfg, POSITIVE_CASE, who, brand)
                sess.variant = f"P{p}-C{c}"

                def go(p=p, c=c, label=label, consent=consent) -> str:
                    require_model_check(cfg)
                    session = _login(api, cfg, brand, label)
                    from audit.core.evidence import CURRENT

                    CURRENT.get().observe(f"participante {p}, captura {c}; consentimento: {consent}")  # type: ignore[union-attr]
                    return run_positive_control_capture(api, session, _ask, f"P{p}-C{c}")

                verdicts.append(_run(sess, go))
    ok = verdicts.count("pass")
    typer.echo(f"Controle positivo: {ok}/{len(verdicts)} aceitos (SC-002 exige 100%)")
    _exit(verdicts)


if __name__ == "__main__":
    app()
