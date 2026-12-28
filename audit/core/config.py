"""Loads and validates config/<env>.yaml (contracts/environment-config.schema.json).

Secrets are never stored in the file: accounts point to environment variable names
(`username_env`, `password_env`), resolved only at runtime.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

import jsonschema
import yaml

SCHEMA_DIR = Path(__file__).parent / "schemas"
REPO_ROOT = Path(__file__).resolve().parents[2]


class ConfigError(Exception):
    pass


class DestructiveNotAllowed(ConfigError):
    pass


def load_schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Account:
    brand: str
    label: str
    username_env: str
    password_env: str
    user_id: str | None = None

    @property
    def username(self) -> str:
        return _require_env(self.username_env, f"usuário da conta {self.brand}/{self.label}")

    @property
    def password(self) -> str:
        return _require_env(self.password_env, f"senha da conta {self.brand}/{self.label}")


@dataclass
class Endpoint:
    name: str
    method: str
    path: str
    raw: dict[str, Any] = field(default_factory=dict)

    def opt(self, key: str, default: Any = None) -> Any:
        return self.raw.get(key, default)

    def format_path(self, **params: Any) -> str:
        try:
            return self.path.format(**params)
        except KeyError as exc:
            raise ConfigError(f"endpoint {self.name}: parâmetro {exc} ausente no path") from exc


def _require_env(name: str, what: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ConfigError(f"variável de ambiente {name} ({what}) não definida")
    return value


class AuditConfig:
    def __init__(self, data: dict[str, Any], source: Path | None = None) -> None:
        self.data = data
        self.source = source

    # -- básicos -----------------------------------------------------------------
    @property
    def name(self) -> str:
        return self.data["name"]

    @property
    def is_production(self) -> bool:
        return bool(self.data["is_production"])

    @property
    def api_base(self) -> str:
        return self.data["base_urls"]["api"].rstrip("/")

    @property
    def base_urls(self) -> dict[str, str]:
        return self.data["base_urls"]

    @property
    def limits(self) -> dict[str, Any]:
        lim = dict(self.data["limits"])
        lim.setdefault("attempt_endpoint", "face_validate")
        lim.setdefault("key", "user")
        lim.setdefault("rate_limited_status", [429])
        lim.setdefault("lockout_seconds", lim["window_seconds"])
        return lim

    @property
    def replicas(self) -> dict[str, Any]:
        return self.data.get("replicas", {}) or {}

    @property
    def portal(self) -> dict[str, Any]:
        """Flow A settings (research R10)."""
        portal = self.data.get("portal")
        if not portal:
            raise ConfigError(f"bloco 'portal' não configurado em {self.source}")
        return portal

    @property
    def portal_jwt(self) -> str:
        return _require_env(self.portal["jwt_env"], "JWT da sessão do portal").strip()

    @property
    def model_registry(self) -> list[dict[str, str]]:
        return self.data.get("model_registry", []) or []

    @property
    def receipt_source(self) -> dict[str, Any]:
        return self.data.get("receipt_source", {}) or {}

    @property
    def default_brand(self) -> str:
        return self.data.get("default_brand", "nicbrain")

    @property
    def evidence_root(self) -> Path:
        root = Path(self.data.get("evidence_root", "evidence"))
        return root if root.is_absolute() else REPO_ROOT / root

    @property
    def client_public_ip(self) -> str:
        env_name = self.data.get("client_public_ip_env", "AUDIT_CLIENT_PUBLIC_IP")
        return os.environ.get(env_name, "unknown")

    # -- endpoints / contas --------------------------------------------------------
    def endpoint(self, name: str) -> Endpoint:
        raw = self.data["endpoints"].get(name)
        if not raw:
            raise ConfigError(f"endpoint '{name}' não configurado em {self.source}")
        return Endpoint(name=name, method=raw["method"], path=raw["path"], raw=raw)

    def has_endpoint(self, name: str) -> bool:
        return bool(self.data["endpoints"].get(name))

    def accounts(self, brand: str) -> list[Account]:
        b = self.data["brands"][brand]
        return [
            Account(
                brand=brand,
                label=a["label"],
                username_env=a["username_env"],
                password_env=a["password_env"],
                user_id=a.get("user_id"),
            )
            for a in b["accounts"]
        ]

    def brand(self, brand: str) -> dict[str, Any]:
        return self.data["brands"][brand]

    # -- build ------------------------------------------------------------------------
    @cached_property
    def build(self) -> str:
        """Build under audit (Principle I). Order: AUDIT_BUILD > config.build > version endpoint."""
        if os.environ.get("AUDIT_BUILD"):
            return os.environ["AUDIT_BUILD"]
        if self.data.get("build"):
            return str(self.data["build"])
        if self.has_endpoint("version"):
            import httpx

            ep = self.endpoint("version")
            resp = httpx.request(ep.method, self.api_base + ep.path, timeout=15)
            resp.raise_for_status()
            try:
                body = resp.json()
                for key in ("build", "version", "informationalVersion"):
                    if isinstance(body, dict) and body.get(key):
                        return str(body[key])
            except ValueError:
                pass
            text = resp.text.strip()
            if text:
                return text[:80]
        raise ConfigError(
            "build auditado desconhecido: defina AUDIT_BUILD, 'build' na config ou o endpoint "
            "'version' (Princípio I exige build em toda evidência)"
        )

    # -- guarda de testes destrutivos -------------------------------------------
    def assert_destructive_allowed(self, allow_flag: bool) -> None:
        if self.is_production:
            raise DestructiveNotAllowed(
                f"ambiente '{self.name}' é produção: testes destrutivos nunca rodam aqui"
            )
        if not allow_flag:
            raise DestructiveNotAllowed("teste destrutivo exige --allow-destructive")


def load_config(path_or_env: str | Path) -> AuditConfig:
    """Accepts a file path or an environment name (resolved as config/<env>.yaml)."""
    p = Path(path_or_env)
    if not p.suffix:
        p = REPO_ROOT / "config" / f"{path_or_env}.yaml"
    if not p.exists():
        raise ConfigError(f"arquivo de configuração não encontrado: {p}")
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    validator = jsonschema.Draft202012Validator(load_schema("environment-config.schema.json"))
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        msgs = "; ".join(f"{'/'.join(map(str, e.path)) or '<raiz>'}: {e.message}" for e in errors)
        raise ConfigError(f"config inválida ({p}): {msgs}")
    for brand in ("nicone", "nicbrain"):
        for acc in data["brands"][brand]["accounts"]:
            for key in ("username_env", "password_env"):
                if not str(acc[key]).isidentifier():
                    raise ConfigError(
                        f"{brand}/{acc['label']}.{key} deve ser NOME de variável de ambiente, "
                        "não o segredo"
                    )
    return AuditConfig(data, source=p)


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m audit.core.config")
    parser.add_argument("--validate", required=True, help="arquivo ou nome do ambiente")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.validate)
    except ConfigError as exc:
        print(f"config INVÁLIDA: {exc}", file=sys.stderr)
        return 1
    lim = cfg.limits
    print("config OK")
    print(f"  ambiente: {cfg.name} (produção={cfg.is_production})")
    print(f"  N tentativas: {lim['attempts_n']} | janela: {lim['window_seconds']}s | "
          f"bloqueio: {lim['lockout_seconds']}s | TTL recibo: {lim['receipt_ttl_seconds']}s")
    print(f"  chave do limite: {lim['key']} | endpoint de tentativa: {lim['attempt_endpoint']}")
    print(f"  header de réplica: {cfg.replicas.get('replica_header') or '(não configurado)'}")
    print(f"  hosts diretos de réplica: {len(cfg.replicas.get('direct_hosts', []) or [])}")
    print(f"  IP público de saída: {cfg.client_public_ip}")
    print(f"  modelos registrados: {len(cfg.model_registry)}")
    return 0


if __name__ == "__main__":
    sys.exit(_main())
