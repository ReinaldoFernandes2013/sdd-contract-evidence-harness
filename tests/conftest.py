"""Shared fixtures and hooks for the audit.

- Options: --env, --brand, --allow-destructive, --auditor
- `evidence` fixture (autouse): opens an EvidenceSession for every test marked with
  @audit_case and turns the pytest result into a verdict (Principle I).
- `manual` tests are deselected unless `-m` names them.
"""

from __future__ import annotations

import getpass
import os
from collections.abc import Callable, Iterator

import pytest

from audit.core.api import FaceGateAPI, NotVerifiable, Session
from audit.core.config import Account, AuditConfig, ConfigError, DestructiveNotAllowed, load_config
from audit.core.evidence import EvidenceSession
from audit.core.http import AsyncAuditHTTP, AuditHTTP


# ---------------------------------------------------------------------------- options
def pytest_addoption(parser: pytest.Parser) -> None:
    g = parser.getgroup("auditoria")
    g.addoption("--env", default=None, help="ambiente (config/<env>.yaml) ou caminho do YAML")
    g.addoption("--brand", default=None, choices=["nicone", "nicbrain"], help="marca do contexto")
    g.addoption("--allow-destructive", action="store_true", default=False,
                help="permite rajadas/bloqueios (nunca em produção)")
    g.addoption("--auditor", default=None, help="identificador do auditor (padrão: AUDIT_AUDITOR ou usuário do SO)")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    markexpr = config.getoption("-m") or ""
    if "manual" in markexpr:
        return
    keep, drop = [], []
    for item in items:
        (drop if item.get_closest_marker("manual") else keep).append(item)
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):
    outcome = yield
    rep = outcome.get_result()
    if call.excinfo is not None and call.excinfo.errisinstance((NotVerifiable, ConfigError)):
        # Check not possible in this environment -> not_executed (never pass).
        rep.outcome = "skipped"
        rep.longrepr = (str(item.path), item.location[1] or 0, f"not_executed: {call.excinfo.value}")
    setattr(item, f"rep_{rep.when}", rep)
    if call.excinfo is not None:
        setattr(item, f"exc_{rep.when}", call.excinfo)


# ---------------------------------------------------------------------------- config
@pytest.fixture(scope="session")
def env(pytestconfig: pytest.Config) -> AuditConfig:
    name = pytestconfig.getoption("--env")
    if not name:
        pytest.skip("not_executed: informe --env")
    try:
        return load_config(name)
    except ConfigError as exc:
        pytest.skip(f"not_executed: {exc}")


@pytest.fixture(scope="session")
def brand(pytestconfig: pytest.Config, env: AuditConfig) -> str:
    return pytestconfig.getoption("--brand") or env.default_brand


@pytest.fixture(scope="session")
def auditor(pytestconfig: pytest.Config) -> str:
    return pytestconfig.getoption("--auditor") or os.environ.get("AUDIT_AUDITOR") or getpass.getuser()


# ---------------------------------------------------------------------------- evidence
def _skip_reason(rep: pytest.TestReport) -> str:
    lr = rep.longrepr
    if isinstance(lr, tuple) and len(lr) == 3:
        return str(lr[2])
    return str(lr or "")


def _verdict(item: pytest.Item) -> tuple[str, str | None]:
    setup = getattr(item, "rep_setup", None)
    call = getattr(item, "rep_call", None)
    for rep in (setup, call):
        if rep is None:
            continue
        if rep.skipped:
            reason = _skip_reason(rep).removeprefix("Skipped: ")
            return ("not_applicable" if reason.startswith("n/a") else "not_executed"), reason
        if rep.failed:
            exc = getattr(item, f"exc_{rep.when}", None)
            msg = str(exc.value).splitlines()[0][:500] if exc is not None else "falha"
            if rep.when == "call" and exc is not None and exc.errisinstance(AssertionError):
                return "fail", msg
            return "not_executed", f"erro de execução ({rep.when}): {msg}"
    if call is not None and call.passed:
        return "pass", None
    return "not_executed", "sem resultado"


@pytest.fixture(autouse=True)
def evidence(request: pytest.FixtureRequest) -> Iterator[EvidenceSession | None]:
    marker = request.node.get_closest_marker("audit_case")
    if marker is None:
        yield None
        return
    case = marker.kwargs["case"]
    cfg: AuditConfig = request.getfixturevalue("env")
    try:
        build = cfg.build
    except ConfigError as exc:
        pytest.skip(f"not_executed: {exc}")
    sess = EvidenceSession(
        evidence_root=cfg.evidence_root,
        environment=cfg.name,
        build=build,
        case=case,
        auditor=request.getfixturevalue("auditor"),
        brand=request.getfixturevalue("brand"),
        client_public_ip=cfg.client_public_ip,
    )
    params = getattr(request.node, "callspec", None)
    if params is not None:
        sess.variant = params.id
        sess.observe(f"parâmetros: {params.id}")
    with sess:
        if case.destructive:
            try:
                cfg.assert_destructive_allowed(request.config.getoption("--allow-destructive"))
            except DestructiveNotAllowed as exc:
                sess.finalize("not_executed", f"não executado: {exc}")
                pytest.skip(f"not_executed: {exc}")
        yield sess
    verdict, msg = _verdict(request.node)
    actual = sess.actual if verdict == "pass" else (msg if not sess.actual else f"{sess.actual} | {msg}")
    path = sess.finalize(verdict, actual)
    request.node.user_properties.append(("evidence", str(path)))


def pytest_terminal_summary(terminalreporter, exitstatus, config) -> None:  # noqa: ANN001
    paths = [
        v
        for reps in terminalreporter.stats.values()
        for rep in reps
        for k, v in getattr(rep, "user_properties", [])
        if k == "evidence"
    ]
    if paths:
        terminalreporter.write_sep("-", f"evidência gravada: {len(set(paths))} registros")


# ---------------------------------------------------------------------------- clients (T018)
@pytest.fixture
def http(env: AuditConfig) -> Iterator[AuditHTTP]:
    with AuditHTTP(env) as client:
        yield client


@pytest.fixture
def fresh_http(env: AuditConfig) -> Iterator[AuditHTTP]:
    """No keep-alive: every request on a new connection (spreads across replicas)."""
    with AuditHTTP(env, fresh_connections=True) as client:
        yield client


@pytest.fixture
async def async_http(env: AuditConfig):
    n = env.limits["attempts_n"]
    client = AsyncAuditHTTP(env, pool=max(100, 3 * n + 10))
    try:
        yield client
    finally:
        await client.aclose()


@pytest.fixture
def api(env: AuditConfig, http: AuditHTTP) -> FaceGateAPI:
    return FaceGateAPI(env, http)


@pytest.fixture
def accounts(env: AuditConfig) -> Callable[[str, int], list[Account]]:
    def _get(brand_name: str, n: int = 1) -> list[Account]:
        accs = env.accounts(brand_name)
        if len(accs) < n:
            raise NotVerifiable(f"marca {brand_name} precisa de {n} contas de teste; há {len(accs)}")
        return accs[:n]

    return _get


@pytest.fixture
def login_token(api: FaceGateAPI) -> Callable[[Account], Session]:
    def _login(account: Account) -> Session:
        try:
            return api.login(account)
        except ConfigError as exc:
            raise NotVerifiable(str(exc)) from exc

    return _login
