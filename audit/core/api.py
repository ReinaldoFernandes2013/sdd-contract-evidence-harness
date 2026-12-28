"""Builds the Face Gate requests from the endpoint configuration.

The system's request format (field names, where the receipt goes, JSON paths in the response)
comes from `config/<env>.yaml` (endpoint properties in environment-config.schema.json), so
the test code does not depend on the real API contract.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import Any

import httpx

from audit.core.config import Account, AuditConfig, Endpoint
from audit.core.hashing import sha256_bytes
from audit.core.http import AuditHTTP, RequestSpec


class NotVerifiable(Exception):
    """A required check cannot be done in this environment -> the case is `not_executed`."""


def jpath(obj: Any, path: str | None) -> Any:
    """Simple dot path: 'data.items.0.receipt'."""
    if not path:
        return None
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
        if cur is None:
            return None
    return cur


def safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def neutral_png(width: int = 64, height: int = 64, gray: int = 128) -> bytes:
    """Valid gray PNG with no face, generated in memory. Used as the media for limit and
    receipt attempts when `limits.attempt_media` is not configured."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + bytes([gray]) * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


@dataclass
class Session:
    account: Account
    token: str
    user_id: str | None

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


@dataclass
class ValidationResult:
    status: int
    accepted: bool
    receipt: str | None
    reason: str | None
    access_granted: bool | None
    body: Any


@dataclass
class Media:
    filename: str
    content: bytes
    content_type: str

    @property
    def sha256(self) -> str:
        return sha256_bytes(self.content)


class FaceGateAPI:
    def __init__(self, cfg: AuditConfig, http: AuditHTTP | None = None) -> None:
        self.cfg = cfg
        self.http = http or AuditHTTP(cfg)

    # ------------------------------------------------------------------ login
    def login(self, account: Account) -> Session:
        ep = self.cfg.endpoint("login")
        ufield = ep.opt("username_field", "username")
        pfield = ep.opt("password_field", "password")
        payload = {ufield: account.username, pfield: account.password, **ep.opt("extra_fields", {})}
        body_kind = ep.opt("body", "json")
        spec = RequestSpec(method=ep.method, url=ep.format_path())
        if body_kind == "form":
            spec.data = payload
        else:
            spec.json = payload
        resp = self.http.send(spec)
        if resp.status_code >= 400:
            raise NotVerifiable(f"login de {account.brand}/{account.label} falhou: HTTP {resp.status_code}")
        body = safe_json(resp) or {}
        token = jpath(body, ep.opt("token_path"))
        for key in ("access_token", "accessToken", "token"):
            token = token or body.get(key) if isinstance(body, dict) else token
        if not token:
            raise NotVerifiable("login sem token: configure endpoints.login.token_path")
        user_id = account.user_id or jpath(body, ep.opt("user_id_path"))
        return Session(account=account, token=str(token), user_id=str(user_id) if user_id else None)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _path_params(ep: Endpoint, user_id: str | None) -> dict[str, Any]:
        if "{user_id}" in ep.path and not user_id:
            raise NotVerifiable(f"endpoint {ep.name} exige user_id: configure accounts[].user_id")
        return {"user_id": user_id} if user_id else {}

    def _body_with_media(self, ep: Endpoint, media: Media | None, fields: dict[str, Any]) -> RequestSpec:
        spec = RequestSpec(method=ep.method, url="")
        kind = ep.opt("body", "multipart" if media else "json")
        fields = {**ep.opt("extra_fields", {}), **fields}
        if kind == "multipart":
            spec.data = {k: str(v) for k, v in fields.items()}
            if media:
                spec.files = {ep.opt("media_field", "file"): (media.filename, media.content, media.content_type)}
        elif kind == "json":
            if media:
                import base64

                fields[ep.opt("media_field", "image")] = base64.b64encode(media.content).decode()
            spec.json = fields
        elif kind == "form":
            spec.data = fields
        return spec

    # ------------------------------------------------------------------ face_validate
    def validate_spec(self, session: Session | None, media: Media, user_id: str | None = None) -> RequestSpec:
        ep = self.cfg.endpoint("face_validate")
        uid = user_id or (session.user_id if session else None)
        fields: dict[str, Any] = {}
        if "{user_id}" not in ep.path and ep.opt("user_field") and uid:
            fields[ep.opt("user_field")] = uid
        spec = self._body_with_media(ep, media, fields)
        spec.url = ep.format_path(**self._path_params(ep, uid)) if "{user_id}" in ep.path else ep.path
        if session:
            spec.headers.update(session.headers)
        return spec

    def interpret_validation(self, resp: httpx.Response) -> ValidationResult:
        ep = self.cfg.endpoint("face_validate")
        body = safe_json(resp)
        receipt = jpath(body, ep.opt("receipt_path"))
        access = jpath(body, ep.opt("access_path"))
        reason = jpath(body, ep.opt("reason_path"))
        if reason is None and isinstance(body, dict):
            reason = body.get("code") or body.get("reason") or body.get("title") or body.get("message")
        ok = 200 <= resp.status_code < 300
        if ep.opt("receipt_path"):
            ok = ok and bool(receipt)
        if ep.opt("access_path"):
            ok = ok and access is True
        return ValidationResult(
            status=resp.status_code,
            accepted=ok,
            receipt=str(receipt) if receipt else None,
            reason=str(reason) if reason is not None else None,
            access_granted=access if isinstance(access, bool) else None,
            body=body,
        )

    def validate(self, session: Session | None, media: Media, user_id: str | None = None) -> ValidationResult:
        return self.interpret_validation(self.http.send(self.validate_spec(session, media, user_id)))

    # ------------------------------------------------------------------ photo_save
    def save_spec(
        self,
        session: Session | None,
        *,
        target_user_id: str | None,
        receipt: str | None,
        media: Media | None,
    ) -> RequestSpec:
        ep = self.cfg.endpoint("photo_save")
        rfield = ep.opt("receipt_field", "receipt")
        rin = ep.opt("receipt_in", "form" if ep.opt("body", "multipart") == "multipart" else "json")
        fields: dict[str, Any] = {}
        if "{user_id}" not in ep.path and ep.opt("user_field") and target_user_id:
            fields[ep.opt("user_field")] = target_user_id
        if receipt is not None and rin in ("form", "json"):
            fields[rfield] = receipt
        spec = self._body_with_media(ep, media, fields)
        spec.url = ep.format_path(**self._path_params(ep, target_user_id)) if "{user_id}" in ep.path else ep.path
        if receipt is not None and rin == "header":
            spec.headers[ep.opt("receipt_header", "X-FaceGate-Receipt")] = receipt
        if receipt is not None and rin == "query":
            spec.params = {rfield: receipt}
        if session:
            spec.headers.update(session.headers)
        return spec

    def save_photo(
        self, session: Session | None, *, target_user_id: str | None, receipt: str | None, media: Media | None
    ) -> httpx.Response:
        return self.http.send(self.save_spec(session, target_user_id=target_user_id, receipt=receipt, media=media))

    # ------------------------------------------------------------------ photo_get (side effect)
    def photo_fingerprint(self, session: Session, user_id: str | None = None) -> str:
        """Fingerprint of the user's current photo state (status + hash of the body). Any
        change between before and after means a write happened."""
        if not self.cfg.has_endpoint("photo_get"):
            raise NotVerifiable("endpoint photo_get não configurado: não é possível provar 'no_photo_saved'")
        ep = self.cfg.endpoint("photo_get")
        uid = user_id or session.user_id
        path = ep.format_path(**self._path_params(ep, uid)) if "{user_id}" in ep.path else ep.path
        params = {ep.opt("user_field"): uid} if ep.opt("user_field") and "{user_id}" not in ep.path else None
        resp = self.http.send(RequestSpec(method=ep.method, url=path, headers=dict(session.headers), params=params))
        if resp.status_code >= 500:
            raise NotVerifiable(f"photo_get retornou {resp.status_code}")
        return f"{resp.status_code}:{sha256_bytes(resp.content)}"

    # ------------------------------------------------------------------ model_info
    def model_info(self) -> list[dict[str, str]]:
        ep = self.cfg.endpoint("model_info")
        resp = self.http.send(RequestSpec(method=ep.method, url=ep.path))
        body = safe_json(resp)
        if resp.status_code != 200 or body is None:
            raise NotVerifiable(f"model_info retornou {resp.status_code}")
        items = body if isinstance(body, list) else body.get("models", [body]) if isinstance(body, dict) else []
        out = []
        for m in items:
            if isinstance(m, dict) and {"name", "version", "sha256"} <= m.keys():
                out.append({"name": str(m["name"]), "version": str(m["version"]), "sha256": str(m["sha256"]).lower()})
        if not out:
            raise NotVerifiable("model_info não expõe name/version/sha256: use --manual ou --onnx-file")
        return out


def attempt_media(cfg: AuditConfig) -> Media:
    path = cfg.limits.get("attempt_media")
    if path:
        from pathlib import Path

        p = Path(path)
        ct = "image/png" if p.suffix.lower() == ".png" else "image/jpeg"
        return Media(p.name, p.read_bytes(), ct)
    return Media("neutral.png", neutral_png(), "image/png")
