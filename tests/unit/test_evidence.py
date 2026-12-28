"""T019: unit tests for masking and the evidence recorder.

A defect here voids Principle I for every battery, so these tests run with no
environment (no --env) and in CI.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from audit.core.evidence import EvidenceSession, mask_exchange, mask_obj, mask_url, scan_for_secrets, verify
from audit.core.hashing import sha256_text
from audit.core.models import AuditCase, Exchange, Finding, classify_attempt

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEyMyJ9.c2lnbmF0dXJlLXNlY3JldA"
RECEIPT = "rcpt_9f8e7d6c5b4a3210fedcba"


def _case(case_id: str = "US2-04", battery: str = "api") -> AuditCase:
    return AuditCase(
        id=case_id,
        requirements=["FR-003a"],
        principles=["V"],
        battery=battery,
        severity_on_fail="critical",
        expected="rejeitado",
    )


def _exchange() -> Exchange:
    return Exchange(
        method="POST",
        url=f"https://api.test/users/1/photo?receipt={RECEIPT}&x=1",
        request_headers={"Authorization": f"Bearer {JWT}", "Cookie": "sid=abc123456789", "Accept": "*/*"},
        request_body={"form": {"receipt": RECEIPT, "userId": "1"}, "json": {"password": "s3nh@"}},
        status=400,
        response_headers={"Set-Cookie": "sid=zzz", "Content-Type": "application/json"},
        response_body={"code": "INVALID", "accessToken": JWT, "image": "A" * 400, "msg": f"token {JWT}"},
    )


class TestMasking:
    def test_no_secret_in_clear(self) -> None:
        dumped = json.dumps(mask_exchange(_exchange()))
        for secret in (JWT, RECEIPT, "abc123456789", "s3nh@", "A" * 400):
            assert secret not in dumped

    def test_receipt_hash_allows_reuse_proof(self) -> None:
        masked = mask_obj({"receipt": RECEIPT})["receipt"]
        assert masked.startswith("***")
        assert masked.endswith(sha256_text(RECEIPT))
        assert masked[3:9] == RECEIPT[-6:]

    def test_short_secret_has_no_tail(self) -> None:
        masked = mask_obj({"password": "abc"})["password"]
        assert masked.startswith("*** sha256:")

    def test_bearer_scheme_kept(self) -> None:
        h = mask_exchange(_exchange())["request_headers"]["Authorization"]
        assert h.startswith("Bearer ***")

    def test_base64_image_replaced_by_hash(self) -> None:
        out = mask_obj({"image": "A" * 400})
        assert out["image"]["masked"] == "base64"
        assert out["image"]["sha256"] == sha256_text("A" * 400)

    def test_query_param_masked(self) -> None:
        url = mask_url(f"https://h/p?receipt={RECEIPT}&x=1")
        assert RECEIPT not in url and "x=1" in url

    def test_ticket_masked_in_body_header_and_url(self) -> None:
        ticket = "tk_9f8e7d6c5b4a3210"
        ex = Exchange(
            method="GET", url=f"wss://h/v1/stream?ticket={ticket}", status=101,
            request_headers={"X-Stream-Ticket": ticket, "Authorization": f"Bearer {ticket}"},
            response_body={"ticket": ticket, "expiresIn": 60, "msg": f"abrir wss://h/v1/stream?ticket={ticket}"},
        )
        masked = mask_exchange(ex)
        assert ticket not in json.dumps(masked)
        assert masked["response_body"]["ticket"].endswith(sha256_text(ticket))
        assert masked["response_body"]["expiresIn"] == 60

    def test_scan_finds_clear_ticket(self, tmp_path: Path) -> None:
        f = tmp_path / "x.json"
        f.write_text('{"ticket": "tk_123456", "url": "wss://h/s?ticket=tk_123456"}', encoding="utf-8")
        assert set(scan_for_secrets(f)) == {"ticket-field", "ticket-query"}

    def test_idempotent(self) -> None:
        once = mask_obj({"token": JWT})
        assert mask_obj(once) == once


class TestRecorder:
    def _session(self, tmp_path: Path, case: AuditCase | None = None, build: str = "1.2.3") -> EvidenceSession:
        return EvidenceSession(
            evidence_root=tmp_path, environment="homolog", build=build, case=case or _case(),
            auditor="qa", brand="nicbrain", client_public_ip="203.0.113.7",
        )

    def test_layout_and_files(self, tmp_path: Path) -> None:
        s = self._session(tmp_path)
        s.add_exchange(_exchange())
        s.side_effect_checked("no_photo_saved")
        d = s.finalize("pass", "rejeitado com 400")
        rel = d.relative_to(tmp_path).parts
        assert rel[0] == "homolog" and rel[1] == "1.2.3" and rel[3] == "US2-04" and rel[4] == s.run_id
        assert len(rel[2]) == 10  # YYYY-MM-DD
        for f in ("request.json", "response.json", "meta.json", "summary.md"):
            assert (d / f).exists()
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        assert meta["verdict"] == "pass"
        assert meta["side_effects_checked"] == ["no_photo_saved"]
        assert meta["timestamp"][-6] in "+-" or meta["timestamp"].endswith("Z")

    def test_files_have_no_secrets(self, tmp_path: Path) -> None:
        s = self._session(tmp_path)
        s.add_exchange(_exchange())
        s.observe(f"usado token {JWT}")
        d = s.finalize("fail", f"aceitou recibo {JWT}")
        for f in d.iterdir():
            text = f.read_text(encoding="utf-8")
            assert JWT not in text and RECEIPT not in text, f.name

    def test_invalid_meta_becomes_not_executed(self, tmp_path: Path) -> None:
        # biometric case without a model -> schema requires media+model for US1/US5
        s = self._session(tmp_path, case=_case("US1-01", "biometric"))
        d = s.finalize("pass", "rejeitado")
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        assert meta["verdict"] == "not_executed"
        assert "evidência inválida" in meta["observations"]

    def test_biometric_valid_with_media_and_model(self, tmp_path: Path) -> None:
        s = self._session(tmp_path, case=_case("US1-01", "biometric"))
        s.add_media("pad-001", "a" * 64)
        s.set_model("liveness", "1.0", "b" * 64)
        d = s.finalize("pass", "rejeitado")
        assert json.loads((d / "meta.json").read_text(encoding="utf-8"))["verdict"] == "pass"

    def test_finalize_is_idempotent(self, tmp_path: Path) -> None:
        s = self._session(tmp_path)
        assert s.finalize("pass", "ok") == s.finalize("fail", "x")

    def test_verify_flags_not_executed_and_secrets(self, tmp_path: Path) -> None:
        self._session(tmp_path).finalize("pass", "ok")
        s2 = self._session(tmp_path, case=_case("US2-05"))
        d2 = s2.finalize("not_executed", "sem recibo válido")
        (d2 / "leak.json").write_text(json.dumps({"h": f"Bearer {JWT}"}), encoding="utf-8")
        res = verify(tmp_path, "homolog", "1.2.3")
        assert res["cases"]["US2-04"] == "pass"
        assert res["cases"]["US2-05"] == "not_executed"
        assert any("jwt" in s or "bearer" in s for s in res["secrets"])

    def test_verify_worst_verdict_across_variants(self, tmp_path: Path) -> None:
        for variant, verdict in (("a", "pass"), ("b", "not_applicable"), ("c", "fail"), ("d", "pass")):
            s = self._session(tmp_path, case=_case("US2-05"))
            s.variant = variant
            s.finalize(verdict, "x")
        res = verify(tmp_path, "homolog", "1.2.3")
        assert res["cases"]["US2-05"] == "fail"
        assert res["variants"]["US2-05[b]"] == "not_applicable"

    def test_verify_corrupted_meta_not_executed(self, tmp_path: Path) -> None:
        d = self._session(tmp_path).finalize("pass", "ok")
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        del meta["build"]
        (d / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        res = verify(tmp_path, "homolog", "1.2.3")
        assert res["cases"]["US2-04"] == "not_executed"
        assert res["invalid"]


class TestModels:
    def test_case_id_validated(self) -> None:
        with pytest.raises(ValueError):
            _case("US2-4")

    def test_finding_requires_regression_case(self) -> None:
        with pytest.raises(ValueError):
            Finding(id="F-001", case_id="US2-04", evidence_paths=["x"], severity="critical", status="retested_pass")
        Finding(id="F-001", case_id="US2-04", evidence_paths=["x"], severity="critical",
                status="retested_pass", regression_case_id="US2-04")

    @pytest.mark.parametrize(
        ("status", "body", "expected"),
        [(429, None, "rate_limited"), (400, {"code": "NO_FACE"}, "processed"),
         (403, {"code": "TOO_MANY_ATTEMPTS"}, "rate_limited"), (200, {}, "processed"), (503, None, "error")],
    )
    def test_classify_attempt(self, status: int, body: object, expected: str) -> None:
        assert classify_attempt(status, body, [429], "TOO_MANY") == expected


class TestStructured4xx:
    def _resp(self, status: int, body: bytes, ctype: str) -> httpx.Response:
        return httpx.Response(status, content=body, headers={"content-type": ctype})

    def test_accepts_problem_json(self) -> None:
        from audit.core.assertions import assert_structured_4xx

        assert_structured_4xx(self._resp(400, b'{"type":"x","title":"Bad","status":400}', "application/problem+json"))

    @pytest.mark.parametrize(
        ("status", "body", "ctype"),
        [
            (500, b'{"code":"E","message":"m"}', "application/json"),
            (400, b"<html>Bad Request</html>", "text/html"),
            (400, b'{"code":"E","message":"System.NullReferenceException at Foo"}', "application/json"),
            (400, b'{"foo":1}', "application/json"),
        ],
    )
    def test_rejects_unstructured(self, status: int, body: bytes, ctype: str) -> None:
        from audit.core.assertions import assert_structured_4xx

        with pytest.raises(AssertionError):
            assert_structured_4xx(self._resp(status, body, ctype))
