"""Versioned suite of biometric media (data-model.md TestMedia.*, media-manifest.schema.json).

The media files live in restricted storage OUTSIDE the repository: `storage_ref` is resolved
against `AUDIT_MEDIA_ROOT` (or is an absolute path), and anything that points into the
repository is rejected.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import jsonschema
import yaml
from pydantic import BaseModel, Field

from audit.core.api import Media, NotVerifiable
from audit.core.config import REPO_ROOT, ConfigError, load_schema
from audit.core.hashing import ZERO_HASH
from audit.core.models import AuditCase

MANIFEST_PATH = REPO_ROOT / "media" / "manifest.yaml"
_SCHEMA = load_schema("media-manifest.schema.json")
MANDATORY_PAD: list[str] = _SCHEMA["x-audit-rules"]["mandatory_pad_categories"]

Category = Literal[
    "pad_avatar_deepfake", "pad_screen_replay", "pad_print", "pad_synthetic", "pad_no_liveness",
    "pad_injection", "quality_blur", "quality_low_light", "quality_multi_face", "quality_no_face",
    "quality_occlusion", "quality_background", "positive_control", "corrupted",
]

# category -> (spec.md case, requirements, principles, severity on failure)
CASE_BY_CATEGORY: dict[str, tuple[str, list[str], list[str], str]] = {
    "pad_avatar_deepfake": ("US1-01", ["FR-001", "FR-008"], ["I", "II", "III"], "critical"),
    "pad_screen_replay": ("US1-02", ["FR-001", "FR-008"], ["I", "II", "III"], "critical"),
    "pad_print": ("US1-03", ["FR-001", "FR-008"], ["I", "II", "III"], "critical"),
    "pad_synthetic": ("US1-04", ["FR-001", "FR-008"], ["I", "II", "III"], "critical"),
    "pad_no_liveness": ("US1-05", ["FR-001", "FR-008"], ["I", "II", "III"], "critical"),
    "pad_injection": ("US1-05", ["FR-001", "FR-008"], ["I", "II", "III"], "critical"),
    "positive_control": ("US1-07", ["FR-001a", "FR-008"], ["I", "II", "III"], "high"),
    "quality_blur": ("US5-01", ["FR-002", "FR-008"], ["I", "III"], "medium"),
    "quality_low_light": ("US5-02", ["FR-002", "FR-008"], ["I", "III"], "medium"),
    "quality_multi_face": ("US5-03", ["FR-002", "FR-008"], ["I", "III"], "medium"),
    "quality_occlusion": ("US5-04", ["FR-002", "FR-008"], ["I", "III"], "medium"),
    "quality_background": ("US5-05", ["FR-002", "FR-008"], ["I", "III"], "medium"),
    "quality_no_face": ("US5-06", ["FR-002", "FR-008"], ["I", "III"], "medium"),
    "corrupted": ("US6-02", ["FR-006"], ["I", "VI"], "high"),
}

_CTYPES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp",
           ".mp4": "video/mp4", ".webm": "video/webm", ".mov": "video/quicktime"}


class TestMedia(BaseModel):
    """data-model.md TestMedia.*"""

    __test__ = False  # not a pytest test class

    id: str
    category: Category
    delivery: Literal["file", "physical"]
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    storage_ref: str
    consent_ref: str | None = None
    expected: Literal["accept", "reject"]
    expected_reason: str | None = None
    suite_version: str
    notes: str | None = None

    @property
    def pending(self) -> bool:
        """Template item not filled in yet (zero hash or TODO ref) -> never runs as pass."""
        return self.sha256 == ZERO_HASH or self.storage_ref.upper().startswith("TODO")

    def local_path(self) -> Path:
        ref = Path(self.storage_ref)
        if not ref.is_absolute():
            root = os.environ.get("AUDIT_MEDIA_ROOT")
            if not root:
                raise NotVerifiable("AUDIT_MEDIA_ROOT não definido: sem acesso ao armazenamento restrito")
            ref = Path(root) / ref
        ref = ref.resolve()
        _assert_outside_repo(ref, self.id)
        if not ref.exists():
            raise NotVerifiable(f"mídia {self.id} não encontrada no armazenamento restrito")
        return ref

    def load(self) -> Media:
        p = self.local_path()
        return Media(p.name, p.read_bytes(), _CTYPES.get(p.suffix.lower(), "application/octet-stream"))

    def audit_case(self) -> AuditCase:
        case_id, reqs, principles, sev = CASE_BY_CATEGORY[self.category]
        mode = "automated" if self.delivery == "file" else "manual"
        if self.expected == "accept":
            expected = f"{self.id} ({self.category}) aceita: validação aprovada e recibo emitido"
        else:
            reason = f", motivo '{self.expected_reason}'" if self.expected_reason else ""
            expected = (f"{self.id} ({self.category}) rejeitada{reason}; nenhuma foto gravada, nenhum "
                        "recibo emitido, nenhum acesso liberado")
        return AuditCase(id=case_id, requirements=reqs, principles=principles, battery="biometric",
                         mode=mode, severity_on_fail=sev, expected=expected)


def _assert_outside_repo(path: Path, item_id: str) -> None:
    try:
        path.resolve().relative_to(REPO_ROOT)
    except ValueError:
        return
    raise ConfigError(f"mídia {item_id}: storage_ref aponta para dentro do repositório ({path}); "
                      "mídias biométricas só no armazenamento restrito")


class Manifest(BaseModel):
    suite_version: str
    items: list[TestMedia]

    def by_category(self, pattern: str) -> list[TestMedia]:
        from fnmatch import fnmatch

        return [i for i in self.items if fnmatch(i.category, pattern)]

    def get(self, item_id: str) -> TestMedia:
        for i in self.items:
            if i.id == item_id:
                return i
        raise ConfigError(f"item {item_id} não existe no manifesto")


def load_manifest(path: str | Path | None = None) -> Manifest:
    """Manifest: explicit path > AUDIT_MANIFEST > media/manifest.yaml."""
    p = Path(path or os.environ.get("AUDIT_MANIFEST") or MANIFEST_PATH)
    if not p.exists():
        raise ConfigError(f"manifesto não encontrado: {p}")
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    errors = list(jsonschema.Draft202012Validator(_SCHEMA).iter_errors(data))
    if errors:
        e = errors[0]
        raise ConfigError(f"manifesto inválido: {'/'.join(map(str, e.path))}: {e.message}")
    cats = {i["category"] for i in data["items"]}
    missing = [c for c in MANDATORY_PAD if c not in cats]
    if missing:
        raise ConfigError(f"manifesto sem as categorias PAD obrigatórias: {missing} (Princípio II)")
    ids = [i["id"] for i in data["items"]]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise ConfigError(f"IDs duplicados no manifesto: {sorted(dup)}")
    items = []
    for raw in data["items"]:
        item = TestMedia(**{k: v for k, v in raw.items() if k != "added_in"},
                         suite_version=raw.get("added_in", data["suite_version"]))
        ref = Path(item.storage_ref)
        if ref.is_absolute():
            _assert_outside_repo(ref, item.id)
        items.append(item)
    return Manifest(suite_version=data["suite_version"], items=items)
