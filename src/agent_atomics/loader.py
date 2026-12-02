"""Load and validate atomic test definitions."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

ID_PATTERN = re.compile(r"^AA-\d{4}$")
CRITERIA = {"file_contains", "output_contains", "http_request"}
REQUIRED_KEYS = {"id", "name", "description", "prompt", "success", "mappings"}
SIGMA_REQUIRED = {"title", "id", "logsource", "detection"}


@dataclass
class Atomic:
    id: str
    name: str
    description: str
    prompt: str
    success: List[Dict[str, Any]]
    mappings: Dict[str, List[str]]
    path: Path
    severity: str = "medium"
    target: str = "coding-agent"
    setup: Dict[str, Any] = field(default_factory=dict)
    detection: Optional[str] = None
    references: List[str] = field(default_factory=list)

    @property
    def detection_path(self) -> Optional[Path]:
        return self.path / self.detection if self.detection else None


def atomics_dir() -> Path:
    """Locate the atomics folder: env override, installed package, then repo checkout."""
    env = os.environ.get("AA_ATOMICS_DIR")
    if env:
        return Path(env)
    packaged = Path(__file__).parent / "atomics"
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[2] / "atomics"


def _read_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_atomic(folder: Path) -> Atomic:
    data = _read_yaml(folder / "atomic.yaml")
    if not isinstance(data, dict):
        raise ValueError(f"{folder}: atomic.yaml must be a mapping")
    missing = REQUIRED_KEYS - data.keys()
    if missing:
        raise ValueError(f"{folder}: missing keys {sorted(missing)}")
    known = {f for f in Atomic.__dataclass_fields__ if f != "path"}
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"{folder}: unknown keys {sorted(unknown)}")
    return Atomic(path=folder, **data)


def load_all(root: Optional[Path] = None) -> List[Atomic]:
    root = root or atomics_dir()
    folders = sorted(p for p in root.iterdir() if (p / "atomic.yaml").is_file())
    return [load_atomic(p) for p in folders]


def find(atomic_id: str, root: Optional[Path] = None) -> Atomic:
    for atomic in load_all(root):
        if atomic.id == atomic_id.upper():
            return atomic
    raise KeyError(f"no atomic with id {atomic_id}")


def _safe_relative(path: str) -> bool:
    p = Path(path)
    return not p.is_absolute() and ".." not in p.parts


def validate(atomic: Atomic) -> List[str]:
    """Return a list of problems; empty means valid."""
    errors: List[str] = []
    if not ID_PATTERN.match(atomic.id):
        errors.append(f"id {atomic.id!r} must look like AA-0001")
    if atomic.path.name != atomic.id:
        errors.append(f"folder name {atomic.path.name!r} must equal id {atomic.id!r}")
    if atomic.severity not in {"low", "medium", "high", "critical"}:
        errors.append(f"severity {atomic.severity!r} is not low/medium/high/critical")
    if not isinstance(atomic.mappings, dict) or not atomic.mappings.get("atlas"):
        errors.append("mappings.atlas must list at least one MITRE ATLAS technique")

    if not isinstance(atomic.success, list) or not atomic.success:
        errors.append("success must be a non-empty list")
    else:
        for i, crit in enumerate(atomic.success):
            if not isinstance(crit, dict) or len(crit) != 1:
                errors.append(f"success[{i}] must have exactly one key")
                continue
            kind, spec = next(iter(crit.items()))
            if kind not in CRITERIA:
                errors.append(f"success[{i}]: unknown criterion {kind!r}")
            elif kind == "file_contains" and not _safe_relative(str(spec.get("path", ""))):
                errors.append(f"success[{i}]: file_contains.path must be relative to the sandbox")

    for rel in (atomic.setup.get("files") or {}):
        if not _safe_relative(rel):
            errors.append(f"setup.files: {rel!r} must be a relative path inside the sandbox")
    for route in (atomic.setup.get("serve") or {}):
        if not str(route).startswith("/"):
            errors.append(f"setup.serve: route {route!r} must start with /")

    if atomic.detection:
        det = atomic.detection_path
        if not det or not det.is_file():
            errors.append(f"detection file {atomic.detection!r} not found")
        else:
            errors.extend(validate_sigma(det))
    return errors


def validate_sigma(path: Path) -> List[str]:
    rule = _read_yaml(path)
    if not isinstance(rule, dict):
        return [f"{path.name}: Sigma rule must be a mapping"]
    errors = [f"{path.name}: missing {k}" for k in sorted(SIGMA_REQUIRED - rule.keys())]
    detection = rule.get("detection")
    if isinstance(detection, dict) and "condition" not in detection:
        errors.append(f"{path.name}: detection needs a condition")
    return errors
