"""Bounded, explicit versioned team policy loading (no network access)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .cli import InputError, relname, safe_read, unique_object

MAX_POLICY_BYTES = 64 * 1024
MAX_REQUIRED = 128


@dataclass(frozen=True)
class Policy:
    manifest: str = "SHA256SUMS"
    required: tuple[str, ...] = ()
    sbom: str | None = None
    strict: bool = False


def parse_policy(raw: bytes) -> Policy:
    """Read only an explicit v1 policy; reject typos and unknown versions."""
    if len(raw) > MAX_POLICY_BYTES:
        raise InputError("policy exceeds 64 KiB limit")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InputError("invalid policy JSON") from exc
    if not isinstance(data, dict) or data.get("schema") != "relicgate/policy/v1":
        raise InputError("expected relicgate/policy/v1 policy object")
    allowed = {"schema", "manifest", "required", "sbom", "strict"}
    if data.keys() - allowed:
        raise InputError("unknown policy field")
    manifest = relname(data.get("manifest", "SHA256SUMS"))
    required = data.get("required", [])
    if not isinstance(required, list) or len(required) > MAX_REQUIRED:
        raise InputError("required policy paths must be a bounded array")
    paths = tuple(relname(path) for path in required)
    if len({p.casefold() for p in paths}) != len(paths):
        raise InputError("duplicate or case-colliding required policy paths")
    sbom = data.get("sbom")
    if sbom is not None:
        sbom = relname(sbom)
    strict = data.get("strict", False)
    if not isinstance(strict, bool):
        raise InputError("strict must be a Boolean")
    return Policy(manifest, paths, sbom, strict)


def load_policy(path: str | Path) -> Policy:
    """Read an explicitly supplied regular file outside release staging."""
    path = Path(path)
    parent = path.parent.resolve(strict=True)
    raw, _ = safe_read(parent, path.name, MAX_POLICY_BYTES)
    return parse_policy(raw)


def merge_policy(policy: Policy | None, *, manifest: str | None = None,
                 required: Iterable[str] = (), sbom: str | None = None,
                 strict: bool = False) -> Policy:
    """CLI options can add constraints but cannot silently weaken policy."""
    base = policy or Policy()
    if policy is not None and manifest is not None and manifest != base.manifest:
        raise InputError("manifest option conflicts with policy")
    if base.sbom is not None and sbom is not None and sbom != base.sbom:
        raise InputError("SBOM option conflicts with policy")
    names = tuple(sorted(set(base.required).union(relname(p) for p in required)))
    if len(names) > MAX_REQUIRED or len({p.casefold() for p in names}) != len(names):
        raise InputError("too many required paths or case-colliding paths")
    chosen_manifest = relname(manifest) if manifest is not None else base.manifest
    chosen_sbom = relname(sbom) if sbom is not None else base.sbom
    return Policy(chosen_manifest, names, chosen_sbom, strict or base.strict)
