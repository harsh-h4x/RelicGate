"""Public Python API for release integrity checks."""
from pathlib import Path
from typing import Any, Iterable

from .cli import InputError, relname, verify


def verify_release(
    root: str | Path,
    *,
    manifest: str = "SHA256SUMS",
    required: Iterable[str] = (),
    sbom: str | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Verify staged files and return relicgate/report/v1 without printing.

    Invalid option/root paths raise InputError or OSError. A report's
    status is pass, fail, or error. Consult the documented trust boundary:
    the manifest must be authenticated separately and staging immutable.
    """
    resolved = Path(root).resolve(strict=True)
    if not resolved.is_dir():
        raise InputError("root is not a directory")
    names = [relname(name) for name in required]
    return verify(resolved, relname(manifest), names, relname(sbom) if sbom is not None else None, strict)


def verify_with_policy(root: str | Path, policy_file: str | Path) -> dict[str, Any]:
    """Verify with a separately authenticated, explicit JSON policy."""
    from .policy import load_policy

    policy = load_policy(policy_file)
    return verify_release(root, manifest=policy.manifest, required=policy.required,
                          sbom=policy.sbom, strict=policy.strict)
