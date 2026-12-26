"""Run the RelicGate verification API on a fixed local staging directory.

Never install dependencies, execute artifacts, retrieve remote data, or emit paths,
hashes, artifact contents, environment variables or exception text in the summary.
Staging must be immutable and populated by the workflow owner beforehand.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# With -I, import project sources explicitly from this trusted action checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from relicgate.api import verify_release  # noqa: E402


def emit(status: str, artifacts: int = 0, findings: int = 0) -> int:
    print(json.dumps({
        "schema": "relicgate/github-action-summary/v1",
        "status": status,
        "artifacts": artifacts,
        "findings": findings,
        "integrity_only": True,
    }, sort_keys=True))
    return {"pass": 0, "fail": 1, "error": 2}[status]


def main(args: list[str] | None = None) -> int:
    args = sys.argv[1:] if args is None else args
    if sys.platform != "linux" or sys.version_info < (3, 10) or len(args) != 1:
        return emit("error")
    try:
        workspace = Path(args[0])
        if not workspace.is_absolute() or workspace.is_symlink() or not workspace.is_dir():
            return emit("error")
        stage = workspace / "release-artifacts"
        if stage.is_symlink() or not stage.is_dir():
            return emit("error")
        # Strict mode rejects files that are not listed in the manifest.
        report = verify_release(stage, manifest="SHA256SUMS", strict=True)
    except (OSError, ValueError):
        return emit("error")
    return emit(report["status"], len(report["artifacts"]), len(report["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())
