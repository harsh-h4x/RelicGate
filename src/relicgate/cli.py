"""Offline checks for staged release evidence; never executes artifacts."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path
from typing import Any

from . import __version__
from .reporting import render_jsonl, render_markdown

MAX_META = 8 * 1024 * 1024
MAX_ARTIFACT = 2 * 1024 * 1024 * 1024
MAX_ENTRIES = 10_000
MAX_TOTAL = 8 * 1024 * 1024 * 1024
DIGEST_RE = re.compile(r"^[a-fA-F0-9]{64}$")
LINE_RE = re.compile(r"^([a-fA-F0-9]{64}) [ *](.+)$")
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


class InputError(ValueError):
    """Invalid or unsafe evidence input."""


def relname(value: str) -> str:
    """Accept only portable, canonical relative POSIX-style paths."""
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise InputError("empty or overlong relative path")
    parts = value.split("/")
    for component in parts:
        if (
            component in ("", ".", "..")
            or component.endswith((" ", "."))
            or component.startswith(" ")
            or any(c in component for c in '\\:<>|?*"')
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in component)
            or unicodedata.normalize("NFC", component) != component
            or component.split(".")[0].upper() in RESERVED
        ):
            raise InputError("unsafe or nonportable relative path")
    return value


def check_path(root: Path, relative: str) -> Path:
    current = root
    parts = relname(relative).split("/")
    for i, component in enumerate(parts):
        current = current / component
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise InputError("symlink or reparse point is not allowed")
        if i < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise InputError("parent component is not a directory")
        if i == len(parts) - 1 and not stat.S_ISREG(info.st_mode):
            raise InputError("evidence must be a regular file")
    return current


def safe_read(root: Path, relative: str, limit: int, *, digest: bool = False) -> tuple[Any, int]:
    path = check_path(root, relative)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    before = path.stat()
    fd = os.open(path, flags)
    try:
        start = os.fstat(fd)
        if not stat.S_ISREG(start.st_mode) or start.st_size > limit:
            raise InputError("file type or size exceeds policy limit")
        def fingerprint(info: os.stat_result) -> tuple[int, ...]:
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if start.st_size != before.st_size or (os.name != "nt" and fingerprint(start) != fingerprint(before)):
            raise InputError("file changed before reading")
        count = 0
        hasher = hashlib.sha256()
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, min(1024 * 1024, limit - count + 1))
            if not chunk:
                break
            count += len(chunk)
            if count > limit:
                raise InputError("file exceeds read limit")
            if digest:
                hasher.update(chunk)
            else:
                chunks.append(chunk)
        end = os.fstat(fd)
        after = check_path(root, relative).stat()
        if (count != start.st_size or fingerprint(start) != fingerprint(end)
                or fingerprint(before) != fingerprint(after)):
            raise InputError("file changed during verification")
        return (hasher.hexdigest() if digest else b"".join(chunks), count)
    finally:
        os.close(fd)


def parse_manifest(data: bytes) -> dict[str, str]:
    try:
        lines = data.decode("utf-8").split("\n")
    except UnicodeError as exc:
        raise InputError("manifest is not UTF-8") from exc
    result: dict[str, str] = {}
    folded: set[str] = set()
    for number, original in enumerate(lines, 1):
        line = original.removesuffix("\r")
        if not line or line.startswith("#"):
            continue
        match = LINE_RE.fullmatch(line)
        if not match:
            raise InputError(f"invalid SHA-256 manifest line {number}")
        digest, filename = match.groups()
        filename = relname(filename)
        key = filename.casefold()
        if key in folded:
            raise InputError(f"duplicate or case-colliding manifest path at line {number}")
        folded.add(key)
        result[filename] = digest.lower()
        if len(result) > MAX_ENTRIES:
            raise InputError("too many manifest entries")
    if not result:
        raise InputError("manifest is empty")
    return result


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise InputError("duplicate JSON object key")
        obj[key] = value
    return obj


def inspect_sbom(data: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                         parse_constant=lambda _: (_ for _ in ()).throw(InputError("nonstandard JSON constant")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InputError("invalid or too-deep SBOM JSON") from exc
    if not isinstance(doc, dict):
        raise InputError("SBOM must be a JSON object")

    def required(obj: dict[str, Any], key: str) -> str:
        value = obj.get(key)
        if (not isinstance(value, str) or not value.strip() or len(value) > 512
                or any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in value)):
            raise InputError(f"SBOM missing valid {key}")
        return value

    if doc.get("bomFormat") == "CycloneDX":
        version = required(doc, "specVersion")
        entries = doc.get("components", [])
        name = "CycloneDX"
    elif isinstance(doc.get("spdxVersion"), str) and doc["spdxVersion"].startswith("SPDX-2."):
        version = required(doc, "spdxVersion")
        required(doc, "SPDXID")
        required(doc, "name")
        entries = doc.get("packages", [])
        name = "SPDX"
    else:
        raise InputError("expected CycloneDX JSON or SPDX 2.x JSON")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise InputError("SBOM components/packages must be a bounded array")
    if not entries:
        raise InputError("SBOM has no components/packages")
    for entry in entries:
        if not isinstance(entry, dict):
            raise InputError("SBOM entry is not an object")
        required(entry, "name")
    return {"format": name, "version": version, "entries": len(entries), "validation": "basic_metadata_only"}


def inventory(root: Path) -> set[str]:
    found: set[str] = set()
    pending = [root]
    count = 0
    while pending:
        folder = pending.pop()
        with os.scandir(folder) as items:
            for item in items:
                count += 1
                if count > MAX_ENTRIES:
                    raise InputError("inventory entry limit exceeded")
                path = Path(item.path)
                relative = relname(path.relative_to(root).as_posix())
                info = item.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise InputError("symlink or reparse point in inventory")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                elif stat.S_ISREG(info.st_mode):
                    found.add(relative)
                else:
                    raise InputError("non-regular entry in inventory")
    return found


def verify(root: Path, manifest: str, required_paths: list[str], sbom: str | None, strict: bool) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    artifacts: list[dict[str, Any]] = []
    metadata = None
    def finding(code: str, path: str, message: str) -> None:
        findings.append({"code": code, "path": path, "message": message})
    try:
        manifest = relname(manifest)
        raw, _ = safe_read(root, manifest, MAX_META)
        entries = parse_manifest(raw)
        if manifest.casefold() in {name.casefold() for name in entries}:
            raise InputError("manifest cannot include itself")
    except (InputError, OSError) as exc:
        finding("manifest_invalid", manifest, exc.args[0] if isinstance(exc, InputError) else "manifest unreadable")
        return {"schema": "relicgate/report/v1", "status": "error", "artifacts": [], "sbom": None, "findings": findings}

    required = {relname(p) for p in required_paths}
    if sbom:
        sbom = relname(sbom)
        required.add(sbom)
    for path in sorted(required - entries.keys()):
        finding("required_missing", path, "required evidence not listed in manifest")

    total = 0
    for path, expected in sorted(entries.items()):
        row: dict[str, Any] = {"path": path, "expected_sha256": expected}
        try:
            remaining = MAX_TOTAL - total
            actual, size = safe_read(root, path, min(MAX_ARTIFACT, remaining), digest=True)
            total += size
            row.update(actual_sha256=actual, size_bytes=size, status="ok" if actual == expected else "mismatch")
            if actual != expected:
                finding("hash_mismatch", path, "SHA-256 does not match manifest")
        except (InputError, OSError) as exc:
            row["status"] = "unreadable"
            finding("artifact_unreadable", path, exc.args[0] if isinstance(exc, InputError) else "missing or inaccessible artifact")
        artifacts.append(row)
    if sbom and any(a["path"] == sbom and a["status"] == "ok" for a in artifacts):
        try:
            raw, _ = safe_read(root, sbom, MAX_META)
            if hashlib.sha256(raw).hexdigest() != entries[sbom]:
                raise InputError("SBOM changed after artifact verification")
            metadata = inspect_sbom(raw)
        except (InputError, OSError) as exc:
            finding("sbom_invalid", sbom, exc.args[0] if isinstance(exc, InputError) else "SBOM unreadable")
    if strict:
        try:
            for path in sorted(inventory(root) - set(entries) - {manifest}):
                finding("unlisted_file", path, "staged file not covered by manifest")
        except (InputError, OSError) as exc:
            finding("inventory_invalid", ".", exc.args[0] if isinstance(exc, InputError) else "inventory unreadable")
    return {"schema": "relicgate/report/v1", "status": "fail" if findings else "pass",
            "artifacts": artifacts, "sbom": metadata,
            "findings": sorted(findings, key=lambda f: (f["path"], f["code"]))}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline release manifest and SBOM policy verification.")
    parser.add_argument("--version", action="version", version=f"relicgate {__version__}")
    parser.add_argument("root", type=Path, help="staged release directory (read-only check)")
    parser.add_argument("--manifest", help="manifest path relative to root (default: SHA256SUMS)")
    parser.add_argument("--policy", type=Path, help="trusted versioned JSON policy file outside staging")
    parser.add_argument("--require", action="append", default=[], metavar="PATH", help="require a checksummed path (repeatable)")
    parser.add_argument("--sbom", metavar="PATH", help="require + perform basic JSON SBOM metadata checks")
    parser.add_argument("--strict", action="store_true", help="reject unlisted files and unsafe inventory entries")
    parser.add_argument("--format", choices=("json", "jsonl", "text", "markdown"), default="text")
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve(strict=True)
        if not root.is_dir():
            raise InputError("root is not a directory")
        from .policy import load_policy, merge_policy
        selected = merge_policy(load_policy(args.policy) if args.policy else None,
                                manifest=args.manifest, required=args.require,
                                sbom=args.sbom, strict=args.strict)
        report = verify(root, selected.manifest, list(selected.required), selected.sbom, selected.strict)
    except InputError as exc:
        parser.exit(2, f"relicgate: {exc}\n")
    except (OSError, RuntimeError):
        parser.exit(2, "relicgate: invalid root or unreadable policy file\n")
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    elif args.format == "jsonl":
        print(render_jsonl(report), end="")
    elif args.format == "markdown":
        print(render_markdown(report), end="")
    else:
        print(f"RelicGate: {report['status'].upper()} | {len(report['artifacts'])} artifacts | {len(report['findings'])} findings")
        for finding in report["findings"]:
            print(f"  {finding['code']}: {finding['path']!r}: {finding['message']}")
        if report["sbom"]:
            sbom = report["sbom"]
            print(f"  SBOM: {sbom['format']} {sbom['version']}, {sbom['entries']} entries (basic metadata only)")
    return {"pass": 0, "fail": 1, "error": 2}[report["status"]]
