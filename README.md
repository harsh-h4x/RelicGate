<p align="center"><img src="assets/banner.svg" alt="RelicGate — Release evidence gate" width="850"></p>

# RelicGate

A Python CLI for checking release artifacts against a trusted SHA-256 manifest, requiring evidence files, reviewing basic CycloneDX/SPDX SBOM metadata and producing machine-readable audit output for CI/CD. Runs offline with no runtime dependencies; it does not execute artifacts or establish publisher authenticity.

## Download / install

[![CI](https://github.com/harsh-h4x/RelicGate/actions/workflows/ci.yml/badge.svg)](https://github.com/harsh-h4x/RelicGate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

- [v0.3.0 preview release](https://github.com/harsh-h4x/RelicGate/releases/tag/v0.3.0): verified Python wheel, source distribution, offline Debian/Kali package and SHA256SUMS.
- [Public GitHub Packages container](https://github.com/users/harsh-h4x/packages/container/package/relicgate): version `0.3.0`.

Download and verify the wheel against the release checksum, then run:

```sh
python -m pip install relicgate-0.3.0-py3-none-any.whl
relicgate --version
```

For a network-disabled container check on a read-only synthetic release (Docker on Linux/WSL):

```sh
docker pull ghcr.io/harsh-h4x/relicgate:0.3.0
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges -v "$PWD/examples/release:/evidence:ro" \
  ghcr.io/harsh-h4x/relicgate:0.3.0 /evidence --sbom bom.json --strict
```

Install the verified [PyPI release](https://pypi.org/project/relicgate/0.3.0/) with `python -m pip install relicgate==0.3.0`, or use the wheel and checksum above. Check the [GHCR package page](https://github.com/users/harsh-h4x/packages/container/package/relicgate) for container digests.

## Checks

A release directory often contains software builds, checksums, SBOMs, and notices. Missing evidence, a stale checksum, an accidentally overwritten binary, or unlisted files can slip through manual review. RelicGate makes these concrete checks reproducible and scriptable.

| Check | Behavior |
| --- | --- |
| File integrity | Stream SHA-256 over each listed regular file and compare against the manifest |
| Evidence presence | Require named artifacts using repeatable `--require` arguments |
| SBOM | Basic metadata and nonempty names in CycloneDX JSON or SPDX 2.x JSON |
| Strict mode | Reject extra/unlisted files and symlinks in the staged release |
| Reporting | Deterministic JSON, Markdown audit report, or concise terminal summary; stable exit codes |

## Quick start

Python 3.10 or newer. Clone and install locally:

```sh
git clone https://github.com/harsh-h4x/RelicGate.git
cd RelicGate
python -m pip install .
relicgate examples/release --sbom bom.json --strict
```

Expected:

```text
RelicGate: PASS | 2 artifacts | 0 findings
  SBOM: CycloneDX 1.5, 1 entries (basic metadata only)
```

On Windows, the same check in PowerShell with a fresh virtual environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install "C:\path\to\relicgate-0.3.0-py3-none-any.whl"
relicgate "examples\release" --sbom bom.json --strict --format json --report "..\relicgate-audit.json"
$LASTEXITCODE
```

Expected: exit status `0` and a PASS summary like the one above; the audit report is written outside the staged release directory. If PowerShell blocks activation, run the venv Python directly instead: `.\.venv\Scripts\python.exe -m pip install ...`.

For CI:

```sh
relicgate dist --manifest SHA256SUMS --require app.zip --sbom sbom.json --strict --format json > release-report.json
```

The command exits 0 on pass, 1 on policy or artifact failure, and 2 on invalid manifest/options. Keep the report **outside** the staged release directory in strict mode.

![RelicGate terminal transcript replay showing a clean release passing, then a deliberately edited synthetic copy failing its SHA-256 check](assets/terminal-demo.gif)

[View the final terminal screenshot](assets/terminal-demo.png) · [Read the captured transcript](assets/terminal-demo.txt)

Actual source-built v0.3.0 demo on Linux / Python 3.12.16.
The silent animation replays recorded CLI output at presentation speed, not
wall-clock timing. The original bundled fixture remains unchanged. Only a
separate synthetic copy is edited to demonstrate an expected hash mismatch,
with exit status 1. This verifies consistency, not signatures or provenance.

From an installed checkout in an activated virtual environment, with
`.demo-staging` absent:

```sh
relicgate --version
relicgate examples/release --sbom bom.json --strict
cp -R examples/release .demo-staging
printf 'synthetic edit\n' >> .demo-staging/demo.txt
relicgate .demo-staging --sbom bom.json --strict  # exit 1 is intentional
```

## GitHub Actions integration

The optional [RelicGate Release Integrity composite action](docs/GITHUB_ACTION.md) verifies an already-staged local release in strict mode and prints a count-only integrity summary. It has no token, network client or publishing step. This is a source preview (local synthetic tests passed); no Marketplace listing or automatic workflow is enabled.

## Team policy presets

Keep policy files outside staging and authenticate them separately from artifacts. The versioned [policy schema](schemas/policy-v1.schema.json) documents field types; runtime validation also checks safe paths, invariants and bounds.

```sh
relicgate examples/release --policy examples/policies/strict-release.json --format json
```

Use [checksums-only](examples/policies/checksums-only.json) or [strict release](examples/policies/strict-release.json) as starting points. CLI options may add requirements but conflicting manifest/SBOM options are rejected, and `--strict` cannot disable strict policy. Invalid policy returns exit code 2.

## Human-readable audit report

Write a deterministic Markdown artifact and findings inventory with expected and observed SHA-256 values:

```sh
relicgate examples/release --sbom bom.json --strict --format markdown > release-report.md
```

Report generation does not change the verification exit code. Store reports outside the staging directory; review before sharing, because names and hashes may be proprietary release metadata.

## JSONL evidence export

For local ingestion by CI/report tooling, `--format jsonl` writes one summary record, then artifact and finding records. Each is a standalone JSON object and stable for identical input. No raw artifact bytes or network calls are included; names and hashes can still be sensitive.

```sh
relicgate examples/release --policy examples/policies/strict-release.json --format jsonl > release-report.jsonl
```

## Python library

Use the same verification engine directly from Python (no subprocess):

```python
from relicgate.api import verify_release

report = verify_release("examples/release", sbom="bom.json", strict=True)
assert report["status"] == "pass"
print(report["artifacts"])

from relicgate.reporting import render_markdown
print(render_markdown(report))

from relicgate.api import verify_with_policy
from relicgate.reporting import render_jsonl
print(render_jsonl(verify_with_policy("examples/release", "examples/policies/strict-release.json")))
```

The API returns a Python dictionary with the same `relicgate/report/v1` schema as JSON CLI output without printing. Invalid root or option paths raise `ValueError` (including `InputError`) or `OSError`.

## Manifest

Use UTF-8 SHA256SUMS format generated by common SHA-256 tools: 64 hexadecimal characters, then one space and a space or asterisk, then a canonical relative path. Forward slash separators only, no absolute paths, parent traversal, control/bidirectional characters, non-NFC path components, Windows device names, or symlinks. Blank lines and leading `#` comments are accepted. Case-colliding paths are rejected. Generate and review a manifest from a **known-good** release process and preserve it in an authenticated channel; do not simply regenerate it after a discrepancy.

To use SBOM checking, the SBOM itself must be included in the manifest. SPDX 2.x JSON needs `spdxVersion`, `SPDXID`, `name`, and nonempty `packages` with names. CycloneDX JSON needs `bomFormat`, `specVersion`, and nonempty `components` with names. This is intentionally not a full standards schema validation; use dedicated SBOM tooling when required.

## Trust boundary and limitations

RelicGate checks consistency, **not provenance or authenticity**. A malicious source can replace both an artifact and its manifest. Authenticate and independently protect the trusted manifest before relying on these checks. It does not verify signatures, attestations, vulnerability status, malware, license compliance, or SBOM accuracy. No claim of enterprise production certification is made. Use an isolated, immutable or read-only release staging directory; the portable path checks are not designed to defend against concurrent privileged filesystem mutation. Do not give untrusted processes write access to the staging directory during verification. Avoid running as root.

Metadata capped at 8 MiB, artifacts at 2 GiB each and 8 GiB aggregate, inventory/manifest entries and SBOM component/package count at 10,000. Paths are limited to 1,024 characters. Archives remain opaque files. Symlink/reparse point entries are refused. CI jobs use synthetic fixtures.

## Development and contributions

```sh
python -m pip install .
python -m unittest discover -s tests -v
```

See [CI integration](docs/CI.md), [offline Debian/Kali package](docs/DEBIAN.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [package publication](docs/PUBLISHING.md). Open issues with synthetic or redacted reproduction only. Do not attach secrets, real proprietary software, or confidential SBOMs. MIT licensed.
