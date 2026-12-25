# Changelog

## 0.2.0

- Added deterministic Markdown audit summaries with escaped artifact and finding fields.
- Added contributor workflow templates, project identity, and offline audit report instructions.

## 0.1.1

- Keep known-good fixture bytes fixed across Git checkout platforms.
- Compare file-descriptor and path metadata independently on Windows, where those APIs may report different file identities.

## 0.1.0

- Offline SHA-256 and required-evidence checks.
- Basic CycloneDX and SPDX 2.x JSON SBOM metadata checks.
- Strict staged-directory inventory and deterministic JSON output.
- Portable Python CLI, synthetic fixtures, tests and CI configuration.
