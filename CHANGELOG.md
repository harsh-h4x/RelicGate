# Changelog

## 0.1.1

- Keep known-good fixture bytes fixed across Git checkout platforms.
- Compare file-descriptor and path metadata independently on Windows, where those APIs may report different file identities.

## 0.1.0

- Offline SHA-256 and required-evidence checks.
- Basic CycloneDX and SPDX 2.x JSON SBOM metadata checks.
- Strict staged-directory inventory and deterministic JSON output.
- Portable Python CLI, synthetic fixtures, tests and CI configuration.
