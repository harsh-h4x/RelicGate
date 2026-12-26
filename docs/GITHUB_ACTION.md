# RelicGate Release Integrity — GitHub composite action

**Status:** source integration preview. Available in this repository, not listed in GitHub Marketplace, and no workflow is enabled by this integration.

The action reuses the existing RelicGate Python API in strict mode to verify a staged release against a trusted SHA-256 manifest. It does not install packages, execute artifacts, scan targets, connect to a service, publish anything, upload reports, or require a token. It emits a count-only JSON summary to the job log. This checks consistency, not provenance, signatures, malware, or authenticity.

## Use in an existing workflow

Requirements: a trusted Linux runner, Bash, and Python 3.10 or later. The workflow owner must populate the fixed `release-artifacts/` folder under `GITHUB_WORKSPACE`, containing only the intended artifacts and their separately authenticated `SHA256SUMS` manifest (no symlink staging directory or symlink artifacts). Keep the folder immutable during the check. Do not give this action access to unrelated private files or run it concurrently with untrusted code.

For a trusted checkout of this repository on the runner, add this step **after** staging the release:

```yaml
- name: Check staged release
  uses: ./
```

In another repository, replace `<verified-commit-sha>` with an exact reviewed full commit SHA that contains the action:

```yaml
- name: Check staged release
  uses: harsh-h4x/RelicGate@<verified-commit-sha>
```

The latter is an example, not a copy-paste runnable SHA. GitHub Actions itself retrieves the referenced action source. The action's verification code does not make network requests. Use a dedicated job without credentials, with `permissions: {}` where possible; no repository read/write permission is needed for this particular step. Existing workflow steps that checkout or download artifacts may independently need their own permissions.

A valid manifest uses the conventional SHA-256 format described in the [project README](../README.md#manifest), with paths relative to the staging directory. The set of files must match the manifest in strict mode. No parameters are interpolated into shell code. The JSON summary deliberately excludes artifact names, hashes, exception details and file contents.

Example expected summary (one valid synthetic artifact):

```json
{"artifacts": 1, "findings": 0, "integrity_only": true, "schema": "relicgate/github-action-summary/v1", "status": "pass"}
```

Exit status: 0 for pass; 1 for hash/strict file policy failure; 2 for invalid manifest, unsupported platform, or invalid workspace. A nonzero exit fails the step by default. This action is a small, fixed-policy subset of the CLI/API: no SBOM metadata validation, custom policy, named requirements or named reports. Use the full CLI separately if needed.

## Local verification

Run the exact Python entry point on a workspace containing the public synthetic example or an independently created synthetic staging directory:

```sh
python3 -I -B scripts/github_action_verify.py /absolute/path/to/workspace
PYTHONPATH="$PWD/src" python3 -B -m unittest discover -s tests -v
```

Verified with Linux and Python 3.12.16: the metadata parsed and its exact shell command successfully verified a synthetic release with unchanged checksum. All 48 tests passed, including 9 action-specific subprocess tests: successful validation without input writes, changed artifact, unlisted artifact, missing manifest, malformed manifest, unsafe relative path, symlink artifact, symlink staging root, and missing workspace. The tests use only temporary synthetic files. The GitHub-hosted runner integration has not yet been independently executed; no claim about Marketplace listing or hosted runtime is made.

## Marketplace publication checklist

- Root `action.yml`, descriptive metadata, action code and MIT license are present.
- Review action name uniqueness and the existing repository contents against [GitHub's current Marketplace rules](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace); GitHub recommends dedicated action repositories.
- Complete a minimal GitHub-hosted test in a controlled workflow using reviewed synthetic fixtures.
- The account owner must review/accept the Marketplace Developer Agreement if necessary, choose categories, and publish an explicitly versioned release with the required authentication. This integration does not do that or register any application.
