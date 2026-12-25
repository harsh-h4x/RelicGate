# CI reports

The repository CI uses a synthetic fixture on Linux, Windows and macOS. Real jobs should create and authenticate checksums from trusted build outputs before verification. Reports can contain release filenames and hashes, so follow your organization's sharing rules.

## Bash example
```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
relicgate examples/release --policy examples/policies/strict-release.json --format markdown > verification.md
```

## PowerShell example
```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\relicgate.exe examples/release --policy examples/policies/strict-release.json --format markdown | Out-File -Encoding UTF8 verification.md
$LASTEXITCODE
```

Reports remain outside the staged release. Exit 0 passes; 1 indicates evidence/policy mismatch; 2 means invalid input. GitHub Actions may upload a generated report with a step using `if: always()` and `actions/upload-artifact`, but don't set the verification step to continue-on-error if the gate must fail the job.
