# Contributing to RelicGate

Thanks for helping. Start with an existing issue or discussion if possible. A small, tested change with a clearly described release-integrity use case is ideal.

1. Clone, then install in an isolated virtual environment.
2. Use synthetic fixtures only; never submit client release bundles, private SBOMs, access tokens or logs with confidential data.
3. Run `python -m unittest discover -s tests -v` and the fixture CLI.
4. Include a regression test, explain cross-platform behavior, update docs and keep the stable JSON schema compatible unless a future version specifies otherwise.

RelicGate is a defensive offline verifier, not a malware scanner, signature authority, or exploit toolkit. File input boundaries and predictable CI exit codes matter. Report security issues through [SECURITY.md](SECURITY.md).
