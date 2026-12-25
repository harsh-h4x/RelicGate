# Package publishing

RelicGate release assets are uploaded to GitHub with SHA256SUMS. The container publishing workflow tests the synthetic evidence fixture in a non-root, network-disabled read-only container before publishing.

## Optional PyPI Trusted Publishing (not configured)

A maintainer with authorized access to the PyPI project should configure a pending or existing trusted publisher in PyPI for this GitHub repository (owner: `harsh-h4x`, repository: `RelicGate`, workflow: `pypi.yml`, environment: `pypi`). Verify name availability and ownership independently; do not upload to a different project's namespace. Add a protected `pypi` GitHub environment with reviewers as appropriate.

The checked-in manual-only workflow must explicitly be dispatched with the publication checkbox selected. It builds, smoke-tests and checks the package before its upload. No API token is stored in source. Do not dispatch until authorized Trusted Publishing is set up. See [PyPI Trusted Publishers documentation](https://docs.pypi.org/trusted-publishers/adding-a-publisher/).

PyPI publication is not claimed until the official project registry confirms the package and version. Install the GitHub release wheel in the meantime.
