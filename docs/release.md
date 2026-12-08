# Release candidate checklist

Version 0.9.2 is a published alpha release, not a complete security auditor.

## Build and verify

From a trusted checkout, use Python 3.10 or newer:

    python -m pip install -e ".[dev]"
    python -m pytest -q
    aftercompile benchmark
    python -m pip install build twine
    python -m build
    python -m twine check dist/*

The Tests workflow also builds a wheel and source distribution, installs the wheel into a clean environment, smoke-tests the command, scans the public repository and writes local reports. Download the build artifact from the successful run. The self-audit is diagnostic; its readiness gate is expected to report unresolved evidence, not certify this alpha.

## Publish future releases

The first release was published on December 8, 2026 through [Trusted Publishing](https://github.com/DataSage-Parth/Aftercompile/actions/runs/48010022385). Before publishing a new version, review the wheel and source distribution, and inspect the self-audit and limitations. Set up your own PyPI account and trusted publishing configuration or use a scoped token locally. Never commit a token. The workflow does not publish automatically.

If the distribution name is available and you control it, upload the reviewed artifacts with Twine or a separately configured trusted publisher. Do not upload unreviewed artifacts or claim all 194 rules are automatically verified. Test installation in a clean environment after publication.

## Self-audit review

The v0.9.1 CI self-audit reported 9 findings: deliberate unsafe benchmark strings (four findings), four approximate complexity signals, and one sorting-in-loop signal. The v0.9.2 candidate stores synthetic fixtures as inert package data and refactors the four flagged functions. Sorting directory entries is intentional for reproducible, bounded traversal; review it if measured filesystem performance requires optimization. Review the build and self-audit for every subsequent release.

## Known limits

- Full catalogue implementation means each rule has an initial path, not comprehensive detection.
- Several paths compare supplied, independently collected observations; the toolkit does not execute the scanned app or independently authenticate imported evidence.
- Synthetic benchmarks and unit tests are not independent accuracy measurements.
- Static parsing, source size limits, dynamic registration, and excluded directories limit coverage.
- Re-scan both inputs using the same scanner version for regression comparisons.
