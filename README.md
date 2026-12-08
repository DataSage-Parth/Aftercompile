# Aftercompile

**It runs. But is it ready?**

[PyPI](https://pypi.org/project/aftercompile/0.9.4/) · [Documentation](https://datasage-parth.github.io/Aftercompile/) · [Build and tests](https://github.com/DataSage-Parth/Aftercompile/actions/runs/48019044112) · [Release history](CHANGELOG.md) · [MIT licence](LICENSE)

Aftercompile is a free, open-source, local-first application audit toolkit for developers building with AI. Scan a project directory or ZIP before deployment, review potential issues and take a structured remediation prompt back to your coding agent. The scanner does not execute project code, upload your source or require an AI API key.

**Current release: 0.9.4 (public alpha).** Python 3.10 or newer. It is an evidence-based review aid, not a security certificate or a complete vulnerability scanner.

## Install and scan

From your project root:

```sh
python -m pip install aftercompile
python -m aftercompile --version
python -m aftercompile scan .
```

The standalone launcher also supports `aftercompile scan .` when it is on your PATH. To scan a ZIP, use `python -m aftercompile scan project.zip`. To upgrade, run `python -m pip install --upgrade aftercompile`. Pip installs ReportLab and its dependencies for offline PDF generation.

## Review, fix, repeat

The generated HTML opens in your default browser on supported desktop environments. Use **Download PDF** or **Copy Master Prompt** at the bottom of the report. If clipboard permissions or browser opening fail, the saved files are still available.

| File | Purpose |
|---|---|
| report.html | Interactive local review with grouped findings and evidence |
| report.pdf | Formatted audit and full remediation prompt |
| report.json | Structured findings, rule status and evidence metadata |
| report.md | Readable Markdown audit |
| master_fix_prompt.md | Complete, copyable coding-agent instructions |

Reports are stored in an `aftercompile/` folder inside a scanned directory or beside a ZIP. Repeat scans create numbered subfolders without overwriting earlier reports. Specify a fresh output directory with `-o` or disable automatic opening with `--no-open`. Review every suggested change before applying it; the scanner does not modify your app.

```sh
python -m aftercompile scan . --no-open
python -m aftercompile regress aftercompile/report.json aftercompile/run-0002/report.json
```

The example assumes a first and second scan using the default output directory. Use the actual printed paths when comparing other runs. A disappearing finding does not establish that a defect was fixed.

## Coverage and evidence

The catalogue contains 194 rule IDs across seven categories: security, code quality, performance and hosting costs, functional correctness, UI and accessibility, deployment, and AI-generated code review. Each ID has an initial static or optional evidence-comparison path. **Not every rule is automatically evaluated in every project.** The report distinguishes needs review, no issue in a narrow check, no signal, and not verified.

| Capability | Command |
|---|---|
| Source audit | scan |
| Static architecture inventory | map |
| Explicit requirements evidence | verify |
| Cost estimates using supplied assumptions | cost |
| Regression comparison | regress |
| Line-based comparison | compare |
| Targeted synthetic benchmark | benchmark |
| Conservative release blockers | readiness |

See the [command reference](https://datasage-parth.github.io/Aftercompile/cli.html) and [evidence guide](https://datasage-parth.github.io/Aftercompile/evidence.html) for optional local advisories, contracts, measurements and review observations. Dynamic routes, framework-specific behavior, runtime security, external dependency data and production configuration may require independent verification.

## Validation

The published v0.9.4 build passed 419 automated tests on Python 3.10, 3.12 and 3.13, plus 34 targeted synthetic cases. A fresh Windows installation generated all five reports for Wayfinder, a Flask/Vue application: 58 text files read, 54 review signals, 70 of 194 rules evaluated, and 124 unverified. These results establish an operational test, not real-world detection accuracy.

[Successful CI run](https://github.com/DataSage-Parth/Aftercompile/actions/runs/48019044112) · [PyPI publication](https://github.com/DataSage-Parth/Aftercompile/actions/runs/48020581929)

## Development and contributions

```sh
git clone https://github.com/DataSage-Parth/Aftercompile.git
cd Aftercompile
python -m pip install -e '.[dev]'
python -m pytest
python -m aftercompile benchmark
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) for reproducible issue reports and tests, [SECURITY.md](SECURITY.md) for private vulnerability reporting guidance, [CHANGELOG.md](CHANGELOG.md) for development history, and the [release checklist](docs/release.md) for packaging.

## Safety and limitations

Only scan projects you have permission to inspect. Reports omit raw source lines and credential values but may contain sensitive paths and diagnostic metadata. Review them before sharing or pasting the master prompt into an external AI service. Imported evidence is not independently authenticated. Static parsing, size limits and framework coverage limit detection. This alpha is not a substitute for a professional security review.

MIT licensed. The documentation website is static; report viewing and auditing work locally without paid infrastructure or AI API calls.
