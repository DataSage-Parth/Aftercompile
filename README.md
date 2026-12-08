# Aftercompile

[PyPI v0.9.2](https://pypi.org/project/aftercompile/0.9.2/) · [Documentation](https://datasage-parth.github.io/Aftercompile/) · [CI](https://github.com/DataSage-Parth/Aftercompile/actions) · MIT licence

**It runs. But is it ready?**

A free, local-first auditing toolkit for AI-generated applications. Scan a source folder or ZIP before deployment, get evidence-based findings and coding-agent remediation prompts. No project code is executed and no source is uploaded by the scanner.

## Quick start

Python 3.10+ and pip are required. Install the published alpha from PyPI:

```sh
python -m pip install aftercompile
aftercompile scan /path/to/project.zip --output audit-results
```

Windows users can use `py -m pip install aftercompile`. For development, clone the repository and run `python -m pip install -e '.[dev]'` from its root. Alternatively, from the source directory, set `PYTHONPATH=src` or install the package and run `python -m aftercompile`. Choose a new output directory on each scan. Open `report.html`, or provide `report.md` and `master_fix_prompt.md` to your coding agent. Review all edits and run your own tests.

```sh
aftercompile compare before/report.json after/report.json
```

A disappearing finding is not proof of a fix. The comparison keys include line numbers.

## Coverage and limitations

The 194 original requirements are preserved in `src/aftercompile/rules.json`. This is an alpha: all 194 rule IDs have initial static or optional evidence-based comparison paths, but individual scans can leave many rules unverified. The engine does not install dependencies, execute code, inspect Git history, call external advisory databases, verify actual runtime behavior or guarantee security. `no_signal` means a supported heuristic found no match, not a pass. `no_issue_detected` applies only to narrow structural checks. Findings may be false positives. Test and example directories are excluded from most pattern rules. Files outside the supported text set are not parsed; oversized or non-UTF8 text is counted as skipped. Review coverage before relying on any report.

## Documentation site

Open `docs/index.html` directly. The GitHub repository button is added by `python configure_site.py https://github.com/OWNER/REPO` after choosing/creating a repository. Publish the `docs` directory with GitHub Pages. The site is static and has no forms, trackers, JavaScript or backend. No account or paid AI API is required. The GitHub repository is configured. The Python package is published on [PyPI](https://pypi.org/project/aftercompile/0.9.2/) using GitHub Actions Trusted Publishing. Version 0.9.2 was installed and benchmark-tested in a fresh Windows virtual environment.

## Tests

```sh
python -m pip install -e '.[dev]'
python -m pytest
```

## Security milestone (0.1.1)

Adds narrow AST signals for direct request-controlled password fields, outbound URLs, filesystem paths, redirect destinations, raw upload filenames, literal JWT payloads without expiration and explicit CSRF disablement. These are review signals, not proven exploits or comprehensive data-flow analysis. Environment and private-key text files are now read within existing size limits. No raw credential values are emitted.

## Access-control milestone (0.1.2)

Adds low-confidence review signals for sensitive-looking Flask routes with missing recognized authentication/role guards, direct client-controlled privilege fields, and unfiltered request data expanded into model/update calls. Global middleware, custom decorators and inline guards are not fully resolved; no clean scan is proof of authorization correctness.

## Dependency and configuration milestone (0.1.3)

Adds offline review of unbounded requirements and floating npm dependency versions, nested lockfile discovery, explicit JWT verification and cookie flag disablement, and outbound request timeout signals. No registry queries are made; known advisory and unsupported framework checks still need external evidence.

## Self-audit workflow (0.1.4)

Store generated audit reports outside the source tree so subsequent audits do not analyze previous reports. For example, from the repository root run `aftercompile scan . --output ../aftercompile-self-audit-v4`. Use a fresh output directory for each run. Configuration checking helpers were refactored after a C07 complexity finding, with a regression test covering that source file. A clean static report is not a complete security audit.

## Maintainability milestone (0.1.5)

Adds bounded Python AST checks for unreachable statements, identical substantial function bodies, large global declarations, legacy collections imports and constant-true assertions in test files. These checks are intentionally narrow and do not prove that code is maintainable or that tests cover requirements.

## API contract milestone (0.1.6)

Correlates literal fetch/axios API paths and supported HTTP methods with direct Flask route declarations. Missing-route and method-mismatch signals require a single recognized Flask application and no detected unresolved route registrations or skipped files. Blueprints, dynamic URLs, custom converters, proxies, application factories with unresolved registrations and other frameworks need additional analysis. The JavaScript tokenizer is deliberately limited; this is not a complete API contract verifier.

## Performance milestone (0.1.7)

Adds narrow Python AST review signals for ORM queries and outbound HTTP requests in loops, visibly unbounded ORM query chains, and consecutive identical literal GET requests. These are potential performance issues, not measured query counts or hosting bills. No network requests are made by these checks.

## Accessibility and deployment milestone (0.1.8)

Adds static checks for missing form labels, unnamed interactive controls, positive tabindex, explicit root users in final Dockerfile stages and sensitive-looking assets in conventional public directories. These checks do not prove accessibility compliance or actual deployed file exposure. Dynamic component rendering and container runtime configuration require additional evidence.

## Vibe-code review milestone (0.1.9)

Adds bounded Python AST signals for broad exception handlers that return success without visible recovery, silent empty fallbacks, mutation routes with fixed success-only bodies, and route responses using explicitly mock-named data. These are review signals, not proof that an application is AI-generated or that a route is fake. Intended behavior and actual state changes require integration tests.

## Local data-flow milestone (0.2.0)

Adds bounded straight-line request-to-operation evidence for Flask request values passed through local variables, string concatenation and formatted strings to SQL execution, outbound HTTP, file operations, redirects, template compilation and dynamic execution. Unknown transformations, branches, nested expressions with independent scopes, and cross-function or cross-file data flow remain unresolved. Findings are review signals, not demonstrated exploits; a missing finding does not prove safety. The 194-entry catalogue remains a release target, not a completed implementation. Use `aftercompile --version` to identify the installed scanner.

## Evidence prioritization (0.2.1)

When multiple detectors report the same rule, file and line, the highest severity is retained. At equal severity, supported local data-flow evidence takes precedence over a generic heuristic, preserving the source line in the explanation. JSON findings include an additive `evidence_kind` field. This does not increase confidence beyond the supported analysis.

## Architecture inventory (0.3.0)

Run `aftercompile map project.zip -o architecture-results` to create offline HTML and JSON inventories of supported literal frontend API requests, Flask routes and same-file model references. Links are candidate connections, not proof of runtime behavior or database access. Dynamic registrations, imported models, cross-function service calls and other frameworks are not resolved. Output contains source paths and literal API paths; inspect before sharing. Choose an output directory outside the scanned source.

## Requirements evidence (0.4.0)

Run `aftercompile verify examples/demo --requirements examples/requirements.json -o ../requirements-demo`. Define a JSON document with `schema_version: 1` and `criteria`, each containing a unique `id`, `description` and `kind`. Supported kinds: `file` (relative `path`), `route` (literal declared `path` and uppercase `method`), `model` (`name`), `api_connection` (literal request `path` and `method`), and `manual`. Output is `requirements-report.json` with evidence_found, evidence_missing or not_verified statuses and source locations. Evidence found is not a functional pass. No natural-language inference or project execution is performed.

## Workload cost and regression evidence (0.6.0)

Run `aftercompile cost examples/workload.json` for monthly resource estimates at 0.5x, 1x, 2x and 5x assumed traffic. The example rates are fictional, not provider pricing. Edit assumptions and rates yourself. Missing rates yield an unknown total rather than zero. Run `aftercompile regress before/report.json after/report.json` for a line-shift-tolerant finding comparison, including repeated findings and severity changes. Use the same scanner version for both scans. The new JSON fields `scanner_version` and `fingerprint` are additive. Disappearing findings do not establish successful fixes.

## Benchmark and readiness (0.7.0)

Run `aftercompile benchmark` for targeted synthetic positive and negative cases, and `aftercompile readiness path/to/report.json` to list conservative release blockers. The benchmark is not independent or representative of all projects. The readiness command exits 1 when audit evidence remains insufficient; it does not certify release readiness even if no blockers are reported. Added narrow checks for naive UTC timestamps, explicit request size configuration and missing environment example files. The rule catalogue is still incomplete as an implemented scanner.

## Expanded detectors (0.8.0)

Adds 20 narrow review signals across security, quality, performance, functional correctness, accessibility and deployment. Each has a positive and negative regression fixture; additional tests cover re-exports, intentional unused names and uncertainty. These are not comprehensive implementations of the underlying vulnerability classes. The original 194 catalogue entries are unchanged; the test count is not the rule count.

## Additional review signals (0.8.1)

Adds 12 bounded detectors for disabled throttling and header protection, disabled logging, AI calls in loops and explicit null token limits, static buttons, disabled native form validation, large fixed inline widths, production environment and server reload settings, conventional health endpoints and explicit relative imports. These remain review signals; application behavior and platform policies require evidence. No external services or project execution are used.

## Workload and maintainability signals (0.8.2)

Adds nine targeted review signals including direct mutual module imports, request-handler subprocesses and schema operations, explicit NullPool and file cache settings, oversized JSON indentation, very frequent jobs, AI calls in literal unbounded loops and lowercase public class names. These are context-dependent signals and do not measure performance or actual costs. Mutual imports are resolved only for unambiguous local modules.

## Functional integration signals (0.8.3)

Adds eight targeted signals: explicitly nonunique account identifiers, explicitly unindexed foreign keys, unfiltered ORM deletes in DELETE handlers, fixed storage configuration, destructive forms lacking visible confirmation, unnamed progress indicators, missing literal API form targets and mixed frontend framework dependencies. Static evidence is not proof of runtime behavior or database schema. Existing table constraints, external event handlers and intentional multi-framework migrations require review.

## Consistency and authorization signals (0.8.4)

Adds seven targeted detectors for internal routes without visible access guards, unguarded numeric conversion of request fields, mixed login/JWT decorators, contradictory literal string conditions, outdated Python imports, duplicate route registrations and identical literal foreground/background colors. Findings are low-confidence context-dependent review signals; neither authorization nor computed accessibility is established by source analysis alone.

## Coverage ledger

See [remaining rule gaps](docs/coverage.md) for the zero rule IDs without initial detector logic and their proposed evidence requirements. This inventory is separate from per-scan evaluated counts and does not establish readiness.

## Offline dependency evidence and integrity signals (0.8.5)

Use `aftercompile scan project.zip --advisories advisories.json -o audit-results` to match exact pinned PyPI and npm lockfile versions against user-supplied dated records. See `examples/advisories.json` for a fictional schema example. This is not a live advisory feed; authenticity, completeness, version ranges and no-match cases remain unverified. Added signals for broad CI write permissions, varying literal success response shapes, literal zero divisors, direct search fetch handlers and conventional migration gaps.

## Lifecycle review (0.8.6)

Adds five bounded signals for disabled monitoring configuration, enabled personal-data collection in monitoring, incompatible literal operand types, explicitly contradictory mock/live labels and missing declarations in narrowly supported local import contracts. Dynamic modules, actual data provenance and deployed monitoring remain unverified.

## Asset measurements and dependency policy (0.8.7)

Uses bounded file inventory metadata to flag large candidate JavaScript and image assets without opening binary content. This is uncompressed size, not browser transfer size or measured image quality; excluded build directories remain excluded. Optional `--dependency-policy examples/dependency-policy.json` matches exact resolved versions to user-supplied unsupported-version, provenance-risk and licence-policy records. The example is fictional. No registry, licence database or lifecycle source is queried and unmatched records remain unverified.

## Runtime-risk review signals (0.8.8)

Adds eight narrow review signals for direct route-parameter object lookups, unsynchronized-looking global updates, consecutive identical literal ORM inserts, direct unhandled HTTP operations, standalone fetch rejection handling, missing local relationship fields, inconsistent named navigation and unregistered conventional 404 templates. Authorization, synchronization, database constraints, browser behavior and error handling must still be verified in the actual application.

## Contract checks and fingerprint privacy (0.8.9)

Adds seven narrow signals for Python JSON API mistakes, unverified-looking Stripe webhook construction, zero Kubernetes rollback history, oversized minimum widths in small-screen CSS, unresolved literal Flask endpoint names, static form/handler field mismatches and API path case/slash differences. These are not exhaustive framework or runtime validation. Finding fingerprints no longer hash source lines, reducing secret-derived hash exposure; identical rule/path/explanation signals are now less distinguishable. Rescan both inputs with this version before regression comparisons.

## Imported runtime measurements (0.8.10)

Optional `--runtime-measurements examples/runtime-measurements.json` evaluates seven workload metrics against explicit user budgets: repeated cacheable reads, retained memory growth, render counts, client CPU, unused assets, serverless invocations and static-eligible SSR requests. The example is synthetic and its path must match the scanned inventory. These are threshold comparisons, not profiler integrations or independently verified runtime measurements. Missing evidence stays unverified and passing a budget is not proof of correctness.

## Project contracts (0.8.11)

Optional `--project-contracts examples/project-contracts.json` evaluates explicitly declared requirements for CRUD route patterns, layout files, README feature evidence files, forbidden absolute imports and literal frontend API connections. The example is illustrative; supply project-specific anchors and expectations. These five checks are contract comparisons rather than automatic inference of requirements. Missing evidence does not establish a broken feature outside the supported inventory.

## Full catalogue implementation milestone (0.9.0)

Adds the remaining ten rule paths: S13, S20, S54, C14, C15, C23, F10, F11, D09 and V11. Use `--review-evidence examples/review-evidence.json` to compare explicitly supplied authentication, redacted Git history, registry, dependency usage, complexity budget, UI and backup observations. History records must contain only kind, path, commit, line and redacted=true; use an independently obtained redacted local report and never supply raw secrets. No Git commands, registry requests, browser tests or restore tests are performed. Mixed function naming and single-method forwarding classes are narrow static review signals. All 194 rule IDs have an initial implementation path; this does not mean all are automatically checked, comprehensive, or passed.

## Release candidate (0.9.1)

The HTML report now separates status, prioritized findings, evidence inputs and rule methods in a responsive, script-free dashboard. Architecture inventory nodes are capped across all component types. The [release checklist](docs/release.md) explains package builds, installed-wheel smoke tests, self-audit and publication prerequisites. This remains an alpha; independent real-world accuracy validation and PyPI publication are not established.

## Public alpha release (0.9.2)

Published on December 8, 2026. Both wheel and source distribution uploaded via [Trusted Publishing](https://github.com/DataSage-Parth/Aftercompile/actions/runs/48010022385). The release has 397 passing automated tests and 34 passing targeted synthetic benchmark cases, with 17 true positives and 17 true negatives. These are not independent real-world accuracy measurements.

## Report folders and PDF export (0.9.3, development)

Running `aftercompile scan .` creates an `aftercompile/` folder inside the scanned directory, with `report.html`, `report.pdf`, `report.json`, `report.md` and `master_fix_prompt.md`. For ZIP inputs, the folder is created next to the archive. Repeat scans preserve the first report and write into numbered `run-0002` subfolders. Explicit `-o` remains supported. Only recognized report artifact names are skipped in subsequent directory and ZIP scans; other source files remain eligible. PDF rendering is local using ReportLab, a new runtime dependency. Non-ASCII PDF text is represented by escapes; JSON and HTML preserve original Unicode. This feature requires v0.9.3, not the already published v0.9.2.

## Beginner-friendly reports and complete repair prompt (0.9.4, development)

Each reported finding has a stable ID within the report, a two-sentence rule-specific plain-English explanation, observed evidence, suggested remediation and an explicit verification reminder. HTML, PDF and Markdown share the same finding list. The PDF and HTML end with the full master remediation prompt, also available as `master_fix_prompt.md`. It includes every finding location, grouped related evidence, unresolved rule IDs, verification and testing instructions, and safeguards against blindly rewriting or disabling protections. Explanations are curated offline for all 194 rule definitions; they are not AI-generated diagnoses of the submitted code. Unverified checks require evidence, not automatic fixes. Version 0.9.4 is not yet published.

## Professional audit layout

The v0.9.4 report uses a consistent navy, teal and slate palette with separate critical, high, medium and low severity treatments. A summary precedes grouped findings, full rule coverage and the master remediation prompt. Every finding ID and original location is retained; groups combine only matching severity, confidence, evidence and remediation. User-facing labels are Explanation and Suggested fix. HTML keeps technical evidence expandable; PDF keeps it visible but secondary.

## Open and download reports (0.9.4)

After a completed scan, Aftercompile opens the generated `report.html` in your default browser on supported desktop environments. The Download PDF link at the bottom downloads the already-generated `report.pdf` from the same report directory. The adjacent Copy Master Prompt button copies the complete saved prompt locally, with a manual selection fallback if clipboard permissions are unavailable. Some browsers preview local PDFs instead; use their save/download control in that case. If a browser is unavailable, the scan still succeeds and prints the report path. Use `aftercompile scan . --no-open` to disable automatic opening in scripts. The existing `--fail-on-high` exit code is preserved.

## Roadmap

Add AST/data-flow analysis and integrations for vetted open-source scanners, dependency advisories, language-specific rules, robust coverage/applicability metadata, per-rule positive/negative fixtures, accessible runtime testing on explicitly authorized local apps, stable finding fingerprints and optional local GUI. All 194 checks remain release requirements; not all can be proven from source alone. Do not publish the alpha as a complete auditor.

## Safety and privacy

Do not scan projects you are not authorized to inspect. Treat findings and file paths as potentially sensitive. Reports intentionally omit raw source and credential values, but paths can still contain private information. ZIP entries are read directly and bounded; symlinks, traversal and encrypted entries are rejected. Scan trusted, stable local folders; this alpha is not a hostile multi-user filesystem sandbox. The tool is not a substitute for a professional security review.

MIT licensed; future scanner integrations require independent licence review.
