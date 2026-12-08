# Audit coverage ledger

Updated for v0.8.4. Counts are an inventory of rule IDs with initial detector logic, not proof of effectiveness or exhaustive implementation. A rule may still require external or runtime evidence even when a detector exists.

141 of 194 rule IDs have initial detector logic; 53 do not. The following items remain open. Evidence suggestions are development plans, not completed checks.

| Rule | Requirement | Next evidence or implementation |
|---|---|---|
| S13 | Frontend-only authentication checks | Compare client auth gates with effective server middleware and test anonymous access. |
| S14 | Insecure direct object references (IDOR) | Trace ownership checks and test cross-account object access. |
| S20 | Secrets present in Git history | Authorized local Git history scan with redaction. |
| S38 | Race condition vulnerabilities | Review shared-state updates and run concurrent transaction tests. |
| S51 | Dependencies with known vulnerabilities | Resolve dependency versions against a dated advisory database. |
| S52 | Outdated or unsupported frameworks | Compare resolved framework versions with official support policy. |
| S53 | Suspicious third-party packages | Check package provenance and registry metadata. |
| S54 | AI-hallucinated package names | Verify package existence against authoritative registries. |
| S58 | Software supply-chain vulnerabilities | Review lock integrity, provenance and build pipeline permissions. |
| C09 | Missing exception handling | Analyze exception paths against application error-handling policy. |
| C14 | Unnecessary dependencies | Resolve dependency usage including entry points and dynamic imports. |
| C15 | Inconsistent coding patterns | Compare project-specific style conventions. |
| C17 | Missing type validation | Trace input types and boundary validation. |
| C21 | Inconsistent API response structures | Compare response schemas for declared API contracts. |
| C22 | Poor project folder structure | Evaluate layout against project architecture and packaging needs. |
| C23 | Overengineered implementations | Review complexity relative to actual requirements. |
| P06 | Missing caching opportunities | Measure repeated work, freshness requirements and cache suitability. |
| P11 | Memory leaks | Measure memory growth over representative workloads. |
| P16 | Excessive JavaScript bundle size | Measure production bundle artifacts. |
| P17 | Unoptimized images | Inspect image dimensions, encoding and rendered size. |
| P19 | Unnecessary component re-rendering | Profile frontend rendering. |
| P22 | Unnecessary client-side processing | Profile client CPU usage. |
| P23 | Missing debounce on search inputs | Trace search input handlers and measure request frequency. |
| P24 | Unused CSS and JavaScript | Measure production code and CSS usage. |
| P26 | Excessive serverless function invocations | Inspect function invocation metrics. |
| P27 | Unnecessary server-side rendering | Compare SSR requirements and deployment metrics. |
| F04 | Incorrect API endpoint references | Resolve API base URLs, proxies and dynamic endpoint references. |
| F07 | Frontend and backend data mismatches | Compare request and response schemas. |
| F09 | Unhandled API failures | Trace client API rejection and HTTP failure handling. |
| F10 | Missing loading states | Inspect loading behavior during delayed responses. |
| F11 | Missing empty states | Test empty datasets. |
| F12 | Incorrect database relationships | Inspect ORM relationships and migrated schema. |
| F14 | Duplicate record creation | Test duplicate creation and concurrency constraints. |
| F19 | Incomplete CRUD functionality | Compare CRUD behavior with explicit requirements. |
| F20 | Missing edge-case handling | Run boundary and edge-case tests. |
| F21 | Incorrect payment verification | Verify payment-provider callbacks and transaction state with sandbox tests. |
| U08 | Inconsistent navigation | Compare navigation across rendered screens. |
| U09 | Missing custom error pages | Test custom error pages in deployment. |
| U11 | Broken layouts on smaller screens | Test rendered layouts at multiple viewport sizes. |
| D08 | Missing database migrations | Compare model definitions with migration history and deployed schema. |
| D09 | Missing database backup strategy | Inspect backup configuration and restore evidence. |
| D12 | Missing error monitoring | Inspect error monitoring configuration and test alert delivery. |
| D18 | Missing rollback strategy | Inspect rollback procedures and recovery test evidence. |
| D21 | Privacy and data retention concerns | Review data collection, access, deletion and retention policy. |
| D22 | Dependency licence compliance issues | Resolve dependency licences against distribution policy. |
| V01 | AI-hallucinated functions | Resolve functions across scopes and imported modules. |
| V02 | Non-existent API endpoints | Resolve API references including dynamic routing and proxies. |
| V03 | Non-existent library methods | Compare library calls with exact installed versions. |
| V05 | Mock data presented as real data | Trace demo fixtures into production presentation paths. |
| V11 | Unnecessary abstractions generated by AI | Review abstraction layers against actual feature needs. |
| V12 | Inconsistent architecture across files | Compare cross-file architecture against declared conventions. |
| V13 | Frontend features with no backend implementation | Trace UI features through complete backend implementation. |
| V20 | Features claimed in README but not implemented | Translate README claims into acceptance criteria and verify them. |

Do not count a manual review plan as an implemented detector. Before stable release, add tested evidence collection and appropriate applicability/uncertainty reporting.
