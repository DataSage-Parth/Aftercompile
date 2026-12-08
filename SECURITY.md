# Security policy

Aftercompile is an early-stage local review tool, not a security certification. The current supported public alpha is 0.9.4. Older builds may lack fixes; use the latest published version.

## Reporting a vulnerability in Aftercompile

Please do not disclose a working exploit, private project files or credentials in a public issue. Contact the repository maintainer privately using a contact method on their GitHub profile if available. If GitHub's private vulnerability reporting option is enabled in the repository Security tab, use it. If neither is available, open a public issue requesting a private reporting channel without including sensitive details.

Include the package version, affected component, minimal synthetic reproduction, expected behavior, actual behavior and impact. Redact personal data and secrets. Do not run tests against third-party systems without authorization.

## Audit reports

Findings in a scanned app should be reported to the owner of that app, not as vulnerabilities in Aftercompile. Review all output files before sharing; source paths and diagnostic metadata may be sensitive. The scanner does not execute submitted source or upload it. Its static and optional imported-evidence checks are incomplete and can produce false positives or miss real issues.
