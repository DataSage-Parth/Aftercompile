# Contributing to Aftercompile

Thank you for helping improve this public alpha. Start with the [documentation](https://datasage-parth.github.io/Aftercompile/) and open an issue for a reproducible bug or proposed change.

## Local development

Use a dedicated virtual environment with Python 3.10 or newer. Install the checkout in editable mode with the dev extra, then run the test suite and synthetic benchmark. Use the scan command with the no-open option for automated checks.

## Changes and tests

- Keep changes focused and preserve public CLI options and report schema unless a versioned change is justified.
- For a detector change, add a minimal synthetic positive and negative test, plus a contextual false-positive fixture when relevant.
- Distinguish observed evidence from inference. Do not treat missing evidence as a pass.
- Test report output and escaping when changing presentation. The only active report script is the fixed, hash-authorized clipboard control.
- Explain actual test outcomes and remaining limitations in the pull request.

Never include real credentials, private project source, personal data, or unredacted audit reports. Use the security guidance for vulnerabilities in Aftercompile itself.

By submitting a contribution you agree that it is provided under the project's MIT licence.
