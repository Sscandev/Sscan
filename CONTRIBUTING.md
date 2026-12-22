# Contributing to SSCAN

Thanks for your interest in improving SSCAN!

## Ground rules

- **Keep it passive.** SSCAN only reads public information. Pull requests that add active exploitation, port scanning, brute-forcing, or anything that attacks a target will not be accepted.
- **Keep it dependency-free.** The scanner uses only the Python 3 standard library. Please don't add third-party packages.
- **Keep the ethics visible.** The "authorized targets only" message is part of the tool. Don't remove it.

## How to contribute

1. Open an issue describing the bug or idea before large changes.
2. Fork the repo and create a branch.
3. Make your change. Keep functions small and readable; match the existing style.
4. Test it on a site you own or are authorized to test.
5. Open a pull request explaining what changed and why.

## Good first contributions

- New passive checks (additional security headers, cert details, DNS records)
- Clearer explanations in the report output
- Bug fixes and edge cases (unusual redirects, IDN domains, timeouts)
- Documentation and examples

By contributing, you agree that your contributions are licensed under the project's AGPL-3.0 license.
