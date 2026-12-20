# Third-Party Dependencies

Last verified: 2026-12-20 against the packages installed in the project virtual environment and listed in `requirements.txt`.

The repository's root `LICENSE` (MITNC-1.0) applies only to original project code and documentation. It does not relicense, override, or replace the copyright or license terms of third-party dependencies. No third-party source code is vendored in this repository.

## Python runtime dependencies

| Package | Version | License (from installed package metadata) |
|---|---|---|
| argon2-cffi | 25.1.0 | MIT |
| argon2-cffi-bindings | 26.2.0 | MIT |
| cffi | 2.1.1 | MIT-0 |
| construct | 2.10.70 | MIT |
| importlib-metadata | 10.2.0 | Apache-2.0 |
| lazy-importer | 0.1.0 | Apache-2.0 |
| lxml | 6.2.1 | BSD-3-Clause |
| pycparser | 3.12 | BSD-3-Clause |
| pycryptodomex | 3.24.2 | BSD / Public Domain |
| pykeepass | 4.2.0 | GPL-3.0 |
| pyotp | 2.12.5 | MIT |
| zipp | 4.1.2 | MIT |

## Magpie plugin

`magpie_plugin/keepass-approval/` declares no third-party npm dependencies and imports only Node.js built-in modules.

## Notes and risks

- These dependencies are installed separately and remain under their own licenses and copyright notices. Review their license texts in the installed distributions before redistribution.
- `pykeepass` is GPL-3.0. Distributing this project as a combined or derivative work may trigger GPL-3.0 obligations, and the MITNC-1.0 excluded-party restriction may not be compatible with GPL-3.0; obtain legal advice before distributing binaries, containers, or package-registry releases.
- MITNC-1.0 is a custom source-available license, not an OSI-approved open-source license. GitHub and other tools may identify it as `Other` or `NOASSERTION`. This file is not legal advice.
