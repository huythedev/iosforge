# Security Policy

**iOSForge** is an educational engineering and security research laboratory focused on iOS internals, developer tooling, and defensive/jailbreak systems research. All work in this repository must follow responsible, authorized research practices.

## 1. Responsible Research Principles

- **Authorized environments only:** Only analyze and test on hardware, simulators, or software environments that you own or have explicit permission to test.
- **No unauthorized access:** Never target another person's device, account, or private data.
- **Responsible disclosure:** If original vulnerabilities are discovered during research, prioritize source analysis, reproducibility, and coordinated disclosure to the affected vendor before public release.
- **Handling public PoCs:** Treat publicly available proof-of-concept code (including preserved upstream code in `hotd0g/poc/`) with caution. Read and understand source code before compiling or executing anything, and never assume a public PoC is benign or safe for daily-use devices.

## 2. Device & Environment Safety Rules

1. **Never test experimental code or exploits on your primary iPhone** or any production device containing personal data.
2. **Never disable system security protections** (such as SIP, AMFI, or code-signing enforcement) on a production device without explicit authorization and a clear recovery plan.
3. **Use synthetic data** for all tests, fixtures, and demos.
4. **Never run unknown binaries** without inspecting their provenance and behavior first.
5. **Never run destructive commands** without explicit confirmation.

## 3. Repository Hygiene (No Sensitive Data)

Never commit any of the following to this repository:
- Credentials, API keys, tokens, or SSH keys.
- Apple Developer signing certificates, private keys, or provisioning profiles.
- Device identifiers (UDID, ECID, serial numbers, IMEI) or Apple IDs.
- Private device logs, backups, Keychain exports, or personal files.

If sensitive data is accidentally committed, rotate or revoke the affected credentials immediately and notify the repository owner to scrub git history if needed.

## 4. Reporting Security Issues

If you discover a security concern in iOSForge tooling, an accidental secret exposure, or unsafe research material in this repository:
- **Do not** open a public issue containing sensitive exploit payloads or leaked credentials.
- Contact the repository owner (`huythedev`) directly via GitHub security advisories (once enabled) or private contact on GitHub (`https://github.com/huythedev`).
- Include a clear description of the issue, affected files, reproduction steps, and suggested mitigation.
