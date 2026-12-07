# Security Policy

Security is the primary mission of **envshield**. We follow defense-in-depth practices both for the projects `envshield` protects and inside `envshield` itself.

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability in `envshield` (such as a ReDoS vector, path traversal, command injection, or secret exposure in logs/SARIF output), please report it privately:

1. Go to the **Security** tab of this repository on GitHub.
2. Click **Advisories** → **Report a vulnerability** (GitHub Private Vulnerability Reporting).
3. Include:
   - Affected version and Node.js runtime
   - Clear reproduction steps or minimal proof of concept
   - Expected vs. actual behavior

We aim to acknowledge reports within **48 hours** and provide a remediation timeline or patch within **7 days** for confirmed high/critical issues.

## Threat Model & Built-in Hardening

- **Zero Runtime Dependencies**: `envshield` ships with zero third-party runtime packages (`node:*` standard library only), eliminating transitive supply-chain risk.
- **No Secret Echoing**: Detected credentials are always redacted (`prefix••••suffix`) before rendering text, JSON, or SARIF output.
- **Symlink & Path Traversal Containment**: File walking skips symlinks and enforces `realpath` containment inside the workspace root.
- **Injection-Safe Git Invocation**: Uses `execFileSync` (no shell) with NUL-delimited (`-z`) output and `--` option terminators.
- **ReDoS Resilience**: All rule regexes avoid nested ambiguous quantifiers and scan bounded line lengths (`8192` chars).
- **CI/CD Least Privilege**: GitHub Actions workflows default to `permissions: {}`, pin core actions by commit SHA, disable install scripts (`--ignore-scripts`), and run CodeQL + Dependency Review + `envshield` self-scanning.
