# envshield

**Zero-dependency secret leak scanner, `.env` schema validator, and pre-commit security guard for every developer.**

`envshield` helps teams catch leaked API keys, private keys, database passwords, and misconfigured `.env` files **before** they ever reach GitHub—without bloating your `node_modules` or risking supply-chain attacks.

---

## Why Developers Love `envshield`

- **Zero Runtime Dependencies**: Built exclusively on Node.js standard library (`node:fs`, `node:path`, `node:util`, `node:child_process`). Zero transitive supply-chain surface.
- **Redacted by Default**: Never prints raw leaked tokens in terminal logs, JSON, or SARIF reports (`AKIA••••MPLE`).
- **Fast Pre-Commit Scanning (`--staged`)**: Reads staged Git blobs directly from the Git index (`git show :path`) with NUL-safe filename handling.
- **`.env` Schema & Hygiene Validator**: Validates `.env` against `.env.example` and optional `envshield.schema.json` (`port`, `url`, `requireHttps`, `email`, `enum`, `minLength`, regex `pattern`, duplicate keys, and weak placeholders like `changeme`).
- **GitHub Code Scanning Ready**: Native `--format sarif` (SARIF v2.1.0) output plugs straight into GitHub's **Security → Code scanning** tab.
- **Security-Hardened Architecture**: Symlink escape containment, binary file skipping, ReDoS-safe bounded regexes, and no shell interpolation.

---

## Quick Start

Run directly with Node.js 20+:

```bash
# 1. Scan your repository for accidental secrets
npx envshield scan

# 2. Scaffold .env.example, envshield.schema.json, and .envshieldignore
npx envshield init

# 3. Validate your local .env against .env.example & schema
npx envshield check-env --strict

# 4. Install a Git pre-commit hook to block secrets before every commit
npx envshield hook install
```

Or build from source:

```bash
npm ci --ignore-scripts
npm run build
node dist/cli.js scan --path .
```

---

## CLI Commands

### `envshield scan`

Scans files (or only Git staged blobs) for leaked credentials and high-entropy secret assignments.

```bash
envshield scan [options]
```

| Flag | Description | Default |
| --- | --- | --- |
| `--path <dir>` | Root directory to scan | `.` |
| `--staged` | Scan only Git staged files (`git diff --cached`) | `false` |
| `--format <fmt>` | Output format: `text`, `json`, or `sarif` | `text` |
| `--fail-on <sev>` | Minimum severity to exit with code `1`: `critical`, `high`, `medium`, `low` | `low` |
| `--no-entropy` | Disable Shannon entropy assignment heuristic | enabled |
| `--quiet` | Suppress output when zero findings are detected | `false` |

#### Inline Suppression

For intentional non-secret test fixtures, add `envshield:ignore` on that line:

```ts
const fixture = "example-value"; // envshield:ignore
```

Or ignore paths in `.envshieldignore` (uses `.gitignore`-style patterns).

---

### `envshield check-env`

Validates `.env` files for missing variables, insecure placeholders, duplicates, and typed schema rules.

```bash
envshield check-env --strict
```

Example `envshield.schema.json`:

```json
{
  "strict": true,
  "variables": {
    "NODE_ENV": { "type": "enum", "values": ["development", "test", "production"], "required": true },
    "PORT": { "type": "port", "required": true },
    "APP_URL": { "type": "url", "required": true, "requireHttps": true },
    "API_SECRET": { "type": "string", "required": true, "secret": true, "minLength": 24 }
  }
}
```

---

## Built-In Secret Rules

| Rule ID | Detects | Severity |
| --- | --- | --- |
| `ENVSHIELD-001` | PEM Private Key Blocks (`RSA`, `EC`, `OPENSSH`, `PGP`, etc.) | Critical |
| `ENVSHIELD-002` | AWS Access Key IDs (`AKIA` / `ASIA`) | Critical |
| `ENVSHIELD-003` | GitHub Personal Access Tokens (`ghp_`, `github_pat_`, etc.) | Critical |
| `ENVSHIELD-004` | Google Cloud / Firebase API Keys | High |
| `ENVSHIELD-005` | Stripe Live Secret / Restricted Keys | Critical |
| `ENVSHIELD-006` | OpenAI / Anthropic API Keys | Critical |
| `ENVSHIELD-007` | Slack Bot / User / App Tokens | High |
| `ENVSHIELD-008` | Slack Incoming Webhook URLs | High |
| `ENVSHIELD-009` | npm Access Tokens | Critical |
| `ENVSHIELD-010` | PyPI API Tokens | Critical |
| `ENVSHIELD-011` | Database URIs with Embedded Passwords | Critical |
| `ENVSHIELD-012` | Hardcoded Signed JWTs | Medium |
| `ENVSHIELD-013` | SendGrid API Keys | High |
| `ENVSHIELD-014` | Twilio API Keys | High |
| `ENVSHIELD-015` | Hardcoded `Authorization: Bearer/Basic` Headers | High |
| `ENVSHIELD-099` | High-Entropy Secret Assignments (Shannon entropy >= 3.8) | High |

---

## GitHub Actions Integration

Add secret scanning + GitHub Code Scanning SARIF upload to any repository:

```yaml
name: Secret Scan
on: [push, pull_request]
permissions: {}

jobs:
  envshield:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: actions/setup-node@cdca7365955ff42e72ea4f32e685e4fb3c8f3a28 # v4.3.0
        with:
          node-version: "22"
      - run: npx --yes envshield scan --format sarif > envshield.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: envshield.sarif
```

---

## Programmatic TypeScript API

```ts
import { scanDirectory, validateEnv } from "envshield";

const scan = scanDirectory({ rootDir: ".", enableEntropy: true });
if (scan.findings.length > 0) {
  console.error("Blocked:", scan.findings.map((f) => `${f.ruleId} at ${f.file}:${f.line}`));
}

const envCheck = validateEnv({ rootDir: ".", strict: true });
console.log(`Checked ${envCheck.checkedKeys} env variables`);
```

---

## Security & Governance

- [Security Policy & Threat Model](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [MIT License](LICENSE)
