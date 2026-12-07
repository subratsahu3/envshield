import type { Severity } from "./types.js";

export interface SecretRule {
  readonly id: string;
  readonly name: string;
  readonly severity: Severity;
  readonly description: string;
  readonly remediation: string;
  readonly pattern: RegExp;
  /** Optional capture group index containing the secret value to redact. Defaults to 0. */
  readonly secretGroup?: number;
}

/**
 * Bounded, ReDoS-safe regular expressions for high-confidence credential patterns.
 * Every pattern uses explicit character classes and bounded quantifiers.
 */
export const SECRET_RULES: readonly SecretRule[] = [
  {
    id: "ENVSHIELD-001",
    name: "Private Key Block",
    severity: "critical",
    description: "PEM-encoded private key header detected in source file.",
    remediation: "Remove the private key from version control, revoke/rotate it, and load it from a secrets manager or KMS.",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/g
  },
  {
    id: "ENVSHIELD-002",
    name: "AWS Access Key ID",
    severity: "critical",
    description: "AWS IAM Access Key ID (AKIA/ASIA) detected.",
    remediation: "Deactivate the IAM access key immediately in AWS IAM and migrate to short-lived OIDC or IAM roles.",
    pattern: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-003",
    name: "GitHub Personal Access Token",
    severity: "critical",
    description: "GitHub token (classic or fine-grained) detected.",
    remediation: "Revoke the token in GitHub Developer Settings and use GitHub Actions OIDC or short-lived tokens.",
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-004",
    name: "Google Cloud / Firebase API Key",
    severity: "high",
    description: "Google API key (AIza...) detected.",
    remediation: "Restrict or rotate the API key in Google Cloud Console and store it in environment configuration.",
    pattern: /\b(AIza[0-9A-Za-z\-_]{35})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-005",
    name: "Stripe Live Secret Key",
    severity: "critical",
    description: "Stripe live secret or restricted key detected.",
    remediation: "Roll the Stripe API key in the Stripe Dashboard and store it strictly in server-side environment secrets.",
    pattern: /\b([sr]k_live_[0-9A-Za-z]{20,99})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-006",
    name: "OpenAI / Anthropic API Key",
    severity: "critical",
    description: "LLM provider secret API key detected.",
    remediation: "Revoke the API key in the provider dashboard and inject it at runtime via secret environment variables.",
    pattern: /\b(sk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9\-_]{24,160})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-007",
    name: "Slack Bot / User / App Token",
    severity: "high",
    description: "Slack OAuth or app token detected.",
    remediation: "Revoke the token in Slack App settings and move it to a secure runtime secret store.",
    pattern: /\b(xox[baprs]-[0-9A-Za-z\-]{10,120})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-008",
    name: "Slack Incoming Webhook URL",
    severity: "high",
    description: "Slack incoming webhook URL with embedded secret path detected.",
    remediation: "Regenerate the webhook URL in Slack and inject it via environment variables.",
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{16,64}/g
  },
  {
    id: "ENVSHIELD-009",
    name: "npm Access Token",
    severity: "critical",
    description: "npm automation or publish token detected.",
    remediation: "Revoke the npm token immediately (`npm token revoke`) and use npm trusted publishing (OIDC) where possible.",
    pattern: /\b(npm_[A-Za-z0-9]{30,80})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-010",
    name: "PyPI API Token",
    severity: "critical",
    description: "PyPI upload API token detected.",
    remediation: "Remove the token from PyPI account settings and adopt PyPI Trusted Publishers (OIDC).",
    pattern: /\b(pypi-AgE[A-Za-z0-9\-_]{40,200})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-011",
    name: "Database URI With Embedded Credentials",
    severity: "critical",
    description: "Connection string containing an embedded username and password detected.",
    remediation: "Move database credentials out of code/config templates and inject connection strings at runtime.",
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[A-Za-z0-9._~%-]{1,64}:([^@\s"'`]{4,128})@[A-Za-z0-9.\-_:\[\]]{1,253}/gi,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-012",
    name: "JSON Web Token (JWT)",
    severity: "medium",
    description: "Hardcoded signed JWT detected in source or config.",
    remediation: "Remove hardcoded JWT fixtures or replace with runtime-generated test tokens.",
    pattern: /\b(eyJ[A-Za-z0-9\-_]{10,200}\.eyJ[A-Za-z0-9\-_]{10,500}\.[A-Za-z0-9\-_]{16,256})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-013",
    name: "SendGrid API Key",
    severity: "high",
    description: "SendGrid API key detected.",
    remediation: "Revoke and recreate the key in SendGrid API Keys settings.",
    pattern: /\b(SG\.[A-Za-z0-9\-_]{16,64}\.[A-Za-z0-9\-_]{16,64})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-014",
    name: "Twilio API Key / Account Secret",
    severity: "high",
    description: "Twilio SK key detected.",
    remediation: "Delete the API key in the Twilio Console and store a new one in environment secrets.",
    pattern: /\b(SK[0-9a-fA-F]{32})\b/g,
    secretGroup: 1
  },
  {
    id: "ENVSHIELD-015",
    name: "Bearer / Basic Authorization Literal",
    severity: "high",
    description: "Hardcoded Authorization header token detected.",
    remediation: "Load authorization tokens dynamically from a secret store or OAuth flow.",
    pattern: /\bAuthorization\s*[:=]\s*["'`](?:Bearer|Basic)\s+([A-Za-z0-9\-_.=+\/]{20,256})["'`]/gi,
    secretGroup: 1
  }
];

/**
 * Matches sensitive variable assignments for entropy inspection.
 */
export const SUSPICIOUS_ASSIGNMENT_PATTERN =
  /\b([A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET|SIGNING_KEY)[A-Za-z0-9_]*)\s*[:=]\s*["'`]([A-Za-z0-9+/=_\-!@#$%^&*.]{20,200})["'`]/gi;

export const PLACEHOLDER_VALUES = new Set<string>([
  "changeme",
  "change_me",
  "change-me",
  "your_api_key_here",
  "your-api-key-here",
  "your_secret_here",
  "replace_me",
  "replace-me",
  "placeholder",
  "example",
  "dummy",
  "test",
  "testing",
  "password",
  "123456",
  "12345678",
  "secret",
  "admin",
  "root",
  "todo",
  "xxx",
  "xxxx"
]);

export function isLikelyPlaceholder(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  if (PLACEHOLDER_VALUES.has(normalized)) {
    return true;
  }
  if (/^(?:your|my|example|sample|dummy|test|fake|mock)[_-]/.test(normalized)) {
    return true;
  }
  if (/^<[^>]+>$/.test(normalized) || /^\$\{[^}]+\}$/.test(normalized)) {
    return true;
  }
  // Repeated single character (e.g., "aaaaaaaaaaaa" or "000000000000")
  if (/^(.)\1{7,}$/.test(normalized)) {
    return true;
  }
  return false;
}
