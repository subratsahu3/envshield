import fs from "node:fs";
import path from "node:path";
import { resolveInsideRoot } from "./fsSafe.js";
import { redactSecret } from "./redact.js";
import { isLikelyPlaceholder } from "./rules.js";
import type {
  EnvCheckOptions,
  EnvCheckResult,
  EnvSchema,
  EnvVarRule,
  Finding
} from "./types.js";

export interface ParsedEnvEntry {
  readonly key: string;
  readonly value: string;
  readonly line: number;
}

export interface ParsedEnvFile {
  readonly entries: readonly ParsedEnvEntry[];
  readonly map: ReadonlyMap<string, ParsedEnvEntry>;
  readonly duplicates: readonly ParsedEnvEntry[];
}

export function parseEnvContent(content: string): ParsedEnvFile {
  const entries: ParsedEnvEntry[] = [];
  const map = new Map<string, ParsedEnvEntry>();
  const duplicates: ParsedEnvEntry[] = [];

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!.trim();
    if (raw === "" || raw.startsWith("#")) {
      continue;
    }

    const stripped = raw.startsWith("export ") ? raw.slice(7).trimStart() : raw;
    const eqIndex = stripped.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }

    const key = stripped.slice(0, eqIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      continue;
    }

    let value = stripped.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    } else {
      // Strip inline comment on unquoted value (`FOO=bar # comment`)
      const hashIdx = value.indexOf(" #");
      if (hashIdx >= 0) {
        value = value.slice(0, hashIdx).trimEnd();
      }
    }

    const entry: ParsedEnvEntry = { key, value, line: i + 1 };
    entries.push(entry);
    if (map.has(key)) {
      duplicates.push(entry);
    }
    map.set(key, entry);
  }

  return { entries, map, duplicates };
}

function validateRuleValue(
  fileLabel: string,
  entry: ParsedEnvEntry,
  rule: EnvVarRule
): Finding[] {
  const findings: Finding[] = [];
  const val = entry.value;
  const preview = redactSecret(val);

  if (val.length === 0) {
    if (rule.required) {
      findings.push({
        ruleId: "ENVSHIELD-ENV-001",
        ruleName: "Empty Required Variable",
        severity: "high",
        category: "env",
        file: fileLabel,
        line: entry.line,
        column: 1,
        message: `Required variable '${entry.key}' is empty.`,
        matchPreview: "[empty]",
        remediation: `Provide a valid value for ${entry.key}.`
      });
    }
    return findings;
  }

  if (isLikelyPlaceholder(val)) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-002",
      ruleName: "Insecure Placeholder Value",
      severity: "high",
      category: "env",
      file: fileLabel,
      line: entry.line,
      column: 1,
      message: `Variable '${entry.key}' still contains a placeholder/weak value.`,
      matchPreview: preview,
      remediation: `Replace the placeholder for ${entry.key} with a strong environment-specific value.`
    });
  }

  if (rule.minLength !== undefined && val.length < rule.minLength) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-003",
      ruleName: "Value Below Minimum Length",
      severity: "high",
      category: "env",
      file: fileLabel,
      line: entry.line,
      column: 1,
      message: `Variable '${entry.key}' length (${val.length}) is shorter than required minLength (${rule.minLength}).`,
      matchPreview: preview,
      remediation: `Use a value with at least ${rule.minLength} characters for ${entry.key}.`
    });
  }

  if (rule.maxLength !== undefined && val.length > rule.maxLength) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-004",
      ruleName: "Value Exceeds Maximum Length",
      severity: "medium",
      category: "env",
      file: fileLabel,
      line: entry.line,
      column: 1,
      message: `Variable '${entry.key}' length (${val.length}) exceeds maxLength (${rule.maxLength}).`,
      matchPreview: preview,
      remediation: `Shorten ${entry.key} to at most ${rule.maxLength} characters.`
    });
  }

  if (rule.type === "number" && !/^-?\d+(?:\.\d+)?$/.test(val)) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-005",
      ruleName: "Invalid Number Variable",
      severity: "medium",
      category: "env",
      file: fileLabel,
      line: entry.line,
      column: 1,
      message: `Variable '${entry.key}' must be a valid number.`,
      matchPreview: preview,
      remediation: `Set ${entry.key} to a numeric value.`
    });
  }

  if (
    rule.type === "boolean" &&
    !["true", "false", "1", "0", "yes", "no"].includes(val.toLowerCase())
  ) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-006",
      ruleName: "Invalid Boolean Variable",
      severity: "medium",
      category: "env",
      file: fileLabel,
      line: entry.line,
      column: 1,
      message: `Variable '${entry.key}' must be a boolean (true/false/1/0).`,
      matchPreview: preview,
      remediation: `Set ${entry.key} to 'true' or 'false'.`
    });
  }

  if (rule.type === "port") {
    const port = Number(val);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      findings.push({
        ruleId: "ENVSHIELD-ENV-007",
        ruleName: "Invalid Port Number",
        severity: "medium",
        category: "env",
        file: fileLabel,
        line: entry.line,
        column: 1,
        message: `Variable '${entry.key}' must be a TCP/UDP port between 1 and 65535.`,
        matchPreview: preview,
        remediation: `Set ${entry.key} to a valid port (e.g., 3000 or 8080).`
      });
    }
  }

  if (rule.type === "url") {
    let parsed: URL | null = null;
    try {
      parsed = new URL(val);
    } catch {
      parsed = null;
    }
    if (!parsed) {
      findings.push({
        ruleId: "ENVSHIELD-ENV-008",
        ruleName: "Invalid URL Variable",
        severity: "high",
        category: "env",
        file: fileLabel,
        line: entry.line,
        column: 1,
        message: `Variable '${entry.key}' must be a valid URL.`,
        matchPreview: preview,
        remediation: `Provide a valid URL (e.g., https://api.example.com) for ${entry.key}.`
      });
    } else if (rule.requireHttps && parsed.protocol !== "https:") {
      findings.push({
        ruleId: "ENVSHIELD-ENV-009",
        ruleName: "Insecure Non-HTTPS URL",
        severity: "high",
        category: "env",
        file: fileLabel,
        line: entry.line,
        column: 1,
        message: `Variable '${entry.key}' uses '${parsed.protocol}' but HTTPS is required.`,
        matchPreview: preview,
        remediation: `Switch ${entry.key} to an https:// URL.`
      });
    }
  }

  if (rule.type === "email" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-010",
      ruleName: "Invalid Email Variable",
      severity: "medium",
      category: "env",
      file: fileLabel,
      line: entry.line,
      column: 1,
      message: `Variable '${entry.key}' must be a valid email address.`,
      matchPreview: preview,
      remediation: `Set ${entry.key} to a valid email address.`
    });
  }

  if (rule.type === "enum" && rule.values && !rule.values.includes(val)) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-011",
      ruleName: "Invalid Enum Value",
      severity: "medium",
      category: "env",
      file: fileLabel,
      line: entry.line,
      column: 1,
      message: `Variable '${entry.key}' must be one of: ${rule.values.join(", ")}.`,
      matchPreview: preview,
      remediation: `Update ${entry.key} to an allowed value.`
    });
  }

  if (rule.pattern) {
    try {
      const rx = new RegExp(rule.pattern);
      if (!rx.test(val)) {
        findings.push({
          ruleId: "ENVSHIELD-ENV-012",
          ruleName: "Schema Pattern Mismatch",
          severity: "high",
          category: "env",
          file: fileLabel,
          line: entry.line,
          column: 1,
          message: `Variable '${entry.key}' does not match required pattern '${rule.pattern}'.`,
          matchPreview: preview,
          remediation: `Ensure ${entry.key} conforms to pattern ${rule.pattern}.`
        });
      }
    } catch {
      findings.push({
        ruleId: "ENVSHIELD-ENV-013",
        ruleName: "Invalid Schema Regex",
        severity: "low",
        category: "env",
        file: fileLabel,
        line: entry.line,
        column: 1,
        message: `Schema regex for '${entry.key}' is invalid.`,
        matchPreview: "[schema]",
        remediation: `Fix the 'pattern' regular expression for ${entry.key} in the schema file.`
      });
    }
  }

  return findings;
}

export function validateEnv(options: EnvCheckOptions): EnvCheckResult {
  const rootRealPath = fs.realpathSync(path.resolve(options.rootDir));
  const envRel = options.envFile ?? ".env";
  const exampleRel = options.exampleFile ?? ".env.example";
  const schemaRel = options.schemaFile ?? "envshield.schema.json";

  const envPath = resolveInsideRoot(rootRealPath, envRel);
  if (!envPath || !fs.existsSync(envPath)) {
    throw new Error(`Environment file not found inside workspace: ${envRel}`);
  }

  const parsedEnv = parseEnvContent(fs.readFileSync(envPath, "utf8"));
  const findings: Finding[] = [];

  for (const dup of parsedEnv.duplicates) {
    findings.push({
      ruleId: "ENVSHIELD-ENV-014",
      ruleName: "Duplicate Environment Variable",
      severity: "medium",
      category: "env",
      file: envRel,
      line: dup.line,
      column: 1,
      message: `Duplicate key '${dup.key}' overrides an earlier definition.`,
      matchPreview: redactSecret(dup.value),
      remediation: `Remove duplicate definitions of ${dup.key} in ${envRel}.`
    });
  }

  // Validate against .env.example if present
  const examplePath = resolveInsideRoot(rootRealPath, exampleRel);
  const documentedKeys = new Set<string>();
  if (examplePath && fs.existsSync(examplePath)) {
    const parsedExample = parseEnvContent(fs.readFileSync(examplePath, "utf8"));
    for (const entry of parsedExample.entries) {
      documentedKeys.add(entry.key);
      if (!parsedEnv.map.has(entry.key)) {
        findings.push({
          ruleId: "ENVSHIELD-ENV-015",
          ruleName: "Missing Documented Variable",
          severity: "high",
          category: "env",
          file: envRel,
          line: 1,
          column: 1,
          message: `Variable '${entry.key}' is defined in ${exampleRel} but missing from ${envRel}.`,
          matchPreview: "[missing]",
          remediation: `Add ${entry.key} to ${envRel}.`
        });
      }
    }
  }

  // Validate against envshield.schema.json if present
  const schemaPath = resolveInsideRoot(rootRealPath, schemaRel);
  let schemaStrict = options.strict ?? false;
  const schemaKeys = new Set<string>();

  if (schemaPath && fs.existsSync(schemaPath)) {
    const rawSchema = JSON.parse(fs.readFileSync(schemaPath, "utf8")) as EnvSchema;
    if (rawSchema.strict) {
      schemaStrict = true;
    }

    for (const [key, rule] of Object.entries(rawSchema.variables ?? {})) {
      schemaKeys.add(key);
      const entry = parsedEnv.map.get(key);
      if (!entry) {
        if (rule.required) {
          findings.push({
            ruleId: "ENVSHIELD-ENV-016",
            ruleName: "Missing Schema-Required Variable",
            severity: "high",
            category: "env",
            file: envRel,
            line: 1,
            column: 1,
            message: `Required variable '${key}' from ${schemaRel} is missing in ${envRel}.`,
            matchPreview: "[missing]",
            remediation: `Add ${key} to ${envRel}.`
          });
        }
        continue;
      }
      findings.push(...validateRuleValue(envRel, entry, rule));
    }
  } else {
    // Even without a schema file, catch obvious placeholder values in .env
    for (const entry of parsedEnv.entries) {
      if (entry.value.length > 0 && isLikelyPlaceholder(entry.value)) {
        findings.push({
          ruleId: "ENVSHIELD-ENV-002",
          ruleName: "Insecure Placeholder Value",
          severity: "high",
          category: "env",
          file: envRel,
          line: entry.line,
          column: 1,
          message: `Variable '${entry.key}' contains an insecure placeholder value.`,
          matchPreview: redactSecret(entry.value),
          remediation: `Replace the placeholder for ${entry.key} with a secure value.`
        });
      }
    }
  }

  if (schemaStrict) {
    for (const entry of parsedEnv.entries) {
      const known = schemaKeys.has(entry.key) || documentedKeys.has(entry.key);
      if (!known) {
        findings.push({
          ruleId: "ENVSHIELD-ENV-017",
          ruleName: "Undocumented Variable In Strict Mode",
          severity: "medium",
          category: "env",
          file: envRel,
          line: entry.line,
          column: 1,
          message: `Variable '${entry.key}' is not declared in ${schemaRel} or ${exampleRel}.`,
          matchPreview: redactSecret(entry.value),
          remediation: `Document ${entry.key} in ${exampleRel}/${schemaRel} or remove it.`
        });
      }
    }
  }

  return {
    checkedKeys: parsedEnv.map.size,
    findings
  };
}
