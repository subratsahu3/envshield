import fs from "node:fs";
import path from "node:path";
import {
  isBinaryBuffer,
  resolveInsideRoot,
  walkSafeFiles
} from "./fsSafe.js";
import { getStagedFiles, readStagedFile } from "./git.js";
import { redactSecret, shannonEntropy } from "./redact.js";
import {
  SECRET_RULES,
  SUSPICIOUS_ASSIGNMENT_PATTERN,
  isLikelyPlaceholder
} from "./rules.js";
import type { Finding, ScanOptions, ScanResult, Severity } from "./types.js";

const MAX_LINE_LENGTH = 8192;
const ENTROPY_THRESHOLD = 3.8;
const IGNORE_COMMENT_MARKER = "envshield:ignore";

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

export function severityMeetsThreshold(
  findingSeverity: Severity,
  threshold: Severity
): boolean {
  return SEVERITY_RANK[findingSeverity] >= SEVERITY_RANK[threshold];
}

export function scanTextContent(
  filePath: string,
  content: string,
  enableEntropy = true
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!;
    if (rawLine.length === 0) {
      continue;
    }

    // Inline suppression marker: `# envshield:ignore` or `// envshield:ignore`
    if (rawLine.includes(IGNORE_COMMENT_MARKER)) {
      continue;
    }

    // Cap line length scanned to eliminate pathological input slowdowns.
    const line =
      rawLine.length > MAX_LINE_LENGTH
        ? rawLine.slice(0, MAX_LINE_LENGTH)
        : rawLine;

    const lineMatchedRanges: Array<{ start: number; end: number }> = [];

    for (const rule of SECRET_RULES) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.pattern.exec(line)) !== null) {
        const groupIdx = rule.secretGroup ?? 0;
        const secretValue = match[groupIdx] ?? match[0];

        if (isLikelyPlaceholder(secretValue)) {
          continue;
        }

        const start = match.index;
        const end = start + match[0].length;
        lineMatchedRanges.push({ start, end });

        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          category: "secret",
          file: filePath,
          line: i + 1,
          column: start + 1,
          message: rule.description,
          matchPreview: redactSecret(secretValue),
          remediation: rule.remediation
        });
      }
    }

    if (enableEntropy) {
      SUSPICIOUS_ASSIGNMENT_PATTERN.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = SUSPICIOUS_ASSIGNMENT_PATTERN.exec(line)) !== null) {
        const varName = match[1] ?? "SECRET";
        const secretValue = match[2] ?? "";
        const start = match.index;

        const alreadyMatched = lineMatchedRanges.some(
          (r) => start >= r.start && start <= r.end
        );
        if (alreadyMatched) {
          continue;
        }
        if (isLikelyPlaceholder(secretValue)) {
          continue;
        }
        // Skip common UUIDs and URLs without credentials
        if (
          /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
            secretValue
          ) ||
          /^https?:\/\//i.test(secretValue)
        ) {
          continue;
        }

        const entropy = shannonEntropy(secretValue);
        if (entropy >= ENTROPY_THRESHOLD) {
          findings.push({
            ruleId: "ENVSHIELD-099",
            ruleName: "High-Entropy Secret Assignment",
            severity: "high",
            category: "entropy",
            file: filePath,
            line: i + 1,
            column: start + 1,
            message: `High-entropy credential assigned to ${varName} (entropy=${entropy.toFixed(2)}).`,
            matchPreview: redactSecret(secretValue),
            remediation:
              "Move this credential out of source code and inject it via environment secrets or add `# envshield:ignore` if it is a safe non-secret fixture."
          });
        }
      }
    }
  }

  return findings;
}

export function scanDirectory(options: ScanOptions): ScanResult {
  const started = performance.now();
  const rootRealPath = fs.realpathSync(path.resolve(options.rootDir));
  const maxFileBytes = options.maxFileBytes ?? 1024 * 1024;
  const enableEntropy = options.enableEntropy ?? true;

  const findings: Finding[] = [];
  let scannedFiles = 0;
  let skippedFiles = 0;

  if (options.stagedOnly) {
    const stagedFiles = getStagedFiles(rootRealPath);
    for (const relPath of stagedFiles) {
      const buf = readStagedFile(rootRealPath, relPath);
      if (!buf || buf.length === 0 || buf.length > maxFileBytes || isBinaryBuffer(buf)) {
        skippedFiles++;
        continue;
      }
      scannedFiles++;
      findings.push(
        ...scanTextContent(relPath, buf.toString("utf8"), enableEntropy)
      );
    }
  } else {
    const walked = walkSafeFiles(
      rootRealPath,
      options.ignorePatterns ?? [],
      maxFileBytes
    );
    skippedFiles = walked.skipped;

    for (const relPath of walked.files) {
      const safePath = resolveInsideRoot(rootRealPath, relPath);
      if (!safePath) {
        skippedFiles++;
        continue;
      }
      let buf: Buffer;
      try {
        buf = fs.readFileSync(safePath);
      } catch {
        skippedFiles++;
        continue;
      }
      if (isBinaryBuffer(buf)) {
        skippedFiles++;
        continue;
      }
      scannedFiles++;
      findings.push(
        ...scanTextContent(relPath, buf.toString("utf8"), enableEntropy)
      );
    }
  }

  const durationMs = Math.round(performance.now() - started);
  return {
    scannedFiles,
    skippedFiles,
    findings,
    durationMs
  };
}
