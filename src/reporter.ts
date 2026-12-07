import type { Finding, ReportFormat, Severity } from "./types.js";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m"
} as const;

function useColor(): boolean {
  if (process.env["NO_COLOR"] !== undefined) {
    return false;
  }
  return Boolean(process.stdout.isTTY);
}

function colorize(text: string, code: string, enabled: boolean): string {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function severityColor(severity: Severity): string {
  switch (severity) {
    case "critical":
    case "high":
      return ANSI.red;
    case "medium":
      return ANSI.yellow;
    case "low":
      return ANSI.cyan;
  }
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
      return "note";
  }
}

export interface ReportSummary {
  readonly scannedFiles?: number;
  readonly skippedFiles?: number;
  readonly checkedKeys?: number;
  readonly durationMs?: number;
  readonly findings: readonly Finding[];
}

export function formatReport(
  summary: ReportSummary,
  format: ReportFormat,
  toolVersion: string
): string {
  if (format === "json") {
    return JSON.stringify(
      {
        tool: "envshield",
        version: toolVersion,
        ...summary
      },
      null,
      2
    );
  }

  if (format === "sarif") {
    const ruleMap = new Map<
      string,
      { id: string; name: string; severity: Severity }
    >();
    for (const f of summary.findings) {
      if (!ruleMap.has(f.ruleId)) {
        ruleMap.set(f.ruleId, {
          id: f.ruleId,
          name: f.ruleName,
          severity: f.severity
        });
      }
    }

    const sarif = {
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "envshield",
              version: toolVersion,
              informationUri: "https://github.com/subratsahu3/envshield",
              rules: Array.from(ruleMap.values()).map((r) => ({
                id: r.id,
                name: r.name,
                shortDescription: { text: r.name },
                defaultConfiguration: { level: sarifLevel(r.severity) }
              }))
            }
          },
          results: summary.findings.map((f) => ({
            ruleId: f.ruleId,
            level: sarifLevel(f.severity),
            message: {
              text: `${f.message} Preview: ${f.matchPreview}. Remediation: ${f.remediation}`
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: {
                    startLine: f.line,
                    startColumn: f.column
                  }
                }
              }
            ]
          }))
        }
      ]
    };

    return JSON.stringify(sarif, null, 2);
  }

  const color = useColor();
  const lines: string[] = [];

  if (summary.findings.length === 0) {
    const scope =
      summary.scannedFiles !== undefined
        ? `${summary.scannedFiles} file(s) scanned`
        : `${summary.checkedKeys ?? 0} variable(s) checked`;
    const timing =
      summary.durationMs !== undefined ? ` in ${summary.durationMs}ms` : "";
    lines.push(
      colorize(`PASS: No security issues found (${scope}${timing}).`, ANSI.green, color)
    );
    return lines.join("\n");
  }

  lines.push(
    colorize(
      `Found ${summary.findings.length} security issue(s):`,
      ANSI.bold,
      color
    )
  );
  lines.push("");

  for (const f of summary.findings) {
    const sevLabel = colorize(
      `[${f.severity.toUpperCase()}]`,
      severityColor(f.severity),
      color
    );
    lines.push(
      `${sevLabel} ${colorize(f.ruleId, ANSI.bold, color)} ${f.ruleName}`
    );
    lines.push(`  Location : ${f.file}:${f.line}:${f.column}`);
    lines.push(`  Detail   : ${f.message}`);
    lines.push(`  Redacted : ${f.matchPreview}`);
    lines.push(
      `  Fix      : ${colorize(f.remediation, ANSI.dim, color)}`
    );
    lines.push("");
  }

  return lines.join("\n").trimEnd();
}
