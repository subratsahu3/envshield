#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { validateEnv } from "./envValidator.js";
import { installPreCommitHook } from "./git.js";
import { formatReport } from "./reporter.js";
import { scanDirectory, severityMeetsThreshold } from "./scanner.js";
import type { ReportFormat, Severity } from "./types.js";

const TOOL_VERSION = "1.0.0";

const HELP_TEXT = `envshield v${TOOL_VERSION} — Zero-dependency secret leak scanner & .env validator

USAGE:
  envshield scan [options]        Scan repository or staged files for leaked secrets
  envshield check-env [options]   Validate .env against .env.example & envshield.schema.json
  envshield init [--force]        Create starter .env.example, envshield.schema.json, .envshieldignore
  envshield hook install [--force] Install Git pre-commit hook (scans staged changes)

SCAN OPTIONS:
  --path <dir>          Root directory to scan (default: ".")
  --staged              Scan only Git staged changes (for pre-commit hooks)
  --format <fmt>        Output format: text | json | sarif (default: "text")
  --fail-on <sev>       Minimum severity to fail: critical | high | medium | low (default: "low")
  --no-entropy          Disable Shannon entropy heuristic
  --quiet               Suppress output when zero findings are detected

CHECK-ENV OPTIONS:
  --path <dir>          Workspace root directory (default: ".")
  --env <file>          Path to .env file relative to root (default: ".env")
  --example <file>      Path to .env.example relative to root (default: ".env.example")
  --schema <file>       Path to schema JSON relative to root (default: "envshield.schema.json")
  --strict              Fail on undocumented variables in .env
  --format <fmt>        Output format: text | json | sarif (default: "text")

GLOBAL OPTIONS:
  -h, --help            Show this help message
  -v, --version         Print version
`;

function parseSeverity(raw: string | undefined): Severity {
  if (raw === undefined) {
    return "low";
  }
  if (raw === "critical" || raw === "high" || raw === "medium" || raw === "low") {
    return raw;
  }
  throw new Error(`Invalid severity '${raw}'. Expected: critical, high, medium, or low.`);
}

function parseFormat(raw: string | undefined): ReportFormat {
  if (raw === undefined) {
    return "text";
  }
  if (raw === "text" || raw === "json" || raw === "sarif") {
    return raw;
  }
  throw new Error(`Invalid format '${raw}'. Expected: text, json, or sarif.`);
}

function writeStarterFile(targetPath: string, content: string, force: boolean): boolean {
  if (fs.existsSync(targetPath) && !force) {
    return false;
  }
  fs.writeFileSync(targetPath, content, "utf8");
  return true;
}

function runInit(rootDir: string, force: boolean): number {
  const created: string[] = [];
  const skipped: string[] = [];

  const envExample = `# Example environment variables (safe to commit — never place real secrets here)\nNODE_ENV=development\nPORT=3000\nAPP_URL=https://example.com\nAPI_SECRET=replace_with_32_char_secret\n`;
  const schemaJson = JSON.stringify(
    {
      strict: true,
      variables: {
        NODE_ENV: {
          type: "enum",
          values: ["development", "test", "production"],
          required: true
        },
        PORT: {
          type: "port",
          required: true
        },
        APP_URL: {
          type: "url",
          required: true,
          requireHttps: true
        },
        API_SECRET: {
          type: "string",
          required: true,
          secret: true,
          minLength: 24
        }
      }
    },
    null,
    2
  ) + "\n";

  const ignoreTemplate = `# envshield ignore patterns\n*.test.ts\ntest/fixtures/\n`;

  const targets: Array<[string, string]> = [
    [".env.example", envExample],
    ["envshield.schema.json", schemaJson],
    [".envshieldignore", ignoreTemplate]
  ];

  for (const [name, content] of targets) {
    const full = path.join(rootDir, name);
    if (writeStarterFile(full, content, force)) {
      created.push(name);
    } else {
      skipped.push(name);
    }
  }

  if (created.length > 0) {
    console.log(`Created: ${created.join(", ")}`);
  }
  if (skipped.length > 0) {
    console.log(`Skipped existing (use --force to overwrite): ${skipped.join(", ")}`);
  }
  return 0;
}

export function main(argv: readonly string[]): number {
  if (argv.length === 0 || argv.includes("-h") || argv.includes("--help")) {
    console.log(HELP_TEXT);
    return 0;
  }
  if (argv.includes("-v") || argv.includes("--version")) {
    console.log(TOOL_VERSION);
    return 0;
  }

  const [command, ...rest] = argv;

  if (command === "scan") {
    const { values } = parseArgs({
      args: [...rest],
      options: {
        path: { type: "string" },
        staged: { type: "boolean", default: false },
        format: { type: "string" },
        "fail-on": { type: "string" },
        "no-entropy": { type: "boolean", default: false },
        quiet: { type: "boolean", default: false }
      },
      strict: true
    });

    const format = parseFormat(values.format);
    const failOn = parseSeverity(values["fail-on"]);
    const result = scanDirectory({
      rootDir: values.path ?? ".",
      stagedOnly: Boolean(values.staged),
      enableEntropy: !Boolean(values["no-entropy"]),
      failOn
    });

    const blockingFindings = result.findings.filter((f) =>
      severityMeetsThreshold(f.severity, failOn)
    );

    if (!(values.quiet && result.findings.length === 0)) {
      console.log(formatReport(result, format, TOOL_VERSION));
    }

    return blockingFindings.length > 0 ? 1 : 0;
  }

  if (command === "check-env") {
    const { values } = parseArgs({
      args: [...rest],
      options: {
        path: { type: "string" },
        env: { type: "string" },
        example: { type: "string" },
        schema: { type: "string" },
        strict: { type: "boolean", default: false },
        format: { type: "string" }
      },
      strict: true
    });

    const format = parseFormat(values.format);
    const checkOptions = {
      rootDir: values.path ?? ".",
      strict: Boolean(values.strict),
      ...(values.env !== undefined ? { envFile: values.env } : {}),
      ...(values.example !== undefined ? { exampleFile: values.example } : {}),
      ...(values.schema !== undefined ? { schemaFile: values.schema } : {})
    };
    const result = validateEnv(checkOptions);
    console.log(formatReport(result, format, TOOL_VERSION));
    return result.findings.length > 0 ? 1 : 0;
  }

  if (command === "init") {
    const { values } = parseArgs({
      args: [...rest],
      options: {
        path: { type: "string" },
        force: { type: "boolean", default: false }
      },
      strict: true
    });
    return runInit(path.resolve(values.path ?? "."), Boolean(values.force));
  }

  if (command === "hook") {
    const [sub, ...hookArgs] = rest;
    if (sub !== "install") {
      throw new Error(`Unknown hook subcommand '${sub ?? ""}'. Expected: install`);
    }
    const { values } = parseArgs({
      args: hookArgs,
      options: {
        path: { type: "string" },
        force: { type: "boolean", default: false }
      },
      strict: true
    });
    const res = installPreCommitHook(
      path.resolve(values.path ?? "."),
      Boolean(values.force)
    );
    console.log(
      `Installed pre-commit hook at ${res.hookPath}${res.overwritten ? " (overwritten)" : ""}.`
    );
    return 0;
  }

  throw new Error(`Unknown command '${command}'. Run 'envshield --help' for usage.`);
}

function isDirectExecution(): boolean {
  if (!process.argv[1]) {
    return false;
  }
  try {
    const entryReal = fs.realpathSync(process.argv[1]);
    const selfReal = fs.realpathSync(fileURLToPath(import.meta.url));
    return entryReal === selfReal;
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`envshield error: ${message}`);
    process.exitCode = 2;
  }
}
