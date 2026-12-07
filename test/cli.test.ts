import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { main } from "../src/cli.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "envshield-cli-test-"));
  tempDirs.push(dir);
  return dir;
}

function captureStdout(fn: () => number): { code: number; stdout: string } {
  const chunks: string[] = [];
  const originalLog = console.log;
  console.log = (...args: unknown[]) => {
    chunks.push(args.map(String).join(" "));
  };
  try {
    const code = fn();
    return { code, stdout: chunks.join("\n") };
  } finally {
    console.log = originalLog;
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("CLI commands", () => {
  it("supports init and produces valid SARIF v2.1.0 output on scan", () => {
    const dir = makeTempDir();
    const stripeKey = ["sk_live", "51AbCdEfGhIjKlMnOpQrStUvWxYz"].join("_");
    fs.writeFileSync(path.join(dir, "leak.ts"), `export const key = "${stripeKey}";\n`, "utf8");

    const initOut = captureStdout(() => main(["init", "--path", dir]));
    assert.equal(initOut.code, 0);
    assert.equal(fs.existsSync(path.join(dir, ".env.example")), true);
    assert.equal(fs.existsSync(path.join(dir, "envshield.schema.json")), true);

    const scanOut = captureStdout(() =>
      main(["scan", "--path", dir, "--format", "sarif"])
    );
    assert.equal(scanOut.code, 1);

    const sarif = JSON.parse(scanOut.stdout) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string } };
        results: Array<{ ruleId: string; message: { text: string } }>;
      }>;
    };
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0]?.tool.driver.name, "envshield");
    assert.equal(sarif.runs[0]?.results[0]?.ruleId, "ENVSHIELD-005");
    assert.equal(sarif.runs[0]?.results[0]?.message.text.includes(stripeKey), false);
  });

  it("installs pre-commit hook and scans staged Git blobs", () => {
    const dir = makeTempDir();
    execFileSync("git", ["init"], { cwd: dir });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: dir });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: dir });

    const hookOut = captureStdout(() => main(["hook", "install", "--path", dir]));
    assert.equal(hookOut.code, 0);
    assert.equal(fs.existsSync(path.join(dir, ".git", "hooks", "pre-commit")), true);

    const ghToken = ["ghp", "M1N2O3P4Q5R6S7T8U9V0W1X2Y3Z4A5B6C7D8"].join("_");
    fs.writeFileSync(path.join(dir, "staged.ts"), `const t = "${ghToken}";\n`, "utf8");
    execFileSync("git", ["add", "staged.ts"], { cwd: dir });

    const stagedOut = captureStdout(() =>
      main(["scan", "--path", dir, "--staged", "--format", "json"])
    );
    assert.equal(stagedOut.code, 1);
    const parsed = JSON.parse(stagedOut.stdout) as {
      scannedFiles: number;
      findings: Array<{ ruleId: string; file: string }>;
    };
    assert.equal(parsed.scannedFiles, 1);
    assert.equal(parsed.findings[0]?.ruleId, "ENVSHIELD-003");
    assert.equal(parsed.findings[0]?.file, "staged.ts");
  });
});
