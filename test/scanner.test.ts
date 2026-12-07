import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { resolveInsideRoot } from "../src/fsSafe.js";
import { scanDirectory, scanTextContent } from "../src/scanner.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "envshield-scan-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("scanTextContent", () => {
  it("detects and redacts provider secrets without exposing raw values", () => {
    const awsKey = ["AKIA", "IOSFODNN7", "EXAMPLE"].join("");
    const ghToken = ["ghp", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"].join("_");
    const dbUri = ["postgres://appuser:", "S3cr3tPassw0rd!", "@db.internal:5432/app"].join("");
    const pemHeader = ["-----BEGIN ", "RSA PRIVATE ", "KEY-----"].join("");

    const sample = [
      `AWS_ACCESS_KEY_ID=${awsKey}`,
      `GITHUB_TOKEN=${ghToken}`,
      `DATABASE_URL="${dbUri}"`,
      pemHeader
    ].join("\n");

    const findings = scanTextContent("config.ts", sample, true);
    assert.equal(findings.length, 4);

    for (const f of findings) {
      assert.equal(f.matchPreview.includes(awsKey), false);
      assert.equal(f.matchPreview.includes(ghToken), false);
      assert.equal(f.matchPreview.includes("S3cr3tPassw0rd!"), false);
    }

    assert.deepEqual(
      findings.map((f) => f.ruleId),
      ["ENVSHIELD-002", "ENVSHIELD-003", "ENVSHIELD-011", "ENVSHIELD-001"]
    );
  });

  it("detects high-entropy secret assignments while skipping UUIDs and placeholders", () => {
    const highEntropySecret = ["x9K!mQ2#vL8$pZ4&", "wR7*nB3^tY6@cF1+"].join("");
    const lines = [
      `APP_CLIENT_SECRET = "${highEntropySecret}"`,
      `REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"`,
      `API_KEY = "replace_me"`,
      `IGNORED_SECRET = "${highEntropySecret}" // envshield:ignore`
    ].join("\n");

    const findings = scanTextContent("app.ts", lines, true);
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.ruleId, "ENVSHIELD-099");
    assert.equal(findings[0]?.line, 1);
    assert.equal(findings[0]?.matchPreview.includes(highEntropySecret), false);
  });
});

describe("scanDirectory & filesystem containment", () => {
  it("skips binary files and respects .envshieldignore", () => {
    const dir = makeTempDir();
    const ghToken = ["ghp", "Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6L5K4J3I2"].join("_");

    fs.writeFileSync(path.join(dir, ".envshieldignore"), "ignored_dir/\n", "utf8");
    fs.mkdirSync(path.join(dir, "ignored_dir"));
    fs.writeFileSync(path.join(dir, "ignored_dir", "secret.txt"), `TOKEN=${ghToken}`, "utf8");

    fs.writeFileSync(path.join(dir, "binary.dat"), Buffer.from([0x00, 0x01, 0x02, 0x03]));
    fs.writeFileSync(path.join(dir, "clean.ts"), "export const ok = true;\n", "utf8");

    const res = scanDirectory({ rootDir: dir });
    assert.equal(res.findings.length, 0);
    assert.equal(res.scannedFiles, 2); // .envshieldignore, clean.ts
  });

  it("rejects path traversal outside rootDir", () => {
    const dir = makeTempDir();
    const rootReal = fs.realpathSync(dir);
    assert.equal(resolveInsideRoot(rootReal, "../outside.txt"), null);
  });
});
