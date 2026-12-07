import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { validateEnv } from "../src/envValidator.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "envshield-env-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("validateEnv", () => {
  it("passes when .env matches .env.example and envshield.schema.json", () => {
    const dir = makeTempDir();
    fs.writeFileSync(
      path.join(dir, ".env.example"),
      "NODE_ENV=development\nPORT=3000\nAPP_URL=https://example.com\nAPI_SECRET=replace\n",
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "envshield.schema.json"),
      JSON.stringify({
        strict: true,
        variables: {
          NODE_ENV: { type: "enum", values: ["development", "test", "production"], required: true },
          PORT: { type: "port", required: true },
          APP_URL: { type: "url", required: true, requireHttps: true },
          API_SECRET: { type: "string", required: true, secret: true, minLength: 24 }
        }
      }),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, ".env"),
      [
        "NODE_ENV=production",
        "PORT=8080",
        "APP_URL=https://secure.example.com",
        "API_SECRET=super-strong-generated-secret-value-999"
      ].join("\n"),
      "utf8"
    );

    const result = validateEnv({ rootDir: dir, strict: true });
    assert.equal(result.checkedKeys, 4);
    assert.equal(result.findings.length, 0);
  });

  it("detects missing keys, insecure placeholders, invalid ports, and non-HTTPS URLs", () => {
    const dir = makeTempDir();
    fs.writeFileSync(
      path.join(dir, ".env.example"),
      "PORT=3000\nAPP_URL=https://example.com\nREQUIRED_MISSING=val\n",
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "envshield.schema.json"),
      JSON.stringify({
        strict: true,
        variables: {
          PORT: { type: "port", required: true },
          APP_URL: { type: "url", required: true, requireHttps: true },
          API_SECRET: { type: "string", required: true, minLength: 20 }
        }
      }),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, ".env"),
      [
        "PORT=99999",
        "APP_URL=http://insecure.example.com",
        "API_SECRET=changeme",
        "EXTRA_UNDOCUMENTED=1"
      ].join("\n"),
      "utf8"
    );

    const result = validateEnv({ rootDir: dir, strict: true });
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    assert.equal(ruleIds.has("ENVSHIELD-ENV-015"), true); // missing from .env.example
    assert.equal(ruleIds.has("ENVSHIELD-ENV-007"), true); // invalid port
    assert.equal(ruleIds.has("ENVSHIELD-ENV-009"), true); // non-HTTPS
    assert.equal(ruleIds.has("ENVSHIELD-ENV-002"), true); // placeholder
    assert.equal(ruleIds.has("ENVSHIELD-ENV-003"), true); // minLength
    assert.equal(ruleIds.has("ENVSHIELD-ENV-017"), true); // undocumented in strict mode
  });
});
