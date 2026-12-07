import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/**
 * Returns relative POSIX paths of staged files using NUL-delimited output
 * and `--` option termination so unusual filenames cannot inject Git flags.
 */
export function getStagedFiles(rootDir: string): string[] {
  const out = execFileSync(
    "git",
    ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR", "--"],
    { cwd: rootDir, encoding: "buffer" }
  );
  return out
    .toString("utf8")
    .split("\0")
    .filter((entry) => entry.length > 0);
}

/**
 * Reads the staged blob directly from the Git index (`:path`) rather than the
 * working tree so pre-commit checks verify exactly what is being committed.
 */
export function readStagedFile(rootDir: string, relPosixPath: string): Buffer | null {
  try {
    return execFileSync("git", ["show", `:${relPosixPath}`], {
      cwd: rootDir,
      encoding: "buffer",
      maxBuffer: 4 * 1024 * 1024
    });
  } catch {
    return null;
  }
}

export interface HookInstallResult {
  readonly hookPath: string;
  readonly overwritten: boolean;
}

export function installPreCommitHook(
  rootDir: string,
  force = false
): HookInstallResult {
  const gitDir = path.join(rootDir, ".git");
  if (!fs.existsSync(gitDir)) {
    throw new Error("No .git directory found. Run 'git init' before installing hooks.");
  }
  const hooksDir = path.join(gitDir, "hooks");
  fs.mkdirSync(hooksDir, { recursive: true });

  const hookPath = path.join(hooksDir, "pre-commit");
  const existed = fs.existsSync(hookPath);
  if (existed && !force) {
    throw new Error(
      `Hook already exists at ${hookPath}. Re-run with --force to overwrite.`
    );
  }

  const script = [
    "#!/usr/bin/env sh",
    "# Installed by envshield - scans staged files for secrets before commit",
    "set -eu",
    "",
    "if command -v envshield >/dev/null 2>&1; then",
    "  envshield scan --staged",
    "elif [ -f ./dist/cli.js ]; then",
    "  node ./dist/cli.js scan --staged",
    "else",
    "  npx --yes envshield scan --staged",
    "fi",
    ""
  ].join("\n");

  fs.writeFileSync(hookPath, script, { encoding: "utf8", mode: 0o755 });
  return { hookPath, overwritten: existed };
}
