import fs from "node:fs";
import path from "node:path";

const DEFAULT_IGNORED_DIRS = new Set<string>([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".turbo",
  ".venv",
  "venv",
  "__pycache__",
  "target",
  "vendor"
]);

const DEFAULT_IGNORED_EXTENSIONS = new Set<string>([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".7z",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".mp3",
  ".mp4",
  ".mov",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".wasm",
  ".pyc",
  ".lock"
]);

export interface SafeWalkResult {
  readonly files: readonly string[];
  readonly skipped: number;
}

/**
 * Resolves a candidate path and enforces that it stays strictly inside `rootRealPath`.
 * Prevents path traversal and symlink escapes.
 */
export function resolveInsideRoot(rootRealPath: string, candidatePath: string): string | null {
  const resolved = path.resolve(rootRealPath, candidatePath);
  let realCandidate: string;
  try {
    realCandidate = fs.realpathSync(resolved);
  } catch {
    return null;
  }
  const rel = path.relative(rootRealPath, realCandidate);
  if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
    return realCandidate;
  }
  return null;
}

/**
 * Loads simple glob/prefix ignore patterns from `.gitignore` and `.envshieldignore`.
 */
export function loadIgnorePatterns(rootDir: string): string[] {
  const patterns: string[] = [];
  for (const fileName of [".gitignore", ".envshieldignore"]) {
    const filePath = path.join(rootDir, fileName);
    if (!fs.existsSync(filePath)) {
      continue;
    }
    try {
      const stat = fs.lstatSync(filePath);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        continue;
      }
      const content = fs.readFileSync(filePath, "utf8");
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (line === "" || line.startsWith("#") || line.startsWith("!")) {
          continue;
        }
        patterns.push(line);
      }
    } catch {
      // Ignore unreadable ignore files rather than failing the whole scan.
    }
  }
  return patterns;
}

function globToRegex(pattern: string): RegExp {
  const clean = pattern.replace(/^\//, "").replace(/\/$/, "");
  let regexStr = "";
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]!;
    if (ch === "*") {
      if (clean[i + 1] === "*") {
        regexStr += ".*";
        i++;
      } else {
        regexStr += "[^/]*";
      }
    } else if (ch === "?") {
      regexStr += "[^/]";
    } else if ("\\^$.|+()[]{}".includes(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }
  return new RegExp(`^(?:.*/)?${regexStr}(?:/.*)?$`);
}

export function isIgnoredRelativePath(
  relPathPosix: string,
  ignoreRegexes: readonly RegExp[]
): boolean {
  for (const rx of ignoreRegexes) {
    if (rx.test(relPathPosix)) {
      return true;
    }
  }
  return false;
}

export function compileIgnorePatterns(patterns: readonly string[]): RegExp[] {
  return patterns
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && p.length <= 200)
    .map(globToRegex);
}

/**
 * Checks whether a buffer looks like binary data (contains NUL bytes in prefix).
 */
export function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

export function walkSafeFiles(
  rootDir: string,
  extraIgnorePatterns: readonly string[] = [],
  maxFileBytes = 1024 * 1024
): SafeWalkResult {
  const rootRealPath = fs.realpathSync(rootDir);
  const patterns = [...loadIgnorePatterns(rootRealPath), ...extraIgnorePatterns];
  const ignoreRegexes = compileIgnorePatterns(patterns);

  const files: string[] = [];
  let skipped = 0;

  function visit(currentDir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      skipped++;
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);

      // Never follow symlinks to prevent directory loops and root escapes.
      if (entry.isSymbolicLink()) {
        skipped++;
        continue;
      }

      const relPosix = path.relative(rootRealPath, fullPath).split(path.sep).join("/");

      if (entry.isDirectory()) {
        if (DEFAULT_IGNORED_DIRS.has(entry.name)) {
          continue;
        }
        if (isIgnoredRelativePath(relPosix, ignoreRegexes)) {
          continue;
        }
        visit(fullPath);
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      if (entry.name === "package-lock.json" || entry.name === "yarn.lock" || entry.name === "pnpm-lock.yaml") {
        skipped++;
        continue;
      }

      const ext = path.extname(entry.name).toLowerCase();
      if (DEFAULT_IGNORED_EXTENSIONS.has(ext)) {
        skipped++;
        continue;
      }

      if (isIgnoredRelativePath(relPosix, ignoreRegexes)) {
        skipped++;
        continue;
      }

      try {
        const stat = fs.statSync(fullPath);
        if (stat.size > maxFileBytes || stat.size === 0) {
          skipped++;
          continue;
        }
      } catch {
        skipped++;
        continue;
      }

      files.push(relPosix);
    }
  }

  visit(rootRealPath);
  files.sort();
  return { files, skipped };
}
