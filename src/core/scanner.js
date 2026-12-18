"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "dist-cloud",
  "build",
  ".next",
  ".nuxt",
  "coverage",
  ".cache",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  ".idea",
  ".vscode",
  "graphify-out",
]);

const BINARY_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg", ".avif",
  ".pdf", ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar",
  ".exe", ".dll", ".so", ".dylib", ".bin", ".dat", ".wasm",
  ".woff", ".woff2", ".ttf", ".eot", ".otf",
  ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".avi", ".mov",
  ".pyc", ".class", ".o", ".obj", ".db", ".sqlite", ".sqlite3",
]);

const LOCK_FILENAMES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lockb",
  "cargo.lock",
  "poetry.lock",
]);

const FORBIDDEN_SYSTEM_PREFIXES_WIN = [
  "c:\\windows",
  "c:\\program files",
  "c:\\program files (x86)",
  "c:\\programdata",
];

const FORBIDDEN_SYSTEM_PREFIXES_POSIX = [
  "/etc",
  "/proc",
  "/sys",
  "/dev",
  "/boot",
  "/root",
];

const DEFAULT_MAX_FILES = 1500;
const DEFAULT_MAX_FILE_BYTES = 256 * 1024;
const DEFAULT_MAX_TOTAL_BYTES = 20 * 1024 * 1024;

class ScannerError extends Error {
  constructor(code, status, message) {
    super(message || code);
    this.name = "ScannerError";
    this.code = code;
    this.status = status || 400;
  }
}

function sha256(text) {
  return crypto.createHash("sha256").update(String(text || ""), "utf8").digest("hex");
}

function isEnvFile(relPath) {
  const base = path.posix.basename(String(relPath || "").replace(/\\/g, "/")).toLowerCase();
  return (base === ".env" || base.startsWith(".env.")) && !base.endsWith(".example") && !base.endsWith(".sample");
}

function isAnyEnvTemplate(relPath) {
  const base = path.posix.basename(String(relPath || "").replace(/\\/g, "/")).toLowerCase();
  return base === ".env.example" || base === ".env.sample" || base === ".env.template";
}

function redactInlineSecrets(text) {
  return String(text || "")
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "***REDACTED_PRIVATE_KEY***")
    .replace(/\b(AIza[0-9A-Za-z_-]{20,})\b/g, "***REDACTED***")
    .replace(/\b(sk-(?:proj-|live-|test-)?[0-9A-Za-z_-]{20,})\b/g, "***REDACTED***")
    .replace(/\b(rk_(?:live|test)_[0-9A-Za-z]{16,})\b/g, "***REDACTED***")
    .replace(/\b(gh[pousr]_[0-9A-Za-z]{20,})\b/g, "***REDACTED***")
    .replace(/\b(github_pat_[0-9A-Za-z_]{20,})\b/g, "***REDACTED***")
    .replace(/\b(AKIA[0-9A-Z]{16})\b/g, "***REDACTED***")
    .replace(/\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/g, "***REDACTED***")
    .replace(/\b(Bearer\s+)([A-Za-z0-9._~+/-]{16,}=*)/gi, "$1***REDACTED***")
    .replace(/\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/([^:\s"'`]+):([^@\s"'`]+)@/gi, "$1://$2:***REDACTED***@")
    .replace(
      /((?:api[_-]?key|client[_-]?secret|jwt[_-]?secret|access[_-]?token|refresh[_-]?token|private[_-]?key|secret[_-]?key|password|passwd|auth[_-]?token|db[_-]?pass(?:word)?)\s*[:=]\s*["'`])([^"'`\r\n]{4,})(["'`])/gi,
      "$1***REDACTED***$3"
    );
}

/**
 * Masks .env* values (preserving key names) and redacts inline credentials/tokens.
 */
function maskSecrets(content, relPath = "") {
  const text = String(content || "");
  if (isEnvFile(relPath)) {
    return text
      .split(/\r?\n/)
      .map((line) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) return line;
        const eqIdx = line.indexOf("=");
        if (eqIdx === -1) return line;
        const rawKey = line.slice(0, eqIdx).trim();
        const rawVal = line.slice(eqIdx + 1).trim();
        if (!rawVal) return `${rawKey}=`;
        return `${rawKey}=***REDACTED***`;
      })
      .join("\n");
  }
  return redactInlineSecrets(text);
}

/**
 * Redacts secrets from CLI/Docker/Git stdout & stderr (including KEY=value env dumps).
 */
function redactOutput(rawOutput) {
  let out = redactInlineSecrets(rawOutput);
  out = out.replace(
    /^(\s*["']?(?:[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|DSN|DATABASE_URL)[A-Z0-9_]*)["']?\s*[:=]\s*["']?)([^"'\r\n,]{4,})(["']?)/gim,
    (m, prefix, val, suffix) => {
      if (val.includes("***REDACTED***")) return m;
      return `${prefix}***REDACTED***${suffix}`;
    }
  );
  return out;
}

function hasNullByte(str) {
  return typeof str === "string" && (str.includes("\0") || str.includes("%00"));
}

function assertSafeRelativePath(relPath) {
  if (!relPath || typeof relPath !== "string" || hasNullByte(relPath)) {
    throw new ScannerError("invalid_path", 400, "Invalid or empty file path.");
  }
  const normalized = relPath.replace(/\\/g, "/").trim();
  if (
    !normalized ||
    normalized.startsWith("/") ||
    /^[a-zA-Z]:/.test(normalized) ||
    /(^|\/)\.\.(\/|$)/.test(normalized)
  ) {
    throw new ScannerError(
      "path_traversal_blocked",
      403,
      `Path traversal or outside-project path blocked: "${relPath}"`
    );
  }
  return normalized.replace(/^\.\//, "");
}

function assertSafeProjectRoot(rawProjectPath) {
  if (!rawProjectPath || typeof rawProjectPath !== "string" || hasNullByte(rawProjectPath)) {
    throw new ScannerError("invalid_project_path", 400, "Project path is required.");
  }
  const slashNormalized = rawProjectPath.replace(/\\/g, "/");
  if (/(^|\/)\.\.(\/|$)/.test(slashNormalized)) {
    throw new ScannerError(
      "path_traversal_blocked",
      403,
      "Relative parent traversal (..) is not allowed in projectPath."
    );
  }

  const resolved = path.resolve(rawProjectPath);
  if (!fs.existsSync(resolved)) {
    throw new ScannerError("project_not_found", 400, `Project directory does not exist: ${resolved}`);
  }

  const realRoot = fs.realpathSync(resolved);
  if (!fs.statSync(realRoot).isDirectory()) {
    throw new ScannerError("not_a_directory", 400, "Project path must be a directory.");
  }

  const lowerRoot = realRoot.toLowerCase();
  let lowerTmp = "";
  try {
    lowerTmp = fs.realpathSync(os.tmpdir()).toLowerCase();
  } catch {
    lowerTmp = path.resolve(os.tmpdir()).toLowerCase();
  }
  const isInsideOsTmpSubdir = Boolean(lowerTmp) && lowerRoot.startsWith(lowerTmp + path.sep);

  if (!isInsideOsTmpSubdir) {
    for (const prefix of FORBIDDEN_SYSTEM_PREFIXES_WIN) {
      if (lowerRoot === prefix || lowerRoot.startsWith(prefix + "\\")) {
        throw new ScannerError("forbidden_system_path", 403, "System directories cannot be scanned.");
      }
    }
    for (const prefix of FORBIDDEN_SYSTEM_PREFIXES_POSIX) {
      if (realRoot === prefix || realRoot.startsWith(prefix + "/")) {
        throw new ScannerError("forbidden_system_path", 403, "System directories cannot be scanned.");
      }
    }
  }
  if (path.dirname(realRoot) === realRoot) {
    throw new ScannerError("forbidden_root_path", 403, "Filesystem root cannot be scanned.");
  }

  return realRoot;
}

function resolveInsideProject(realRoot, relPath) {
  const cleanRel = assertSafeRelativePath(relPath);
  const candidate = path.resolve(realRoot, cleanRel);
  const relCheck = path.relative(realRoot, candidate);
  if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
    throw new ScannerError("path_traversal_blocked", 403, "Target path escapes project root.");
  }
  if (fs.existsSync(candidate)) {
    const realCandidate = fs.realpathSync(candidate);
    if (realCandidate !== realRoot && !realCandidate.startsWith(realRoot + path.sep)) {
      throw new ScannerError("path_traversal_blocked", 403, "Symlink escapes project root.");
    }
  }
  return candidate;
}

function isLikelyBinaryBuffer(buf) {
  const sampleLen = Math.min(buf.length, 512);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function shouldSkipFile(relPath) {
  const base = path.posix.basename(relPath);
  const lowerBase = base.toLowerCase();
  if (LOCK_FILENAMES.has(lowerBase)) return true;
  if (lowerBase.endsWith(".min.js") || lowerBase.endsWith(".min.css") || lowerBase.endsWith(".map")) {
    return true;
  }
  const ext = path.posix.extname(lowerBase);
  if (BINARY_EXTENSIONS.has(ext)) return true;
  return false;
}

function globToRegExp(glob) {
  let out = "";
  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i];
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        out += ".*";
        i += 1;
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return out;
}

// shortcut: parses root .gitignore only (nested .gitignore files ignored), upgrade if deep monorepos need per-dir overrides
function loadGitignoreMatcher(realRoot) {
  const ignorePath = path.join(realRoot, ".gitignore");
  if (!fs.existsSync(ignorePath)) return () => false;
  let raw = "";
  try {
    raw = fs.readFileSync(ignorePath, "utf8");
  } catch {
    return () => false;
  }

  const rules = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const negated = line.startsWith("!");
    let pat = negated ? line.slice(1).trim() : line;
    if (!pat) continue;
    const dirOnly = pat.endsWith("/");
    if (dirOnly) pat = pat.replace(/\/+$/, "");
    const rooted = pat.startsWith("/");
    if (rooted) pat = pat.replace(/^\/+/, "");
    const hasSlash = pat.includes("/");
    const body = globToRegExp(pat);

    let re;
    let dirFileRe = null;
    if (rooted || hasSlash) {
      re = new RegExp(`^${body}(?:/.*)?$`);
      if (dirOnly) dirFileRe = new RegExp(`^${body}/.*$`);
    } else {
      re = new RegExp(`(?:^|/)${body}(?:/.*)?$`);
      if (dirOnly) dirFileRe = new RegExp(`(?:^|/)${body}/.*$`);
    }
    rules.push({ negated, dirOnly, re, dirFileRe });
  }

  return function isIgnored(relPath, isDir) {
    let ignored = false;
    for (const rule of rules) {
      const matched = rule.dirOnly && !isDir ? rule.dirFileRe.test(relPath) : rule.re.test(relPath);
      if (matched) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  };
}

function scanProjectDirectory(rawProjectPath, options = {}) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const maxFiles = options.maxFiles || DEFAULT_MAX_FILES;
  const maxFileBytes = options.maxFileBytes || DEFAULT_MAX_FILE_BYTES;
  const maxTotalBytes = options.maxTotalBytes || DEFAULT_MAX_TOTAL_BYTES;
  // includeRaw is strictly for in-memory secret detection; never return rawContent to callers/LLM.
  const includeRaw = Boolean(options.includeRaw);
  const respectGitignore = options.respectGitignore !== false;
  const isGitignored = respectGitignore ? loadGitignoreMatcher(realRoot) : () => false;

  const files = [];
  let totalBytes = 0;
  let skippedCount = 0;

  function walk(currentDir) {
    if (files.length >= maxFiles || totalBytes >= maxTotalBytes) return;
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (files.length >= maxFiles || totalBytes >= maxTotalBytes) break;
      if (entry.name === "." || entry.name === "..") continue;

      const fullPath = path.join(currentDir, entry.name);
      let realEntry;
      try {
        realEntry = fs.realpathSync(fullPath);
      } catch {
        skippedCount += 1;
        continue;
      }
      if (realEntry !== realRoot && !realEntry.startsWith(realRoot + path.sep)) {
        skippedCount += 1;
        continue;
      }

      const relPath = path.relative(realRoot, fullPath).replace(/\\/g, "/");

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name) || isGitignored(relPath, true)) continue;
        walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      // Keep .env* & template files visible (always masked) so env-parity and SEC-002 checks work even when .env is gitignored.
      const keepForEnvCheck = isEnvFile(relPath) || isAnyEnvTemplate(relPath);
      if (!keepForEnvCheck && isGitignored(relPath, false)) {
        skippedCount += 1;
        continue;
      }
      if (shouldSkipFile(relPath)) {
        skippedCount += 1;
        continue;
      }

      let stat;
      try {
        stat = fs.statSync(realEntry);
      } catch {
        skippedCount += 1;
        continue;
      }

      if (stat.size > maxFileBytes || totalBytes + stat.size > maxTotalBytes) {
        skippedCount += 1;
        continue;
      }

      let buf;
      try {
        buf = fs.readFileSync(realEntry);
      } catch {
        skippedCount += 1;
        continue;
      }

      if (isLikelyBinaryBuffer(buf)) {
        skippedCount += 1;
        continue;
      }

      const rawText = buf.toString("utf8");
      const maskedText = maskSecrets(rawText, relPath);
      const lineCount = maskedText ? maskedText.split(/\r?\n/).length : 0;

      const record = {
        path: relPath,
        content: maskedText,
        size: Buffer.byteLength(maskedText, "utf8"),
        lineCount,
        sha256: sha256(maskedText),
        isEnv: isEnvFile(relPath),
        isEnvTemplate: isAnyEnvTemplate(relPath),
      };
      if (includeRaw) {
        record._raw = rawText;
      }
      files.push(record);
      totalBytes += stat.size;
    }
  }

  walk(realRoot);

  return {
    rootPath: realRoot,
    projectName: path.basename(realRoot),
    fileCount: files.length,
    skippedCount,
    totalBytes,
    files,
  };
}

function listProjectFiles(rawProjectPath, { dirPath = "", includeEnv = false } = {}) {
  const scan = scanProjectDirectory(rawProjectPath);
  const prefix = dirPath ? assertSafeRelativePath(dirPath).replace(/\/+$/, "") + "/" : "";
  const matched = scan.files
    .filter((f) => (includeEnv || !f.isEnv) && (!prefix || f.path.startsWith(prefix)))
    .map((f) => ({ path: f.path, lineCount: f.lineCount, size: f.size }));

  return {
    rootPath: scan.rootPath,
    projectName: scan.projectName,
    totalFiles: matched.length,
    files: matched,
  };
}

function readMaskedFileSlice(rawProjectPath, relPath, { startLine = 1, endLine } = {}) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const safeRel = assertSafeRelativePath(relPath);
  const fullPath = resolveInsideProject(realRoot, safeRel);
  if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    throw new ScannerError("file_not_found", 404, `File not found: ${safeRel}`);
  }
  const buf = fs.readFileSync(fullPath);
  if (isLikelyBinaryBuffer(buf)) {
    throw new ScannerError("binary_file", 400, `Cannot read binary file as text: ${safeRel}`);
  }
  const masked = maskSecrets(buf.toString("utf8"), safeRel);
  const lines = masked.split(/\r?\n/);
  const start = Math.max(1, Number(startLine) || 1);
  const end = Math.min(lines.length, Number(endLine) || start + 149);
  return {
    filePath: safeRel,
    totalLines: lines.length,
    startLine: start,
    endLine: Math.max(start, end),
    isEnv: isEnvFile(safeRel),
    content: lines.slice(start - 1, end).join("\n"),
  };
}

function searchMaskedCode(rawProjectPath, query, { filePath = "", maxResults = 20 } = {}) {
  const q = String(query || "").trim();
  if (!q) throw new ScannerError("missing_query", 400, "`query` is required.");
  const scan = scanProjectDirectory(rawProjectPath);
  let files = scan.files.filter((f) => !f.isEnv);
  if (filePath) {
    const safeFilter = assertSafeRelativePath(filePath).replace(/\/+$/, "");
    resolveInsideProject(scan.rootPath, safeFilter);
    files = files.filter((f) => f.path === safeFilter || f.path.startsWith(safeFilter + "/"));
  }

  const terms = q
    .toLowerCase()
    .replace(/[^\p{L}\p{N}_./-]+/gu, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 2);
  const exactLower = q.toLowerCase();
  const slices = [];

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const lower = lines[i].toLowerCase();
      const hit = lower.includes(exactLower) || (terms.length > 0 && terms.every((t) => lower.includes(t)));
      if (!hit) continue;
      const startLine = Math.max(1, i - 2);
      const endLine = Math.min(lines.length, i + 10);
      slices.push({
        filePath: file.path,
        matchLine: i + 1,
        startLine,
        endLine,
        code: lines.slice(startLine - 1, endLine).join("\n"),
      });
      i = endLine;
      if (slices.length >= maxResults) return { query: q, slices };
    }
  }
  return { query: q, slices };
}

module.exports = {
  IGNORED_DIRS,
  ScannerError,
  sha256,
  isEnvFile,
  isAnyEnvTemplate,
  maskSecrets,
  redactOutput,
  assertSafeRelativePath,
  assertSafeProjectRoot,
  resolveInsideProject,
  scanProjectDirectory,
  listProjectFiles,
  readMaskedFileSlice,
  searchMaskedCode,
};
