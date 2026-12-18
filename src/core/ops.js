"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const {
  ScannerError,
  assertSafeProjectRoot,
  assertSafeRelativePath,
  resolveInsideProject,
  isEnvFile,
  redactOutput,
  scanProjectDirectory,
} = require("./scanner");
const { loadPolicy, evaluateAction, appendAuditEntry } = require("./policy");

const SAFE_IDENT_RE = /^[a-zA-Z0-9_.:-]+$/;
const MAX_OUTPUT_CHARS = 16000;

function truncateOutput(text) {
  const s = String(text || "");
  if (s.length <= MAX_OUTPUT_CHARS) return s;
  return `${s.slice(0, MAX_OUTPUT_CHARS)}\n... [truncated ${s.length - MAX_OUTPUT_CHARS} chars]`;
}

function execSafe(bin, args, cwd, timeout = 30000) {
  const isWinNpm = process.platform === "win32" && (bin === "npm" || bin === "npx");
  const cmd = isWinNpm ? `${bin}.cmd` : bin;
  try {
    const stdout = execFileSync(cmd, args, {
      cwd,
      encoding: "utf8",
      timeout,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      shell: isWinNpm,
    });
    return {
      ok: true,
      exitCode: 0,
      stdout: truncateOutput(redactOutput(stdout)),
      stderr: "",
    };
  } catch (err) {
    return {
      ok: false,
      exitCode: typeof err.status === "number" ? err.status : 1,
      stdout: truncateOutput(redactOutput(err.stdout || "")),
      stderr: truncateOutput(redactOutput(err.stderr || err.message || "")),
    };
  }
}

function parseEnvKeys(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, "utf8");
  const keys = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    if (key) keys.push(key);
  }
  return Array.from(new Set(keys));
}

/**
 * Compares .env keys against .env.example keys (root + monorepo subfolders) without ever exposing values.
 */
function checkEnvParity(rawProjectPath) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const scan = scanProjectDirectory(realRoot);
  const dirs = new Set();

  for (const f of scan.files) {
    if (f.isEnv || f.isEnvTemplate) {
      const dir = path.posix.dirname(f.path);
      dirs.add(dir === "." ? "" : dir);
    }
  }
  if (dirs.size === 0) dirs.add("");

  const exampleCandidates = [".env.example", ".env.sample", ".env.template"];
  const locations = Array.from(dirs)
    .sort()
    .map((dir) => {
      const absDir = dir ? path.join(realRoot, dir) : realRoot;
      const envPath = path.join(absDir, ".env");
      const foundExample = exampleCandidates.find((c) => fs.existsSync(path.join(absDir, c))) || null;

      const hasEnv = fs.existsSync(envPath);
      const envKeys = hasEnv ? parseEnvKeys(envPath) : [];
      const exampleKeys = foundExample ? parseEnvKeys(path.join(absDir, foundExample)) : [];

      const envSet = new Set(envKeys);
      const exSet = new Set(exampleKeys);

      return {
        dir: dir || ".",
        envFile: hasEnv ? (dir ? `${dir}/.env` : ".env") : null,
        templateFile: foundExample ? (dir ? `${dir}/${foundExample}` : foundExample) : null,
        hasEnv,
        envKeyCount: envKeys.length,
        templateKeyCount: exampleKeys.length,
        missingInEnv: exampleKeys.filter((k) => !envSet.has(k)),
        undocumentedInTemplate: envKeys.filter((k) => !exSet.has(k)),
        inSync: hasEnv && Boolean(foundExample) && exampleKeys.every((k) => envSet.has(k)),
      };
    });

  // Keep flat top-level summary fields for single-env repos while exposing all monorepo locations.
  const primary = locations.find((l) => l.dir === ".") || locations[0];
  return {
    rootPath: realRoot,
    hasEnv: primary.hasEnv,
    envFile: primary.envFile,
    templateFile: primary.templateFile,
    envKeyCount: primary.envKeyCount,
    templateKeyCount: primary.templateKeyCount,
    missingInEnv: primary.missingInEnv,
    undocumentedInTemplate: primary.undocumentedInTemplate,
    inSync: locations.every((l) => l.inSync),
    locations,
  };
}

/**
 * Read-only local DevOps diagnostics (Git, Docker, Compose) with mandatory secret redaction.
 */
function runOpsInspect(rawProjectPath, { action, target = "", tail = 100 } = {}) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const safeTail = String(Math.max(1, Math.min(500, Number(tail) || 100)));

  let spec;
  switch (action) {
    case "git_status":
      spec = { bin: "git", args: ["status", "--short", "--branch"] };
      break;
    case "git_diff":
      spec = { bin: "git", args: ["diff", "--stat"] };
      break;
    case "git_log":
      spec = { bin: "git", args: ["log", "-n", "10", "--oneline"] };
      break;
    case "docker_ps":
      spec = { bin: "docker", args: ["ps", "-a", "--format", "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"] };
      break;
    case "docker_logs": {
      if (!target || !SAFE_IDENT_RE.test(target)) {
        throw new ScannerError("invalid_target", 400, "Valid container `target` name is required for docker_logs.");
      }
      spec = { bin: "docker", args: ["logs", "--tail", safeTail, target] };
      break;
    }
    case "docker_compose_ps":
      spec = { bin: "docker", args: ["compose", "ps"] };
      break;
    case "docker_compose_config":
      spec = { bin: "docker", args: ["compose", "config", "--quiet"] };
      break;
    case "docker_compose_logs": {
      const args = ["compose", "logs", "--tail", safeTail, "--no-color"];
      if (target) {
        if (!SAFE_IDENT_RE.test(target)) {
          throw new ScannerError("invalid_target", 400, "Invalid compose service name.");
        }
        args.push(target);
      }
      spec = { bin: "docker", args };
      break;
    }
    default:
      throw new ScannerError(
        "unknown_ops_action",
        400,
        `Unsupported ops_inspect action "${action}". Allowed: git_status, git_diff, git_log, docker_ps, docker_logs, docker_compose_ps, docker_compose_config, docker_compose_logs.`
      );
  }

  const res = execSafe(spec.bin, spec.args, realRoot, 15000);
  return {
    action,
    command: `${spec.bin} ${spec.args.join(" ")}`,
    redacted: true,
    ...res,
  };
}

function readPackageScripts(realRoot) {
  const pkgPath = path.join(realRoot, "package.json");
  if (!fs.existsSync(pkgPath)) return {};
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    return pkg && typeof pkg.scripts === "object" ? pkg.scripts : {};
  } catch {
    return {};
  }
}

/**
 * Guarded DevOps / DevSecOps execution (plan-first unless confirm=true and allowed by policy).
 */
function runOpsAction(rawProjectPath, { action, target = "", confirm = false, dryRun = false } = {}) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const policy = loadPolicy(realRoot);

  let spec;
  let risk = "medium";
  switch (action) {
    case "npm_test":
      spec = { bin: "npm", args: ["test"] };
      risk = "low";
      break;
    case "npm_build":
      spec = { bin: "npm", args: ["run", "build"] };
      risk = "low";
      break;
    case "npm_audit_fix":
      spec = { bin: "npm", args: ["audit", "fix"] };
      risk = "medium";
      break;
    case "run_script": {
      if (!target || !SAFE_IDENT_RE.test(target)) {
        throw new ScannerError("invalid_script", 400, "Valid `target` package.json script name is required.");
      }
      const scripts = readPackageScripts(realRoot);
      if (!Object.prototype.hasOwnProperty.call(scripts, target)) {
        throw new ScannerError("script_not_found", 404, `Script "${target}" not found in package.json.`);
      }
      spec = { bin: "npm", args: ["run", target], scriptBody: scripts[target] };
      risk = "medium";
      break;
    }
    case "docker_compose_up": {
      const args = ["compose", "up", "-d"];
      if (target) {
        if (!SAFE_IDENT_RE.test(target)) throw new ScannerError("invalid_target", 400, "Invalid service name.");
        args.push(target);
      }
      spec = { bin: "docker", args };
      risk = "medium";
      break;
    }
    case "docker_compose_restart": {
      const args = ["compose", "restart"];
      if (target) {
        if (!SAFE_IDENT_RE.test(target)) throw new ScannerError("invalid_target", 400, "Invalid service name.");
        args.push(target);
      }
      spec = { bin: "docker", args };
      risk = "medium";
      break;
    }
    case "docker_compose_down":
      spec = { bin: "docker", args: ["compose", "down"] };
      risk = "medium";
      break;
    default:
      throw new ScannerError(
        "unknown_ops_run",
        400,
        `Unsupported ops_run action "${action}". Allowed: npm_test, npm_build, npm_audit_fix, run_script, docker_compose_up, docker_compose_restart, docker_compose_down.`
      );
  }

  const commandString = `${spec.bin} ${spec.args.join(" ")}${spec.scriptBody ? ` (${spec.scriptBody})` : ""}`;
  const decision = evaluateAction({ tier: "mutate", commandString, policy, confirm, dryRun });

  if (!decision.allowed) {
    return {
      ok: false,
      status: decision.status,
      action,
      command: `${spec.bin} ${spec.args.join(" ")}`,
      risk,
      reason: decision.reason,
    };
  }

  const res = execSafe(spec.bin, spec.args, realRoot, 60000);
  appendAuditEntry(realRoot, policy, {
    type: "ops_run",
    action,
    command: `${spec.bin} ${spec.args.join(" ")}`,
    exitCode: res.exitCode,
  });

  return {
    status: res.ok ? "executed" : "failed",
    action,
    command: `${spec.bin} ${spec.args.join(" ")}`,
    redacted: true,
    ...res,
  };
}

/**
 * Safe in-project file fix/patch (plan-first unless confirm=true).
 * Never allows editing live .env* secret files or paths outside the project root.
 */
function applySafeFix(
  rawProjectPath,
  { filePath, mode = "replace", target = "", replacement = "", content = "", confirm = false, dryRun = false } = {}
) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const safeRel = assertSafeRelativePath(filePath);
  if (isEnvFile(safeRel)) {
    throw new ScannerError("env_write_blocked", 403, `Refusing to edit live secret file "${safeRel}". Edit .env manually or update .env.example instead.`);
  }
  const fullPath = resolveInsideProject(realRoot, safeRel);
  const policy = loadPolicy(realRoot);

  let nextContent;
  let beforeSummary = "";
  const exists = fs.existsSync(fullPath);

  if (mode === "create") {
    if (exists) {
      throw new ScannerError("file_exists", 409, `File "${safeRel}" already exists; use mode="replace" or "append".`);
    }
    nextContent = String(content);
    beforeSummary = "(new file)";
  } else if (mode === "append") {
    const prev = exists ? fs.readFileSync(fullPath, "utf8") : "";
    const addition = String(content || replacement);
    if (!addition) throw new ScannerError("empty_append", 400, "`content` is required for append mode.");
    const sep = prev && !prev.endsWith("\n") ? "\n" : "";
    nextContent = `${prev}${sep}${addition}${addition.endsWith("\n") ? "" : "\n"}`;
    beforeSummary = exists ? `${prev.split(/\r?\n/).length} lines` : "(new file)";
  } else if (mode === "replace") {
    if (!exists) throw new ScannerError("file_not_found", 404, `File "${safeRel}" does not exist.`);
    if (!target) throw new ScannerError("missing_target", 400, "`target` text is required for replace mode.");
    const prev = fs.readFileSync(fullPath, "utf8");
    const occurrences = prev.split(target).length - 1;
    if (occurrences === 0) {
      throw new ScannerError("target_not_found", 400, `Exact target snippet not found in "${safeRel}".`);
    }
    if (occurrences > 1) {
      throw new ScannerError("target_not_unique", 400, `Target snippet matched ${occurrences} times in "${safeRel}". Provide more surrounding lines.`);
    }
    nextContent = prev.replace(target, String(replacement));
    beforeSummary = `${prev.split(/\r?\n/).length} lines`;
  } else {
    throw new ScannerError("invalid_mode", 400, `Unsupported patch mode "${mode}". Use replace, append, or create.`);
  }

  const decision = evaluateAction({
    tier: "patch",
    commandString: `patch ${mode} ${safeRel}`,
    policy,
    confirm,
    dryRun,
  });

  if (!decision.allowed) {
    return {
      ok: false,
      status: decision.status,
      filePath: safeRel,
      mode,
      before: beforeSummary,
      afterLines: nextContent.split(/\r?\n/).length,
      preview: redactOutput(mode === "replace" ? `- ${target}\n+ ${replacement}` : nextContent.slice(0, 600)),
      reason: decision.reason,
    };
  }

  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, nextContent, "utf8");
  appendAuditEntry(realRoot, policy, { type: "apply_fix", filePath: safeRel, mode });

  return {
    ok: true,
    status: "applied",
    filePath: safeRel,
    mode,
    afterLines: nextContent.split(/\r?\n/).length,
  };
}

module.exports = {
  checkEnvParity,
  runOpsInspect,
  runOpsAction,
  applySafeFix,
};
