"use strict";

const fs = require("node:fs");
const path = require("node:path");
const BRAND = require("../brand");
const { assertSafeProjectRoot } = require("./scanner");

// Commands that can destroy host data, wipe git history, or execute piped remote scripts.
const HARD_DENY_PATTERNS = [
  /\brm\s+-[a-z]*r[a-z]*f\b/i,
  /\brm\s+-[a-z]*f[a-z]*r\b/i,
  /\bdel\s+\/[fqs]/i,
  /\brd\s+\/s/i,
  /\bremove-item\b.*-recurse.*-force/i,
  /\bformat\s+[a-z]:/i,
  /\bmkfs\b/i,
  /\bdd\s+if=/i,
  /\b(shutdown|reboot|halt|poweroff)\b/i,
  /\bgit\s+push\b.*(--force|-f\b)/i,
  /\bgit\s+reset\s+--hard\b/i,
  /\bgit\s+clean\s+-[a-z]*f/i,
  /\bdocker\s+system\s+prune\b/i,
  /\bdocker\s+volume\s+(rm|prune)\b/i,
  /\b(curl|wget)\b.*\|\s*(sh|bash|zsh|pwsh|powershell)\b/i,
  /\bpowershell\b.*(-enc|-encodedcommand)\b/i,
  /\b(chmod|chown)\s+-R\s+777\b/i,
];

const DEFAULT_POLICY = {
  mode: "guarded", // "read-only" | "guarded" | "auto"
  allowMutateOps: true,
  allowSafePatch: true,
  allowedExtraCommands: [], // e.g. ["pytest", "go test ./..."]
  auditLog: false,
};

function loadPolicy(projectPath) {
  const realRoot = assertSafeProjectRoot(projectPath);
  const policyPath = path.join(realRoot, BRAND.POLICY_FILE);
  if (!fs.existsSync(policyPath)) {
    return { ...DEFAULT_POLICY, source: "default", policyPath };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(policyPath, "utf8"));
    const mode = ["read-only", "guarded", "auto"].includes(raw.mode) ? raw.mode : DEFAULT_POLICY.mode;
    return {
      mode,
      allowMutateOps: mode !== "read-only" && raw.allowMutateOps !== false,
      allowSafePatch: mode !== "read-only" && raw.allowSafePatch !== false,
      allowedExtraCommands: Array.isArray(raw.allowedExtraCommands)
        ? raw.allowedExtraCommands.map((s) => String(s).trim()).filter(Boolean)
        : [],
      auditLog: Boolean(raw.auditLog),
      source: BRAND.POLICY_FILE,
      policyPath,
    };
  } catch {
    return { ...DEFAULT_POLICY, source: "default-fallback", policyPath };
  }
}

function checkHardDeny(commandString) {
  const text = String(commandString || "");
  for (const re of HARD_DENY_PATTERNS) {
    if (re.test(text)) {
      return {
        denied: true,
        reason: `Blocked by hard-deny safety rule (${re.source}). Destructive or irreversible commands cannot run via ${BRAND.DISPLAY_NAME}.`,
      };
    }
  }
  return { denied: false };
}

function evaluateAction({ tier, commandString = "", policy, confirm = false, dryRun = false }) {
  const denyCheck = checkHardDeny(commandString);
  if (denyCheck.denied) {
    return { allowed: false, status: "denied", reason: denyCheck.reason };
  }

  if (tier === "read") {
    return { allowed: true, status: "allowed" };
  }

  if (policy.mode === "read-only" || (tier === "mutate" && !policy.allowMutateOps) || (tier === "patch" && !policy.allowSafePatch)) {
    return {
      allowed: false,
      status: "blocked_by_policy",
      reason: `Policy "${policy.mode}" blocks ${tier} actions. Update ${BRAND.POLICY_FILE} to enable guarded execution.`,
    };
  }

  if (dryRun || (policy.mode === "guarded" && !confirm)) {
    return {
      allowed: false,
      status: "plan_required",
      reason: "Guarded mode requires explicit confirmation (pass confirm=true / --yes) before modifying files or running ops.",
    };
  }

  return { allowed: true, status: "allowed" };
}

function appendAuditEntry(realRoot, policy, entry) {
  if (!policy || !policy.auditLog) return;
  try {
    const logPath = path.join(realRoot, BRAND.AUDIT_LOG_FILE);
    const line = JSON.stringify({ timestamp: new Date().toISOString(), ...entry }) + "\n";
    fs.appendFileSync(logPath, line, "utf8");
  } catch {
    /* audit log failure must not break tool execution */
  }
}

module.exports = {
  DEFAULT_POLICY,
  HARD_DENY_PATTERNS,
  loadPolicy,
  checkHardDeny,
  evaluateAction,
  appendAuditEntry,
};
