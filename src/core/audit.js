"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const BRAND = require("../brand");
const { scanProjectDirectory, maskSecrets, assertSafeProjectRoot } = require("./scanner");
const { probeBinary } = require("./inspect");

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const SECRET_RULES = [
  { id: "SEC-001", label: "Google API key", re: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { id: "SEC-001", label: "OpenAI / Stripe-style secret key", re: /\bsk-(?:proj-|live-|test-)?[0-9A-Za-z_-]{20,}\b/ },
  { id: "SEC-001", label: "GitHub personal access token", re: /\b(?:gh[pousr]_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,})\b/ },
  { id: "SEC-001", label: "AWS access key ID", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "SEC-001", label: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/ },
  { id: "SEC-001", label: "Private key block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  {
    id: "SEC-001",
    label: "Database URL with embedded password",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"'`]+:[^@\s"'`]{4,}@(?!localhost\b|127\.0\.0\.1\b)/i,
  },
  {
    id: "SEC-001",
    label: "Hardcoded credential assignment",
    re: /\b(?:api[_-]?key|client[_-]?secret|jwt[_-]?secret|private[_-]?key|secret[_-]?key|db[_-]?pass(?:word)?|auth[_-]?token)\s*[:=]\s*["'`](?!\*\*\*REDACTED\*\*\*|changeme|example|placeholder|your[_-]|test|dummy|<)([^"'`\r\n]{8,})["'`]/i,
  },
];

function pushFinding(list, item) {
  list.push({
    id: item.id,
    severity: item.severity || "medium",
    category: item.category || "security",
    tool: item.tool || BRAND.NAME,
    file: item.file || "",
    line: item.line || 1,
    message: item.message,
    fix: item.fix || "",
  });
}

function isLikelyTestOrExampleFile(relPath) {
  return (
    /(^|\/)(test|tests|__tests__|fixtures|examples?|mocks?)\//i.test(relPath) ||
    /(^|\/)test_[^/]+\.[jt]sx?$/i.test(relPath) ||
    /(^|\/)[^/]+_test\.[jt]sx?$/i.test(relPath) ||
    /\.(test|spec)\.[jt]sx?$/i.test(relPath)
  );
}

function runBuiltInAudit(scan) {
  const findings = [];
  const fileMap = new Map(scan.files.map((f) => [f.path, f]));

  // SEC-002 & SEC-003: .env hygiene (supports both root and monorepo subfolders like backend/.env)
  const envFiles = scan.files.filter((f) => f.isEnv);
  if (envFiles.length > 0) {
    const gitignore = fileMap.get(".gitignore");
    const gitignoreText = gitignore ? gitignore.content : "";
    const ignoresGlobalEnv = /^\s*\.env(\b|\*)/m.test(gitignoreText);
    const unignoredEnv = envFiles.find((f) => {
      if (ignoresGlobalEnv) return false;
      const escaped = f.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      return !new RegExp(`^\\s*\\/?${escaped}\\s*$`, "m").test(gitignoreText);
    });
    if (unignoredEnv) {
      pushFinding(findings, {
        id: "SEC-002",
        severity: "high",
        category: "secrets",
        file: ".gitignore",
        line: 1,
        message: `\`${unignoredEnv.path}\` exists in project but \`.gitignore\` does not ignore \`.env\` files.`,
        fix: "Add `.env` and `.env.*` (with `!.env.example`) to `.gitignore`.",
      });
    }

    const hasTemplate = scan.files.some((f) => f.isEnvTemplate);
    if (!hasTemplate) {
      pushFinding(findings, {
        id: "SEC-003",
        severity: "low",
        category: "devops",
        file: envFiles[0].path,
        line: 1,
        message: `\`${envFiles[0].path}\` exists without a \`.env.example\` template for reproducible setups.`,
        fix: "Create `.env.example` containing only key names (no secret values).",
      });
    }
  }

  for (const file of scan.files) {
    const rel = file.path;
    const base = path.posix.basename(rel).toLowerCase();
    const rawLines = String(file._raw ?? file.content).split(/\r?\n/);

    // SEC-001: Hardcoded secrets in non-.env, non-template files
    if (!file.isEnv && !file.isEnvTemplate && !isLikelyTestOrExampleFile(rel)) {
      for (let i = 0; i < rawLines.length; i += 1) {
        const line = rawLines[i];
        if (line.includes("orch-ignore") || line.includes("nosec")) continue;
        for (const rule of SECRET_RULES) {
          if (rule.re.test(line)) {
            pushFinding(findings, {
              id: rule.id,
              severity: "critical",
              category: "secrets",
              file: rel,
              line: i + 1,
              message: `Possible ${rule.label} hardcoded in source (${maskSecrets(line.trim(), rel).slice(0, 90)}).`,
              fix: "Move this credential to `.env` / secret manager and rotate the exposed key immediately.",
            });
            break;
          }
        }
      }
    }

    // OPS-001 / OPS-002 / OPS-003: Dockerfile checks
    if (base === "dockerfile" || base.startsWith("dockerfile.") || base.endsWith(".dockerfile")) {
      const hasUser = rawLines.some((l) => /^\s*USER\s+(?!root\b|0\b)\S+/i.test(l));
      if (!hasUser) {
        pushFinding(findings, {
          id: "OPS-001",
          severity: "high",
          category: "container",
          file: rel,
          line: 1,
          message: "Dockerfile runs container as root (no non-root `USER` instruction found).",
          fix: "Add a non-root user (e.g., `USER node` or `adduser -D app && USER app`) before `CMD`/`ENTRYPOINT`.",
        });
      }
      rawLines.forEach((line, idx) => {
        if (/^\s*FROM\s+\S+:latest(\s|$)/i.test(line)) {
          pushFinding(findings, {
            id: "OPS-002",
            severity: "medium",
            category: "container",
            file: rel,
            line: idx + 1,
            message: "Dockerfile uses mutable `:latest` base image tag.",
            fix: "Pin an explicit version tag (e.g. `node:22-alpine`) for reproducible, safer builds.",
          });
        }
        if (/^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[=\s]\s*\S+/i.test(line)) {
          pushFinding(findings, {
            id: "OPS-003",
            severity: "high",
            category: "container",
            file: rel,
            line: idx + 1,
            message: "Dockerfile bakes a secret-like value into `ENV`/`ARG` (visible in image layers).",
            fix: "Inject secrets at runtime via `env_file` or Docker secrets instead of baking them into the image.",
          });
        }
      });
    }

    // OPS-004 / OPS-005: docker-compose checks
    if (/^(docker-)?compose(\.[a-z0-9_-]+)?\.ya?ml$/i.test(base)) {
      rawLines.forEach((line, idx) => {
        if (/^\s*privileged\s*:\s*true\b/i.test(line)) {
          pushFinding(findings, {
            id: "OPS-004",
            severity: "high",
            category: "container",
            file: rel,
            line: idx + 1,
            message: "Compose service runs with `privileged: true` (full host escalation risk).",
            fix: "Remove `privileged: true` and grant only specific Linux capabilities via `cap_add` if needed.",
          });
        }
        if (/\/var\/run\/docker\.sock/.test(line)) {
          pushFinding(findings, {
            id: "OPS-004",
            severity: "high",
            category: "container",
            file: rel,
            line: idx + 1,
            message: "Compose service mounts host Docker socket (`/var/run/docker.sock`).",
            fix: "Avoid mounting the Docker socket into app containers; use a restricted proxy if strictly required.",
          });
        }
        if (/^\s*-\s*["']?(?:0\.0\.0\.0:)?(5432|3306|27017|6379):\1["']?\s*$/.test(line)) {
          pushFinding(findings, {
            id: "OPS-005",
            severity: "medium",
            category: "container",
            file: rel,
            line: idx + 1,
            message: "Database/cache port is exposed on all host interfaces (`0.0.0.0`).",
            fix: "Bind local dev databases to loopback only (e.g. `127.0.0.1:5432:5432`).",
          });
        }
      });
    }

    // CI-001: GitHub Actions checks
    if (/^\.github\/workflows\/.+\.ya?ml$/i.test(rel)) {
      rawLines.forEach((line, idx) => {
        if (/^\s*permissions\s*:\s*write-all\b/i.test(line)) {
          pushFinding(findings, {
            id: "CI-001",
            severity: "high",
            category: "ci",
            file: rel,
            line: idx + 1,
            message: "GitHub Actions workflow grants overly broad `permissions: write-all`.",
            fix: "Restrict token scope to least privilege (e.g. `permissions: { contents: read }`).",
          });
        }
        if (/^\s*pull_request_target\s*:/i.test(line)) {
          pushFinding(findings, {
            id: "CI-001",
            severity: "high",
            category: "ci",
            file: rel,
            line: idx + 1,
            message: "Workflow uses `pull_request_target` (can execute untrusted PR code with write secrets).",
            fix: "Use `pull_request` unless fork-write access is strictly audited and never checkout PR head code.",
          });
        }
      });
    }

    // APP-001 / APP-002 / APP-003: High-signal AppSec checks for JS/TS/Py
    if (/\.(js|mjs|cjs|ts|tsx|py)$/i.test(rel) && !isLikelyTestOrExampleFile(rel)) {
      const text = file.content;
      const lines = text.split(/\r?\n/);
      lines.forEach((line, idx) => {
        if (line.includes("orch-ignore") || line.includes("nosec")) return;

        if (/rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']/.test(line)) { // orch-ignore
          pushFinding(findings, {
            id: "APP-001",
            severity: "high",
            category: "appsec",
            file: rel,
            line: idx + 1,
            message: "TLS certificate verification is disabled (`rejectUnauthorized: false`).", // orch-ignore
            fix: "Enable TLS verification in production and configure trusted CA certificates instead.",
          });
        }

        if (/Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']/i.test(line)) { // orch-ignore
          pushFinding(findings, {
            id: "APP-002",
            severity: "medium",
            category: "appsec",
            file: rel,
            line: idx + 1,
            message: "Wildcard CORS header (`Access-Control-Allow-Origin: *`) allows any origin.", // orch-ignore
            fix: "Restrict CORS to an explicit allowlist of trusted frontend origins.",
          });
        }

        if (/\b(?:eval|new\s+Function)\s*\(/.test(line) || /\bexec\s*\(\s*`[^`]*\$\{/.test(line)) { // orch-ignore
          pushFinding(findings, {
            id: "APP-003",
            severity: "high",
            category: "appsec",
            file: rel,
            line: idx + 1,
            message: "Dynamic code/shell execution (`eval` / `new Function` / interpolated `exec`) detected.",
            fix: "Replace `eval`/`exec` with safe parsers or `execFile(cmd, argsArray)` without shell interpolation.",
          });
        }
      });
    }
  }

  return findings;
}

function runNpmAuditAdapter(realRoot) {
  if (!fs.existsSync(path.join(realRoot, "package-lock.json"))) {
    return { ran: false, reason: "no package-lock.json", findings: [] };
  }
  const probe = probeBinary("npm", ["-v"]);
  if (!probe.available) return { ran: false, reason: "npm not installed", findings: [] };

  let rawJson = "";
  const cmd = process.platform === "win32" ? "npm.cmd" : "npm";
  try {
    rawJson = execFileSync(cmd, ["audit", "--json"], {
      cwd: realRoot,
      encoding: "utf8",
      timeout: 20000,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      shell: process.platform === "win32",
    });
  } catch (err) {
    // npm audit exits with status 1 when vulnerabilities are found; stdout still holds JSON.
    rawJson = String(err.stdout || "");
  }

  if (!rawJson.trim()) return { ran: true, findings: [] };
  try {
    const parsed = JSON.parse(rawJson);
    const vulns = parsed.vulnerabilities || {};
    const findings = [];
    for (const [pkgName, info] of Object.entries(vulns)) {
      const sev = ["critical", "high", "medium", "low"].includes(info.severity) ? info.severity : "medium";
      pushFinding(findings, {
        id: `SCA-NPM-${pkgName}`,
        severity: sev,
        category: "dependencies",
        tool: "npm-audit",
        file: "package-lock.json",
        line: 1,
        message: `Vulnerable dependency "${pkgName}" (${sev}${info.range ? `, range ${info.range}` : ""}).`,
        fix: info.fixAvailable ? "Run `npm audit fix` (or upgrade the affected package)." : "Review advisory and upgrade or replace package.",
      });
    }
    return { ran: true, findings };
  } catch {
    return { ran: false, reason: "unparseable npm audit output", findings: [] };
  }
}

function runTrivyAdapter(realRoot) {
  if (!probeBinary("trivy", ["--version"]).available) {
    return { ran: false, reason: "trivy not installed", findings: [] };
  }
  try {
    const out = execFileSync("trivy", ["fs", "--format", "json", "--quiet", realRoot], {
      cwd: realRoot,
      encoding: "utf8",
      timeout: 45000,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const parsed = JSON.parse(out || "{}");
    const findings = [];
    for (const result of parsed.Results || []) {
      for (const v of result.Vulnerabilities || []) {
        pushFinding(findings, {
          id: v.VulnerabilityID || "TRIVY-VULN",
          severity: String(v.Severity || "medium").toLowerCase(),
          category: "dependencies",
          tool: "trivy",
          file: result.Target || "",
          line: 1,
          message: `${v.PkgName}@${v.InstalledVersion}: ${v.Title || v.VulnerabilityID}`,
          fix: v.FixedVersion ? `Upgrade ${v.PkgName} to ${v.FixedVersion}.` : "Check upstream advisory.",
        });
      }
      for (const m of result.Misconfigurations || []) {
        if (m.Status !== "FAIL") continue;
        pushFinding(findings, {
          id: m.ID || "TRIVY-MISCONFIG",
          severity: String(m.Severity || "medium").toLowerCase(),
          category: "container",
          tool: "trivy",
          file: result.Target || "",
          line: m.CauseMetadata?.StartLine || 1,
          message: m.Title || m.Message || "Misconfiguration detected",
          fix: m.Resolution || "",
        });
      }
    }
    return { ran: true, findings };
  } catch {
    return { ran: false, reason: "trivy execution failed", findings: [] };
  }
}

function runSemgrepAdapter(realRoot) {
  if (!probeBinary("semgrep", ["--version"]).available) {
    return { ran: false, reason: "semgrep not installed", findings: [] };
  }
  try {
    const out = execFileSync("semgrep", ["--json", "--quiet", "--config", "auto", realRoot], {
      cwd: realRoot,
      encoding: "utf8",
      timeout: 60000,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const parsed = JSON.parse(out || "{}");
    const sevMap = { ERROR: "high", WARNING: "medium", INFO: "low" };
    const findings = (parsed.results || []).map((r) => ({
      id: r.check_id || "SEMGREP",
      severity: sevMap[r.extra?.severity] || "medium",
      category: "sast",
      tool: "semgrep",
      file: path.relative(realRoot, r.path || "").replace(/\\/g, "/"),
      line: r.start?.line || 1,
      message: r.extra?.message || "SAST issue detected",
      fix: r.extra?.fix || "Review Semgrep finding and refactor safely.",
    }));
    return { ran: true, findings };
  } catch {
    return { ran: false, reason: "semgrep execution failed", findings: [] };
  }
}

function auditProject(rawProjectPath, { includeExternal = true, maxFindings = 100 } = {}) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const scan = scanProjectDirectory(realRoot, { includeRaw: true });

  const builtInFindings = runBuiltInAudit(scan);
  // Drop raw buffers immediately after in-memory secret detection
  for (const f of scan.files) delete f._raw;

  const scannersRun = ["built-in"];
  const scannersSkipped = [];
  let allFindings = [...builtInFindings];

  if (includeExternal) {
    const adapters = [
      ["npm-audit", runNpmAuditAdapter],
      ["trivy", runTrivyAdapter],
      ["semgrep", runSemgrepAdapter],
    ];
    for (const [name, fn] of adapters) {
      const res = fn(realRoot);
      if (res.ran) {
        scannersRun.push(name);
        allFindings = allFindings.concat(res.findings);
      } else {
        scannersSkipped.push({ tool: name, reason: res.reason });
      }
    }
  }

  allFindings.sort((a, b) => {
    const sa = SEVERITY_ORDER[a.severity] ?? 9;
    const sb = SEVERITY_ORDER[b.severity] ?? 9;
    if (sa !== sb) return sa - sb;
    return String(a.file).localeCompare(String(b.file)) || (a.line - b.line);
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of allFindings) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }

  return {
    projectName: scan.projectName,
    rootPath: realRoot,
    filesScanned: scan.fileCount,
    scannersRun,
    scannersSkipped,
    totalFindings: allFindings.length,
    counts,
    passed: counts.critical === 0 && counts.high === 0,
    findings: allFindings.slice(0, maxFindings),
  };
}

function toSarif(report) {
  const levelMap = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: BRAND.NAME,
            version: BRAND.VERSION,
          },
        },
        results: (report.findings || []).map((f) => ({
          ruleId: f.id,
          level: levelMap[f.severity] || "warning",
          message: { text: `${f.message}${f.fix ? ` Fix: ${f.fix}` : ""}` },
          locations: f.file
            ? [
                {
                  physicalLocation: {
                    artifactLocation: { uri: f.file },
                    region: { startLine: f.line || 1 },
                  },
                },
              ]
            : [],
        })),
      },
    ],
  };
}

module.exports = {
  auditProject,
  toSarif,
};
