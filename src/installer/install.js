"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const BRAND = require("../brand");
const { assertSafeProjectRoot } = require("../core/scanner");

const CLI_ENTRY = path.resolve(__dirname, "..", "..", "bin", "cli.js").replace(/\\/g, "/");

function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return {};
    const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function writeFileClean(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function buildServerEntry({ projectRoot, useNpx }) {
  const entry = useNpx
    ? { command: "npx", args: ["-y", BRAND.NAME, "mcp"] }
    : { command: "node", args: [CLI_ENTRY, "mcp"] };

  if (projectRoot) {
    entry.env = { [BRAND.ENV_ROOT_VAR]: projectRoot.replace(/\\/g, "/") };
  }
  return entry;
}

function upsertMcpJson(filePath, serverEntry) {
  const doc = readJsonSafe(filePath);
  if (!doc.mcpServers || typeof doc.mcpServers !== "object") {
    doc.mcpServers = {};
  }
  doc.mcpServers[BRAND.NAME] = serverEntry;
  writeFileClean(filePath, JSON.stringify(doc, null, 2) + "\n");
}

function upsertCodexToml(tomlPath, serverEntry) {
  const existing = fs.existsSync(tomlPath) ? fs.readFileSync(tomlPath, "utf8") : "";
  const sectionPattern = new RegExp(`\\[mcp_servers\\.${BRAND.SERVER_KEY}\\][\\s\\S]*?(?=\\n\\[|$)`, "g");
  const cleaned = existing.replace(sectionPattern, "").trim();

  const argsToml = serverEntry.args.map((a) => `"${a}"`).join(", ");
  const lines = [
    `[mcp_servers.${BRAND.SERVER_KEY}]`,
    `command = "${serverEntry.command}"`,
    `args = [${argsToml}]`,
  ];
  if (serverEntry.env && serverEntry.env[BRAND.ENV_ROOT_VAR]) {
    lines.push(`env = { ${BRAND.ENV_ROOT_VAR} = "${serverEntry.env[BRAND.ENV_ROOT_VAR]}" }`);
  }
  const next = (cleaned ? `${cleaned}\n\n` : "") + lines.join("\n") + "\n";
  writeFileClean(tomlPath, next);
}

function buildSkillMarkdown() {
  return [
    "---",
    `name: ${BRAND.NAME}`,
    `description: ${BRAND.DESCRIPTION}`,
    "---",
    "",
    `# ${BRAND.DISPLAY_NAME} Skill`,
    "",
    `Use the \`${BRAND.NAME}\` MCP server for local DevOps diagnostics, DevSecOps security audits, secret-safe code reading, and guarded fixes:`,
    "- `inspect_project`: Discover stack, Docker/Compose/CI files, scripts, and installed scanners.",
    "- `audit_security`: Run built-in security standards (`SEC`, `OPS`, `CI`, `APP`) plus installed `npm audit`, `trivy`, `semgrep`.",
    "- `check_env_parity`: Compare `.env` keys against `.env.example` without reading secret values.",
    "- `read_file` / `search_code` / `list_files`: Secret-masked code inspection.",
    "- `ops_inspect`: Secret-redacted read-only Git/Docker/Compose diagnostics.",
    "- `ops_run` & `apply_fix`: Plan-first execution and safe patching (`confirm=true` only after user approval).",
    "",
    "## Default Workflow",
    "1. Run `inspect_project`, `check_env_parity`, `audit_security`, and `ops_inspect` (`git_status`) to gather facts without leaking secrets.",
    "2. Report findings concisely with file paths and line numbers.",
    "3. For fixes, preview with `apply_fix` or `ops_run` (`confirm=false`), wait for explicit user approval, apply, and re-verify.",
    "",
  ].join("\n");
}

function buildRulesMarkdown() {
  return [
    `# ${BRAND.DISPLAY_NAME} Agent Rules`,
    "",
    "1. **Zero Secret Leakage:** Always use `read_file`, `search_code`, `audit_security`, `check_env_parity`, and `ops_inspect` so `.env` values and inline credentials remain redacted.",
    "2. **Plan -> Confirm -> Verify:** For `ops_run` and `apply_fix`, preview changes first (`confirm=false`), get user confirmation, apply, and re-run `audit_security` or tests to verify.",
    "3. **Host-LLM Native:** Never ask for extra LLM API keys; use your own reasoning on top of the structured MCP outputs.",
    "",
  ].join("\n");
}

function installAgentConfigs({
  targetDir = process.cwd(),
  agents = ["claude", "codex", "cursor", "antigravity"],
  globalInstall = false,
  useNpx = false,
} = {}) {
  const selected = new Set(
    (Array.isArray(agents) ? agents : String(agents).split(","))
      .map((a) => String(a).trim().toLowerCase())
      .filter(Boolean)
  );

  const skillMd = buildSkillMarkdown();
  const rulesMd = buildRulesMarkdown();
  const writtenFiles = [];

  if (globalInstall) {
    const home = os.homedir();
    const serverEntry = buildServerEntry({ projectRoot: null, useNpx });
    if (selected.has("antigravity")) {
      const p = path.join(home, ".gemini", "config", "mcp_config.json");
      upsertMcpJson(p, serverEntry);
      const s = path.join(home, ".gemini", "config", "skills", BRAND.NAME, "SKILL.md");
      writeFileClean(s, skillMd);
      writtenFiles.push(p, s);
    }
    if (selected.has("codex")) {
      const p = path.join(home, ".codex", "config.toml");
      upsertCodexToml(p, serverEntry);
      writtenFiles.push(p);
    }
    if (selected.has("cursor")) {
      const p = path.join(home, ".cursor", "mcp.json");
      upsertMcpJson(p, serverEntry);
      writtenFiles.push(p);
    }
    if (selected.has("claude")) {
      const p = path.join(home, ".claude", "skills", BRAND.NAME, "SKILL.md");
      writeFileClean(p, skillMd);
      writtenFiles.push(p);
    }
    return { ok: true, mode: "global", useNpx, writtenFiles };
  }

  const realTarget = assertSafeProjectRoot(targetDir);
  const serverEntry = buildServerEntry({ projectRoot: realTarget, useNpx });

  if (selected.has("claude")) {
    const cMcp = path.join(realTarget, ".mcp.json");
    const cSkill = path.join(realTarget, ".claude", "skills", BRAND.NAME, "SKILL.md");
    const cRule = path.join(realTarget, ".claude", "rules", `${BRAND.NAME}.md`);
    upsertMcpJson(cMcp, serverEntry);
    writeFileClean(cSkill, skillMd);
    writeFileClean(cRule, rulesMd);
    writtenFiles.push(cMcp, cSkill, cRule);
  }

  if (selected.has("codex")) {
    const xToml = path.join(realTarget, ".codex", "config.toml");
    const xSkill = path.join(realTarget, ".agents", "skills", BRAND.NAME, "SKILL.md");
    upsertCodexToml(xToml, serverEntry);
    writeFileClean(xSkill, skillMd);
    writtenFiles.push(xToml, xSkill);
  }

  if (selected.has("cursor")) {
    const cuMcp = path.join(realTarget, ".cursor", "mcp.json");
    const cuRule = path.join(realTarget, ".cursor", "rules", `${BRAND.NAME}.mdc`);
    upsertMcpJson(cuMcp, serverEntry);
    writeFileClean(cuRule, rulesMd);
    writtenFiles.push(cuMcp, cuRule);
  }

  if (selected.has("antigravity")) {
    const agyRoot = path.join(realTarget, ".agents", "plugins", BRAND.NAME);
    const pManifest = path.join(agyRoot, "plugin.json");
    const pMcp = path.join(agyRoot, "mcp_config.json");
    const pRules = path.join(agyRoot, "rules", "AGENTS.md");
    const pSkill = path.join(agyRoot, "skills", BRAND.NAME, "SKILL.md");
    writeFileClean(
      pManifest,
      JSON.stringify({ name: BRAND.NAME, version: BRAND.VERSION, description: BRAND.DESCRIPTION }, null, 2) + "\n"
    );
    upsertMcpJson(pMcp, serverEntry);
    writeFileClean(pRules, rulesMd);
    writeFileClean(pSkill, skillMd);
    writtenFiles.push(pManifest, pMcp, pRules, pSkill);
  }

  return {
    ok: true,
    mode: "project",
    targetDir: realTarget,
    useNpx,
    writtenFiles,
  };
}

module.exports = {
  installAgentConfigs,
};
