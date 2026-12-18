#!/usr/bin/env node
"use strict";

const BRAND = require("../src/brand");
const { detectLocalTools, inspectProject } = require("../src/core/inspect");
const { auditProject, toSarif } = require("../src/core/audit");
const { checkEnvParity, runOpsInspect, runOpsAction } = require("../src/core/ops");
const { listPlaybooks } = require("../src/core/playbooks");
const { installAgentConfigs } = require("../src/installer/install");
const { startMcpServer } = require("../src/mcp/server");

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("--")) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === "-h") {
      flags.help = true;
    } else if (token === "-v") {
      flags.version = true;
    } else if (token === "-y") {
      flags.yes = true;
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function printHelp() {
  console.log(`${BRAND.DISPLAY_NAME} v${BRAND.VERSION}
${BRAND.DESCRIPTION}

Usage:
  ${BRAND.BIN_NAME} <command> [options]

Commands:
  mcp                         Start stdio JSON-RPC 2.0 MCP server (Host-LLM mode)
  init                        Configure MCP + rules for Claude Code, Codex, Cursor, Antigravity
  doctor                      Check locally available DevOps & DevSecOps CLI tools
  inspect                     Discover project stack, scripts, Docker/CI/.env manifests
  audit                       Run built-in DevSecOps rules + installed scanner adapters
  env-check                   Check .env vs .env.example key parity (never exposes values)
  ops <action>                Run read-only diagnostics or guarded ops actions
  playbooks                   List built-in DevOps & DevSecOps workflow playbooks

Common options:
  --target <dir>              Project directory (default: current working directory)
  --json                      Output machine-readable JSON
  --sarif                     Output SARIF 2.1.0 (for audit command / GitHub Code Scanning)
  --fast                      Built-in audit rules only (skip external CLI scanners)
  --yes, -y                   Confirm guarded ops execution
  --dry-run                   Preview ops plan without executing
  --agents <list>             Comma-separated agents for init (claude,codex,cursor,antigravity)
  --global                    Install agent configs globally instead of inside project
  --npx                       Configure MCP entries to launch via \`npx -y ${BRAND.NAME} mcp\`
`);
}

function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  const cmd = positionals[0];

  if (flags.version) {
    console.log(`${BRAND.NAME} ${BRAND.VERSION}`);
    return;
  }
  if (!cmd || flags.help || cmd === "help") {
    printHelp();
    return;
  }

  const target = typeof flags.target === "string" ? flags.target : process.cwd();

  try {
    if (cmd === "mcp") {
      startMcpServer();
      return;
    }

    if (cmd === "doctor") {
      const tools = detectLocalTools();
      if (flags.json) {
        console.log(JSON.stringify(tools, null, 2));
        return;
      }
      console.log(`${BRAND.DISPLAY_NAME} Doctor:\n`);
      for (const [name, info] of Object.entries(tools)) {
        const mark = info.available ? "OK  " : "MISS";
        console.log(`  [${mark}] ${name.padEnd(10)} (${info.role}) ${info.version || "not found"}`);
      }
      return;
    }

    if (cmd === "inspect") {
      const report = inspectProject(target, { checkTools: !flags.fast });
      if (flags.json) {
        console.log(JSON.stringify(report, null, 2));
        return;
      }
      console.log(`Project: ${report.projectName} (${report.rootPath})`);
      console.log(`Files: ${report.fileCount} scanned (${report.skippedCount} skipped)`);
      console.log(`Languages: ${report.languages.join(", ") || "none detected"}`);
      console.log(`Frameworks: ${report.frameworks.join(", ") || "none detected"}`);
      console.log(`Dockerfiles: ${report.infra.dockerfiles.join(", ") || "none"}`);
      console.log(`Compose: ${report.infra.composeFiles.join(", ") || "none"}`);
      console.log(`CI Workflows: ${report.infra.ciWorkflows.join(", ") || "none"}`);
      console.log(`Env files: ${report.infra.envFiles.join(", ") || "none"} | Templates: ${report.infra.envTemplates.join(", ") || "none"}`);
      const scriptNames = Object.keys(report.scripts);
      console.log(`Scripts: ${scriptNames.join(", ") || "none"}`);
      return;
    }

    if (cmd === "audit") {
      const report = auditProject(target, { includeExternal: !flags.fast });
      if (flags.sarif) {
        console.log(JSON.stringify(toSarif(report), null, 2));
      } else if (flags.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(`${BRAND.DISPLAY_NAME} Audit — ${report.projectName}`);
        console.log(`Scanners: ${report.scannersRun.join(", ")} | Files: ${report.filesScanned}`);
        console.log(
          `Summary: critical=${report.counts.critical} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low}`
        );
        if (report.findings.length === 0) {
          console.log("\nClean pass — zero findings.");
        } else {
          console.log("");
          for (const f of report.findings) {
            console.log(`  [${f.severity.toUpperCase()}] ${f.id} (${f.tool}) ${f.file}:${f.line}`);
            console.log(`    ${f.message}`);
            if (f.fix) console.log(`    Fix: ${f.fix}`);
          }
        }
      }
      if (!report.passed) process.exit(1);
      return;
    }

    if (cmd === "env-check") {
      const res = checkEnvParity(target);
      if (flags.json) {
        console.log(JSON.stringify(res, null, 2));
        return;
      }
      console.log(`Env Parity — ${res.rootPath}`);
      for (const loc of res.locations || [res]) {
        const label = loc.dir && loc.dir !== "." ? `[${loc.dir}] ` : "";
        console.log(
          `  ${label}.env: ${loc.hasEnv ? `${loc.envKeyCount} keys` : "missing"} | template: ${loc.templateFile || "missing"} | ${loc.inSync ? "IN SYNC" : "DRIFT"}`
        );
        if (loc.missingInEnv.length) console.log(`    Missing in .env: ${loc.missingInEnv.join(", ")}`);
        if (loc.undocumentedInTemplate.length) console.log(`    Missing in template: ${loc.undocumentedInTemplate.join(", ")}`);
      }
      return;
    }

    if (cmd === "ops") {
      const action = positionals[1];
      if (!action) {
        console.error("Usage: ops <action> (e.g. git_status, docker_ps, docker_compose_logs, npm_test, docker_compose_up)");
        process.exit(2);
      }
      const readActions = new Set([
        "git_status",
        "git_diff",
        "git_log",
        "docker_ps",
        "docker_logs",
        "docker_compose_ps",
        "docker_compose_config",
        "docker_compose_logs",
      ]);
      const res = readActions.has(action)
        ? runOpsInspect(target, { action, target: flags.service || positionals[2] || "", tail: Number(flags.tail) || 100 })
        : runOpsAction(target, {
            action,
            target: flags.service || positionals[2] || "",
            confirm: Boolean(flags.yes),
            dryRun: Boolean(flags["dry-run"]),
          });

      if (flags.json) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(`[${res.status || (res.ok ? "ok" : "error")}] ${res.command}`);
        if (res.reason) console.log(`Reason: ${res.reason}`);
        if (res.stdout) console.log(res.stdout);
        if (res.stderr) console.error(res.stderr);
      }
      if (!res.ok) process.exit(1);
      return;
    }

    if (cmd === "playbooks") {
      const list = listPlaybooks();
      if (flags.json) {
        console.log(JSON.stringify(list, null, 2));
        return;
      }
      for (const pb of list) {
        console.log(`- ${pb.name}: ${pb.description}`);
      }
      return;
    }

    if (cmd === "init") {
      const res = installAgentConfigs({
        targetDir: target,
        agents: typeof flags.agents === "string" ? flags.agents.split(",") : undefined,
        globalInstall: Boolean(flags.global),
        useNpx: Boolean(flags.npx),
      });
      if (flags.json) {
        console.log(JSON.stringify(res, null, 2));
        return;
      }
      console.log(`${BRAND.DISPLAY_NAME} installed (${res.mode}) -> ${res.writtenFiles.length} file(s):`);
      res.writtenFiles.forEach((f) => console.log(`  - ${f}`));
      return;
    }

    console.error(`Unknown command: ${cmd}. Run \`${BRAND.BIN_NAME} --help\`.`);
    process.exit(2);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}

main();
