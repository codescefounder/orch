"use strict";

// Original, lightweight DevOps & DevSecOps playbooks exposed as MCP Prompts & CLI templates.
const PLAYBOOKS = [
  {
    name: "pre-ship-check",
    description: "End-to-end production readiness check: inspect stack, audit security & secrets, verify env parity, run build/tests, and verify fixes.",
    arguments: [{ name: "projectPath", description: "Target project directory (optional)", required: false }],
    buildPrompt: ({ projectPath }) => [
      `Run a full Pre-Ship DevOps & DevSecOps check${projectPath ? ` for ${projectPath}` : ""}.`,
      "Follow this exact loop:",
      "1. Call `inspect_project` to discover stack, scripts, Docker/CI files, and available local scanners.",
      "2. Call `audit_security` to check secrets, .gitignore, Docker, CI, AppSec, and dependencies.",
      "3. Call `check_env_parity` to verify `.env` matches `.env.example` without exposing secret values.",
      "4. Summarize critical/high blockers clearly. For each fixable issue, preview with `apply_fix` (dryRun=true) or `ops_run` (dryRun=true), ask for confirmation when needed, apply fixes, and re-run `audit_security` + tests to confirm a clean pass.",
    ].join("\n"),
  },
  {
    name: "secret-hygiene",
    description: "Find hardcoded keys, verify .gitignore coverage, generate a safe .env.example, and ensure zero secret leaks.",
    arguments: [{ name: "projectPath", description: "Target project directory (optional)", required: false }],
    buildPrompt: ({ projectPath }) => [
      `Perform a Secret Hygiene audit${projectPath ? ` on ${projectPath}` : ""}.`,
      "1. Call `audit_security` and focus on `SEC-001`, `SEC-002`, `SEC-003`, and `OPS-003`.",
      "2. Call `check_env_parity` to detect missing `.env.example` keys.",
      "3. Never print or request raw secret values. Propose exact fixes (`.gitignore` rules, `.env.example` template, moving hardcoded keys to `process.env.*`) and apply safe patches with `apply_fix` once confirmed.",
      "4. Re-run `audit_security` to confirm zero remaining secret findings and remind the user to rotate any leaked keys.",
    ].join("\n"),
  },
  {
    name: "docker-triage",
    description: "Diagnose failing local Docker/Compose containers, harden Dockerfile & Compose configs, restart, and verify health.",
    arguments: [{ name: "service", description: "Optional Docker/Compose service name", required: false }],
    buildPrompt: ({ service }) => [
      `Run Docker & Compose triage${service ? ` for service "${service}"` : ""}.`,
      "1. Call `inspect_project` and `audit_security` to inspect Dockerfiles and Compose manifests (`OPS-001`..`OPS-005`).",
      "2. Call `ops_inspect` with `docker_ps`, `docker_compose_config`, and `docker_compose_logs` (or `docker_logs`) to find runtime crash causes (outputs are automatically secret-redacted).",
      "3. Propose concrete Dockerfile/Compose fixes using `apply_fix`, then restart with `ops_run` (`docker_compose_up` / `docker_compose_restart`) after confirmation and re-check logs.",
    ].join("\n"),
  },
  {
    name: "appsec-hardening",
    description: "Audit and fix high-signal application security issues (CORS, TLS, dynamic execution, vulnerable packages).",
    arguments: [{ name: "projectPath", description: "Target project directory (optional)", required: false }],
    buildPrompt: ({ projectPath }) => [
      `Run AppSec Hardening${projectPath ? ` on ${projectPath}` : ""}.`,
      "1. Call `audit_security` to gather built-in AppSec (`APP-*`) and dependency (`SCA-*` / `trivy` / `semgrep`) findings.",
      "2. Use `read_file` on flagged line ranges to confirm real risks vs false positives.",
      "3. Fix confirmed issues with `apply_fix` and `ops_run` (`npm_audit_fix` / `npm_test`) following the plan -> confirm -> verify loop.",
    ].join("\n"),
  },
  {
    name: "ci-cd-audit",
    description: "Inspect GitHub Actions workflows for overly broad permissions, unsafe triggers, and missing test/audit gates.",
    arguments: [],
    buildPrompt: () => [
      "Audit CI/CD workflows in this repository.",
      "1. Call `inspect_project` to list `.github/workflows/*` files and `audit_security` for `CI-*` findings.",
      "2. Read each workflow via `read_file` and verify least-privilege `permissions`, safe triggers, and secret handling.",
      "3. Propose minimal, safe workflow patches via `apply_fix` and verify.",
    ].join("\n"),
  },
  {
    name: "local-devops-rescue",
    description: "Diagnose why a local project fails to start, build, or pass tests, then fix and verify.",
    arguments: [],
    buildPrompt: () => [
      "Diagnose and rescue this local project setup.",
      "1. Call `inspect_project` and `check_env_parity` to check runtime tools, scripts, and missing `.env` keys.",
      "2. Call `ops_inspect` (`git_status`, `docker_compose_ps`) to check workspace and container state.",
      "3. Run `npm_build` or `npm_test` via `ops_run` (confirming first if guarded) to reproduce the failure, inspect relevant files via `read_file`, fix with `apply_fix`, and re-run until green.",
    ].join("\n"),
  },
];

function listPlaybooks() {
  return PLAYBOOKS.map(({ name, description, arguments: args }) => ({
    name,
    description,
    arguments: args,
  }));
}

function getPlaybook(name, args = {}) {
  const found = PLAYBOOKS.find((p) => p.name === name);
  if (!found) return null;
  return {
    name: found.name,
    description: found.description,
    messages: [
      {
        role: "user",
        content: {
          type: "text",
          text: found.buildPrompt(args || {}),
        },
      },
    ],
  };
}

module.exports = {
  PLAYBOOKS,
  listPlaybooks,
  getPlaybook,
};
