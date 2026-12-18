"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { scanProjectDirectory, assertSafeProjectRoot } = require("./scanner");

const TOOL_PROBES = [
  { name: "node", args: ["-v"], role: "runtime" },
  { name: "npm", args: ["-v"], role: "package-manager" },
  { name: "git", args: ["--version"], role: "vcs" },
  { name: "docker", args: ["--version"], role: "container" },
  { name: "trivy", args: ["--version"], role: "security-scanner" },
  { name: "semgrep", args: ["--version"], role: "security-scanner" },
  { name: "gitleaks", args: ["version"], role: "security-scanner" },
  { name: "python", args: ["--version"], role: "runtime" },
];

function resolveCmdName(bin) {
  if (process.platform === "win32" && (bin === "npm" || bin === "npx")) {
    return `${bin}.cmd`;
  }
  return bin;
}

function probeBinary(bin, args = ["--version"]) {
  try {
    const cmd = resolveCmdName(bin);
    const useShell = process.platform === "win32" && cmd.endsWith(".cmd");
    const out = execFileSync(cmd, args, {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      shell: useShell,
    });
    const firstLine = String(out || "").trim().split(/\r?\n/)[0] || "installed";
    return { available: true, version: firstLine.slice(0, 80) };
  } catch {
    return { available: false, version: null };
  }
}

function detectLocalTools() {
  const results = {};
  for (const probe of TOOL_PROBES) {
    const info = probeBinary(probe.name, probe.args);
    results[probe.name] = { role: probe.role, ...info };
  }
  return results;
}

function inspectProject(rawProjectPath, { checkTools = true } = {}) {
  const realRoot = assertSafeProjectRoot(rawProjectPath);
  const scan = scanProjectDirectory(realRoot);
  const paths = scan.files.map((f) => f.path);

  const languages = new Set();
  const frameworks = new Set();
  const infra = {
    dockerfiles: [],
    composeFiles: [],
    ciWorkflows: [],
    envFiles: [],
    envTemplates: [],
    hasGitignore: false,
    hasGitRepo: fs.existsSync(path.join(realRoot, ".git")),
    hasPackageLock: fs.existsSync(path.join(realRoot, "package-lock.json")),
    otherConfigs: [],
  };
  let scripts = {};

  for (const file of scan.files) {
    const p = file.path;
    const base = path.posix.basename(p).toLowerCase();
    const ext = path.posix.extname(base);

    if (ext === ".js" || ext === ".mjs" || ext === ".cjs") languages.add("javascript");
    if (ext === ".ts" || ext === ".tsx") languages.add("typescript");
    if (ext === ".py") languages.add("python");
    if (ext === ".go") languages.add("go");
    if (ext === ".rs") languages.add("rust");
    if (ext === ".java") languages.add("java");
    if (ext === ".php") languages.add("php");

    if (base === "dockerfile" || base.startsWith("dockerfile.") || base.endsWith(".dockerfile")) {
      infra.dockerfiles.push(p);
    }
    if (/^(docker-)?compose(\.[a-z0-9_-]+)?\.ya?ml$/i.test(base)) {
      infra.composeFiles.push(p);
    }
    if (/^\.github\/workflows\/.+\.ya?ml$/i.test(p)) {
      infra.ciWorkflows.push(p);
    }
    if (file.isEnv) infra.envFiles.push(p);
    if (file.isEnvTemplate) infra.envTemplates.push(p);
    if (p === ".gitignore") infra.hasGitignore = true;
    if (["makefile", "nginx.conf", "vercel.json", "render.yaml", "fly.toml", "netlify.toml"].includes(base)) {
      infra.otherConfigs.push(p);
    }

    if (base === "package.json") {
      try {
        const pkg = JSON.parse(file.content);
        if (p === "package.json" && pkg.scripts && typeof pkg.scripts === "object") {
          scripts = pkg.scripts;
        }
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        if (deps.next) frameworks.add("next.js");
        if (deps.react) frameworks.add("react");
        if (deps.vue) frameworks.add("vue");
        if (deps.express) frameworks.add("express");
        if (deps.fastify) frameworks.add("fastify");
        if (deps.electron) frameworks.add("electron");
        if (deps.vite) frameworks.add("vite");
        if (deps.vitepress) frameworks.add("vitepress");
        if (deps.prisma || deps["@prisma/client"]) frameworks.add("prisma");
        if (deps.pg) frameworks.add("postgres(pg)");
        if (deps.bullmq) frameworks.add("bullmq");
        if (deps.mongoose) frameworks.add("mongoose");
        if (deps.tailwindcss) frameworks.add("tailwindcss");
      } catch {
        /* ignore malformed package.json */
      }
    }
  }

  return {
    projectName: scan.projectName,
    rootPath: scan.rootPath,
    fileCount: scan.fileCount,
    skippedCount: scan.skippedCount,
    languages: Array.from(languages),
    frameworks: Array.from(frameworks),
    scripts,
    infra,
    sampleTopPaths: paths.slice(0, 25),
    localTools: checkTools ? detectLocalTools() : undefined,
  };
}

module.exports = {
  probeBinary,
  detectLocalTools,
  inspectProject,
};
