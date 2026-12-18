"use strict";

const BRAND = require("../brand");
const {
  ScannerError,
  listProjectFiles,
  readMaskedFileSlice,
  searchMaskedCode,
} = require("../core/scanner");
const { inspectProject } = require("../core/inspect");
const { auditProject } = require("../core/audit");
const {
  checkEnvParity,
  runOpsInspect,
  runOpsAction,
  applySafeFix,
} = require("../core/ops");
const { listPlaybooks, getPlaybook } = require("../core/playbooks");

const TOOLS = [
  {
    name: "inspect_project",
    description:
      "Discover repository stack, frameworks, scripts, Docker/Compose/CI/.env manifests, and locally installed DevOps/DevSecOps tools.",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string", description: `Project root (defaults to ${BRAND.ENV_ROOT_VAR} or cwd).` },
        checkTools: { type: "boolean", description: "Probe locally installed CLI binaries (default true)." },
      },
    },
  },
  {
    name: "list_files",
    description: "List project files safely (secret .env files excluded by default; path traversal blocked).",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
        dirPath: { type: "string", description: "Optional relative subfolder filter." },
      },
    },
  },
  {
    name: "read_file",
    description: "Read a 1-based line range from a project file with automatic secret redaction (***REDACTED***).",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
        filePath: { type: "string", description: "Relative path inside the project." },
        startLine: { type: "integer", description: "1-based start line (default 1)." },
        endLine: { type: "integer", description: "1-based end line (default startLine + 149)." },
      },
      required: ["filePath"],
    },
  },
  {
    name: "search_code",
    description: "Search across project files with secret redaction and return compact code slices.",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
        query: { type: "string", description: "Text, symbol, or subsystem term to find." },
        filePath: { type: "string", description: "Optional relative file or folder filter." },
        maxResults: { type: "integer", description: "Max slices to return (default 20)." },
      },
      required: ["query"],
    },
  },
  {
    name: "audit_security",
    description:
      "Run DevSecOps audit: built-in rules (secrets, .gitignore, Dockerfile, docker-compose, GitHub Actions, AppSec) plus installed adapters (npm audit, trivy, semgrep). Never leaks raw secrets.",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
        includeExternal: { type: "boolean", description: "Run installed external scanners like npm audit/trivy/semgrep (default true)." },
      },
    },
  },
  {
    name: "check_env_parity",
    description: "Compare `.env` keys against `.env.example` without ever reading or exposing secret values.",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
      },
    },
  },
  {
    name: "ops_inspect",
    description:
      "Run read-only local DevOps diagnostics (git_status, git_diff, git_log, docker_ps, docker_logs, docker_compose_ps, docker_compose_config, docker_compose_logs) with automatic secret redaction on output.",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
        action: {
          type: "string",
          enum: [
            "git_status",
            "git_diff",
            "git_log",
            "docker_ps",
            "docker_logs",
            "docker_compose_ps",
            "docker_compose_config",
            "docker_compose_logs",
          ],
        },
        target: { type: "string", description: "Optional container or compose service name." },
        tail: { type: "integer", description: "Log tail line limit (1-500, default 100)." },
      },
      required: ["action"],
    },
  },
  {
    name: "ops_run",
    description:
      "Run guarded DevOps/DevSecOps actions (npm_test, npm_build, npm_audit_fix, run_script, docker_compose_up, docker_compose_restart, docker_compose_down). Plan-first by default; pass confirm=true after user approval.",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
        action: {
          type: "string",
          enum: [
            "npm_test",
            "npm_build",
            "npm_audit_fix",
            "run_script",
            "docker_compose_up",
            "docker_compose_restart",
            "docker_compose_down",
          ],
        },
        target: { type: "string", description: "Script name (for run_script) or service name (for compose)." },
        confirm: { type: "boolean", description: "Must be true to execute under guarded policy (default false returns plan)." },
        dryRun: { type: "boolean", description: "Always return execution plan without running." },
      },
      required: ["action"],
    },
  },
  {
    name: "apply_fix",
    description:
      "Apply a safe in-project file fix (replace, append, or create). Blocks live .env secret writes and outside-project paths. Plan-first by default; pass confirm=true to write.",
    inputSchema: {
      type: "object",
      properties: {
        projectPath: { type: "string" },
        filePath: { type: "string", description: "Relative path inside the project." },
        mode: { type: "string", enum: ["replace", "append", "create"], description: "Patch mode (default replace)." },
        target: { type: "string", description: "Exact existing snippet to replace (for replace mode)." },
        replacement: { type: "string", description: "Replacement text (for replace mode)." },
        content: { type: "string", description: "Text to create or append (for create/append mode)." },
        confirm: { type: "boolean", description: "Must be true to write under guarded policy." },
        dryRun: { type: "boolean", description: "Return diff preview without writing." },
      },
      required: ["filePath"],
    },
  },
];

function resolveRoot(argPath) {
  return argPath || process.env[BRAND.ENV_ROOT_VAR] || process.cwd();
}

async function executeTool(name, args = {}) {
  const root = resolveRoot(args.projectPath);
  switch (name) {
    case "inspect_project":
      return inspectProject(root, { checkTools: args.checkTools !== false });
    case "list_files":
      return listProjectFiles(root, { dirPath: args.dirPath || "" });
    case "read_file":
      return readMaskedFileSlice(root, args.filePath, {
        startLine: args.startLine,
        endLine: args.endLine,
      });
    case "search_code":
      return searchMaskedCode(root, args.query, {
        filePath: args.filePath || "",
        maxResults: args.maxResults || 20,
      });
    case "audit_security":
      return auditProject(root, { includeExternal: args.includeExternal !== false });
    case "check_env_parity":
      return checkEnvParity(root);
    case "ops_inspect":
      return runOpsInspect(root, {
        action: args.action,
        target: args.target || "",
        tail: args.tail || 100,
      });
    case "ops_run":
      return runOpsAction(root, {
        action: args.action,
        target: args.target || "",
        confirm: Boolean(args.confirm),
        dryRun: Boolean(args.dryRun),
      });
    case "apply_fix":
      return applySafeFix(root, {
        filePath: args.filePath,
        mode: args.mode || "replace",
        target: args.target || "",
        replacement: args.replacement ?? "",
        content: args.content ?? "",
        confirm: Boolean(args.confirm),
        dryRun: Boolean(args.dryRun),
      });
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

function startMcpServer() {
  // Keep stdout 100% pure JSON-RPC by routing accidental console.log calls to stderr.
  const writeStdout = process.stdout.write.bind(process.stdout);
  console.log = (...args) => {
    process.stderr.write(`[${BRAND.NAME}] ${args.join(" ")}\n`);
  };

  let useContentLengthFraming = false;

  function sendJsonRpc(payload) {
    const json = JSON.stringify(payload);
    if (useContentLengthFraming) {
      const byteLen = Buffer.byteLength(json, "utf8");
      writeStdout(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      writeStdout(`${json}\n`);
    }
  }

  async function handleRpcMessage(msg) {
    if (!msg || typeof msg !== "object") return;
    const { id, method, params } = msg;
    if (id === undefined || id === null) return;

    try {
      if (method === "initialize") {
        const clientProto = params?.protocolVersion;
        const negotiated =
          clientProto === "2025-03-26" || clientProto === "2024-11-05" ? clientProto : "2024-11-05";
        return sendJsonRpc({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: negotiated,
            capabilities: {
              tools: { listChanged: false },
              prompts: { listChanged: false },
            },
            serverInfo: { name: BRAND.NAME, version: BRAND.VERSION },
          },
        });
      }

      if (method === "ping") {
        return sendJsonRpc({ jsonrpc: "2.0", id, result: {} });
      }

      if (method === "tools/list") {
        return sendJsonRpc({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      }

      if (method === "prompts/list") {
        return sendJsonRpc({ jsonrpc: "2.0", id, result: { prompts: listPlaybooks() } });
      }

      if (method === "prompts/get") {
        const pb = getPlaybook(params?.name, params?.arguments || {});
        if (!pb) {
          return sendJsonRpc({
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `Unknown prompt: ${params?.name}` },
          });
        }
        return sendJsonRpc({
          jsonrpc: "2.0",
          id,
          result: { description: pb.description, messages: pb.messages },
        });
      }

      if (method === "tools/call") {
        try {
          const out = await executeTool(params?.name, params?.arguments || {});
          return sendJsonRpc({
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
              isError: false,
            },
          });
        } catch (toolErr) {
          const message =
            toolErr instanceof ScannerError ? `${toolErr.code}: ${toolErr.message}` : toolErr.message;
          return sendJsonRpc({
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify({ error: message }) }],
              isError: true,
            },
          });
        }
      }

      return sendJsonRpc({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    } catch (err) {
      return sendJsonRpc({
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message: err.message || "Internal MCP error" },
      });
    }
  }

  let inputBuffer = Buffer.alloc(0);

  function drainBuffer() {
    while (inputBuffer.length > 0) {
      const preview = inputBuffer.subarray(0, Math.min(inputBuffer.length, 64)).toString("utf8");
      if (/^Content-Length:/i.test(preview)) {
        useContentLengthFraming = true;
        const sepIdx = inputBuffer.indexOf("\r\n\r\n");
        if (sepIdx === -1) return;
        const headerStr = inputBuffer.subarray(0, sepIdx).toString("utf8");
        const m = /Content-Length:\s*(\d+)/i.exec(headerStr);
        if (!m) {
          inputBuffer = inputBuffer.subarray(sepIdx + 4);
          continue;
        }
        const len = Number(m[1]);
        const bodyStart = sepIdx + 4;
        if (inputBuffer.length < bodyStart + len) return;
        const bodyStr = inputBuffer.subarray(bodyStart, bodyStart + len).toString("utf8");
        inputBuffer = inputBuffer.subarray(bodyStart + len);
        try {
          handleRpcMessage(JSON.parse(bodyStr));
        } catch {
          /* ignore malformed frame */
        }
        continue;
      }

      const nlIdx = inputBuffer.indexOf(0x0a);
      if (nlIdx === -1) return;
      const line = inputBuffer.subarray(0, nlIdx).toString("utf8").trim();
      inputBuffer = inputBuffer.subarray(nlIdx + 1);
      if (!line) continue;
      try {
        handleRpcMessage(JSON.parse(line));
      } catch {
        /* ignore non-json line */
      }
    }
  }

  process.stdin.on("data", (chunk) => {
    inputBuffer = Buffer.concat([inputBuffer, Buffer.from(chunk)]);
    drainBuffer();
  });
}

module.exports = {
  TOOLS,
  executeTool,
  startMcpServer,
};
