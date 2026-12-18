"use strict";

// Single source of truth for temporary branding so renaming for prod takes one edit.
module.exports = {
  NAME: "orch",
  SERVER_KEY: "orch",
  BIN_NAME: "orch",
  DISPLAY_NAME: "orch",
  VERSION: "0.1.0",
  ENV_ROOT_VAR: "ORCH_PROJECT_ROOT",
  POLICY_FILE: ".orch.json",
  AUDIT_LOG_FILE: ".orch-audit.jsonl",
  DESCRIPTION:
    "Universal local DevOps & DevSecOps CLI + Host-LLM MCP server with secret redaction, built-in standards, scanner adapters, and guarded fixes.",
};
