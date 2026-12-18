# orch

Open-source, zero-dependency **DevOps & DevSecOps CLI + Host-LLM MCP Server** for local repositories.

- **Zero External LLM Keys:** Uses your AI agent's own model (Claude Code, Codex CLI, Cursor, Antigravity).
- **Secret-Safe Firewall:** Automatically redacts `.env` values, inline tokens/keys, and CLI/Docker log credentials (`***REDACTED***`) before they ever reach an LLM.
- **Universal DevOps + DevSecOps Core:** Built-in OWASP/CIS-aligned standards (`SEC`, `OPS`, `CI`, `APP`), optional adapters for `npm audit`, `trivy`, and `semgrep`, plus read-only & guarded Git/Docker/script diagnostics and safe file fixes.
- **Plan -> Confirm -> Verify:** Mutating actions (`ops_run`, `apply_fix`) preview a plan by default and block destructive commands via a hard-deny safety layer.

## Quick Start

```bash
# Check available local DevOps & DevSecOps tools
node bin/cli.js doctor

# Inspect a repository (stack, Docker, CI, scripts, .env templates)
node bin/cli.js inspect --target /path/to/repo

# Run DevSecOps audit (built-in rules + installed scanners; supports --json / --sarif / --fast)
node bin/cli.js audit --target /path/to/repo

# Compare .env vs .env.example keys without exposing values
node bin/cli.js env-check --target /path/to/repo

# Configure MCP + rules for Claude Code, Codex, Cursor, and Antigravity
node bin/cli.js init --target /path/to/repo
```

## MCP Tools & Prompts

Launch stdio MCP server:
```bash
node bin/cli.js mcp
```

- **Tools:** `inspect_project`, `list_files`, `read_file`, `search_code`, `audit_security`, `check_env_parity`, `ops_inspect`, `ops_run`, `apply_fix`.
- **Prompts (Playbooks):** `pre-ship-check`, `secret-hygiene`, `docker-triage`, `appsec-hardening`, `ci-cd-audit`, `local-devops-rescue`.

## Policy Configuration (`.orch.json`)

Optional per-project policy file:
```json
{
  "mode": "guarded",
  "allowMutateOps": true,
  "allowSafePatch": true,
  "auditLog": false
}
```
Modes: `"read-only"` (block all mutations), `"guarded"` (default — require `confirm: true` / `--yes`), `"auto"` (execute allowed fixes without prompt; hard-deny rules still apply).

## Testing

```bash
npm test
```

## License

MIT
