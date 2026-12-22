# AgentGuard v1.1 — security scan for MCP configs and AI coding-agent settings

**Zero-dependency, zero-upload, MIT.** Scans the files that decide what your AI coding agent is allowed to do:

- MCP client configs — `claude_desktop_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` (JSON/JSONC)
- **Agent settings (new in 1.1)** — `.claude/settings.json`, `.claude/settings.local.json`, `.vscode/settings.json`
- Instruction & skill files — `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`

Try it in the browser (nothing is uploaded): **https://staffquantum.com/apps/agent-guard**

## Why
Agent settings travel with repositories. A cloned repo can pre-approve `Bash(*)`, switch off permission prompts,
auto-trust every MCP server it defines, or add a hook that runs `curl … | bash` the moment you open the project.
AgentGuard flags these before you trust the repo — locally, without sending your configs (and the keys inside them) anywhere.

## Quick start
```bash
git clone https://github.com/jehad0798148293-source/agentguard
node agentguard/bin/agentguard.js scan .claude/settings.json
node agentguard/bin/agentguard.js scan .                       # whole repo (skips node_modules, .git, build dirs)
node agentguard/bin/agentguard.js scan . --format sarif --out agentguard.sarif --fail-on high
node agentguard/bin/agentguard.js scan claude_desktop_config.json --redact safe.json   # shareable, secrets replaced by ${ENV_VAR}
```

## GitHub Action
```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: jehad0798148293-source/agentguard@v1
    with:
      path: .
      fail-on: high          # critical | high | medium | low | none
      # baseline: .agentguard-baseline.json
```
Results appear in **Security → Code scanning** and in the job summary. Or run `agentguard init-ci` to write the workflow for you.

**Adopting in an existing repo:** `agentguard scan . --write-baseline .agentguard-baseline.json` records today's findings as accepted;
CI then fails only on *new* risks (`--baseline .agentguard-baseline.json`).

## Rules (33)
| IDs | Area | Examples |
| --- | --- | --- |
| AG-001..005 | Secrets | LLM/payment keys, GitHub/AWS/Slack tokens, private keys/JWTs, DB URIs with passwords, literal `env` secrets |
| AG-006..009 | Execution & supply chain | `bash -c`, `curl \| sh`, unpinned `npx`/`uvx`, `--dangerously-skip-permissions`, `sudo`, `chmod 777` |
| AG-010..012 | Filesystem | root / `C:\` / `docker.sock` mounts, `~/.ssh` `~/.aws`, `../` traversal |
| AG-013..016 | Network | cleartext remote MCP URLs, `0.0.0.0`, TLS verification off, `--no-auth`, wildcard CORS |
| AG-017..019 | Prompt injection | zero-width/bidi Unicode, override directives, hidden HTML comments, opaque Base64 |
| AG-020 | Lethal trifecta | private data + untrusted input + exec/exfiltration in one agent |
| AG-021..022 | Hygiene | duplicate server keys, malformed JSON, wildcard args, >12 servers |
| AG-023..026 | Code patterns | cloud metadata SSRF, `eval`/`shell:true`, unsafe deserialisation, `<system>` role spoofing |
| **AG-027** | Agent settings | `defaultMode: bypassPermissions` committed to a shareable settings file |
| **AG-028** | Agent settings | blanket pre-approval: `Bash(*)`, `WebFetch`, `Edit(**)`, `mcp__*` |
| **AG-029** | Agent settings | hooks — critical when they download, post or pipe to a shell; informational otherwise |
| **AG-030** | Agent settings | `enableAllProjectMcpServers: true` (repository MCP servers auto-trusted) |
| **AG-031** | Agent settings | broad `Read` with no deny rule for `.env` / secrets / `~/.ssh` |
| **AG-032** | Agent settings | plaintext secrets in the settings `env` block |
| **AG-033** | VS Code | `chat.tools.autoApprove: true` (auto-approved agent tools) |

Outputs: text, JSON, SARIF 2.1.0, Markdown, CSV (formula-injection safe), redacted config.

## Guarantees
No network calls, no telemetry, no `eval`. Secrets are masked before they reach any report. Symlinks are skipped,
inputs are size-capped, regexes are bounded. `npm test` runs 14 tests (Node ≥ 18, no dependencies).

## Need a second pair of eyes?
StaffQuantum offers a **$149 one-time AI-agent security review for teams**: we review your repositories' MCP/agent
settings and instruction files and hand back a prioritised report, hardened configs and a team policy.
https://staffquantum.com/apps/agent-guard

## الملخص بالعربية
**AgentGuard** أداة مجانية مفتوحة المصدر تفحص محلياً — دون رفع أي ملف — إعدادات MCP وإعدادات Claude Code وVS Code
وملفات تعليمات الوكلاء عبر 33 قاعدة: الأسرار المكشوفة، والخطّافات التي تعمل تلقائياً عند فتح مستودع، وتعطيل أسئلة الإذن،
والموافقة التلقائية على الأدوات، وحقن الأوامر. تعمل في المتصفح وسطر الأوامر وGitHub Actions.
