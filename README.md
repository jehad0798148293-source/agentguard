# AgentGuard v1.0.0 — MCP & AI Agent Config Security Auditor

**Zero-dependency, zero-upload local security auditor** for:
- MCP client configs (`claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, JSON/JSONC)
- AI coding agent instruction & skill files (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`)

Built by **StaffQuantum** from real developer pain-point demand (`developer_tools`: 89/192 signals on MCP servers, coding agent guardrails, and local security audits).

## Why Local & Zero-Upload?
Scanning a file that may contain live API keys or database URLs by uploading it to a third-party SaaS creates a bigger risk than the misconfiguration itself. AgentGuard runs **100% locally** inside your browser or via Node.js (`>= 18`, zero npm dependencies, zero outbound network calls).

## Quick Start (CLI)
```bash
# Scan a single MCP config
node bin/agentguard.js scan ./examples/risky-mcp.json

# Scan a directory, emit SARIF 2.1.0 for CI / GitHub Code Scanning
node bin/agentguard.js scan ./examples --format sarif --out report.sarif --fail-on high

# Auto-redact detected secrets into a shareable file
node bin/agentguard.js scan ./examples/risky-mcp.json --redact ./safe-mcp.json --fail-on none

# Pipe from stdin
cat claude_desktop_config.json | node bin/agentguard.js scan - --format json
```

## Security Rules (22 Rules: `AG-001` .. `AG-022`)
| Range | Category | Examples |
| --- | --- | --- |
| `AG-001..005` | Secrets & Credentials | LLM/payment keys, GitHub/AWS/Slack/webhook tokens, private keys/JWTs, DB URIs with passwords, literal `env.*` secrets |
| `AG-006..009` | Execution & Supply Chain | `bash -c` / `eval()`, `curl \| sh`, unpinned `npx`/`uvx`, `--dangerously-skip-permissions`, `sudo`, `chmod 777` |
| `AG-010..012` | Filesystem Boundaries | Root mounts (`/`, `/etc`, `docker.sock`, `C:\`), `~/.ssh` / `~/.aws` / `.env`, `../` traversal |
| `AG-013..016` | Network & Transport | Remote cleartext `http://` MCP URLs, `0.0.0.0` binding, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `--no-auth`, wildcard CORS |
| `AG-017..019` | Prompt Injection & Smuggling | Zero-width / bidi Unicode smuggling, override directives, hidden HTML comments, opaque Base64 blobs |
| `AG-020` | Lethal Trifecta | Composite alert when private data + untrusted input + shell/exfiltration coexist |
| `AG-021..022` | Config Hygiene | Duplicate MCP server keys (shadowing), malformed JSON/JSONC, missing `command`/`url`, wildcard `*` args, >12 servers |

## Exports
- **Redacted Config** (`${ENV_VAR}` placeholders, raw secrets stripped)
- **JSON** (full structured result)
- **SARIF 2.1.0** (GitHub Code Scanning compatible)
- **Markdown** (human-readable audit report)
- **CSV** (formula-injection safe)

## Security Guarantees
- Zero network calls, zero telemetry, zero `eval()`.
- Secret masking before rendering snippets or writing reports.
- Hard byte cap (`512 KB` default, `2 MB` CLI max).
- Symlinks skipped during directory scans.
- Bounded regexes resistant to ReDoS.

## Run Tests & Benchmark
```bash
npm test
npm run bench
```

## الملخص بالعربية
**AgentGuard** أداة تدقيق أمني مجانية بالكامل ومفتوحة محلياً (دون أي رفع ملفات للخادم أو تبعيات خارجية) لفحص إعدادات **MCP** وملفات تعليمات وكلاء البرمجة (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`). ترصد **22 قاعدة أمنية** تشمل الأسرار الصريحة، وأوامر التثبيت غير المثبّتة، وحقن الأوامر والمحارف المخفية، و«الثالوث القاتل»، وتولّد نسخة مقنّعة بـ `${ENV_VAR}` مع تقارير JSON وSARIF وMarkdown وCSV.

---
*Status: Local package built for V2 Phase 4 review. Not published to GitHub/npm yet. Optional Team/CI Pack ($1.99 planned) is NOT created or enabled in Polar.*
