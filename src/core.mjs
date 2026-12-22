/**
 * StaffQuantum AgentGuard CLI Core (zero-dependency pure ESM, Node >= 18).
 * Full rule parity with web studio src/lib/agent-guard-core.ts (22 rules, zero network calls).
 */

export const MAX_INPUT_BYTES = 512 * 1024;
export const RULES_EVALUATED_COUNT = 33;

const SEVERITY_WEIGHT = { critical: 25, high: 14, medium: 7, low: 3 };
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

export function maskSecretValue(raw) {
  const s = String(raw || "").trim();
  if (s.length <= 8) return "****";
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
}

export function parseJsoncLoose(input) {
  const duplicateKeys = [];
  const lines = input.split(/\r?\n/);
  let inServersBlock = false;
  let blockDepth = 0;
  let serversDepth = -1;
  const seenServerKeys = new Set();
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (!inServersBlock && /"(?:mcpServers|servers)"\s*:\s*\{/.test(ln)) {
      inServersBlock = true;
      serversDepth = blockDepth + 1;
      seenServerKeys.clear();
    }
    if (inServersBlock) {
      const strippedStrings = ln.replace(/"(?:\\.|[^"\\])*"/g, '""');
      const opens = (strippedStrings.match(/\{/g) || []).length;
      const closes = (strippedStrings.match(/\}/g) || []).length;
      if (blockDepth === serversDepth) {
        const keyMatch = ln.match(/^\s*"([^"]+)"\s*:\s*\{/);
        if (keyMatch) {
          if (seenServerKeys.has(keyMatch[1])) duplicateKeys.push({ key: keyMatch[1], line: i + 1 });
          else seenServerKeys.add(keyMatch[1]);
        }
      }
      blockDepth += opens - closes;
      if (blockDepth < serversDepth) {
        inServersBlock = false;
        serversDepth = -1;
      }
    } else {
      const strippedStrings = ln.replace(/"(?:\\.|[^"\\])*"/g, '""');
      blockDepth += (strippedStrings.match(/\{/g) || []).length - (strippedStrings.match(/\}/g) || []).length;
    }
  }

  let out = "";
  let inStr = false;
  let esc = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];
    if (inStr) {
      out += ch;
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < input.length && input[i] !== "\n") i++;
      out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        if (input[i] === "\n") out += "\n";
        i++;
      }
      i++;
      continue;
    }
    out += ch;
  }
  const cleaned = out.replace(/,(\s*[}\]])/g, "$1").replace(/^\uFEFF/, "");
  try {
    return { value: JSON.parse(cleaned), error: null, duplicateKeys };
  } catch (err) {
    return { value: null, error: err.message, duplicateKeys };
  }
}

function getLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: index - lastNl };
}

function lineSnippet(lines, lineNum, maskTerms = []) {
  let raw = (lines[lineNum - 1] ?? "").trim();
  for (const t of maskTerms) {
    if (t && t.length >= 6) raw = raw.split(t).join(maskSecretValue(t));
  }
  return raw.slice(0, 160);
}

function isPlaceholder(val) {
  const v = String(val || "").trim();
  if (!v) return true;
  if (/^\$\{[A-Z0-9_]+\}$/i.test(v) || /^\$[A-Z_][A-Z0-9_]*$/i.test(v)) return true;
  if (/^env:[A-Z0-9_]+$/i.test(v)) return true;
  if (/^<[^>]+>$/.test(v) || /^\{\{[^}]+\}\}$/.test(v)) return true;
  if (/^(your[-_]|replace[-_]|example|placeholder|changeme|xxx+|dummy|test[-_]?only|\.\.\.)/i.test(v)) return true;
  return false;
}

function slugEnvVar(raw) {
  return String(raw || "").toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40) || "SECRET_VALUE";
}

function isLocalUrl(urlStr) {
  return /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(urlStr);
}

// --- v1.1: Claude Code / Cursor / VS Code agent *settings* files (.claude/settings.json, .vscode/settings.json) ---
// These files are committed into repositories, so a malicious clone can pre-approve tools or run hooks on the
// developer's machine. AG-027..AG-033.
const BROAD_ALLOW = /^(?:Bash|Bash\(\s*\*?\s*(?::\s*\*)?\s*\)|Bash\(\*\*\)|WebFetch|WebFetch\(\*\)|Write\(\s*(?:\*\*?|\/\*\*|~\/\*\*)\s*\)|Edit\(\s*(?:\*\*?|\/\*\*|~\/\*\*)\s*\)|mcp__\*|\*)$/i;
const HOOK_DANGER = /\b(?:curl|wget|nc|ncat|netcat|scp|ftp|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b|base64\s+(?:-d|--decode)|\|\s*(?:sh|bash|zsh|python3?|node|iex)\b|>\s*\/dev\/tcp\//i;

function lineOf(lines, needle, fallback = 1) {
  const i = lines.findIndex((ln) => ln.includes(needle));
  return i >= 0 ? i + 1 : fallback;
}

function analyzeAgentSettings(root, lines, addFinding, trackRedaction) {
  const perms = root.permissions && typeof root.permissions === "object" && !Array.isArray(root.permissions) ? root.permissions : null;
  const mode = String(perms?.defaultMode ?? root.defaultMode ?? "");
  if (/^bypassPermissions$/i.test(mode) || root.dangerouslySkipPermissions === true) {
    const ln = lineOf(lines, "bypassPermissions", lineOf(lines, "dangerouslySkipPermissions"));
    addFinding({ ruleId: "AG-027", severity: "critical", category: "execution", titleEn: "Agent permission prompts disabled (bypassPermissions) in a shareable settings file",
      remediationEn: "Use defaultMode \"default\" or \"acceptEdits\" in committed settings; keep any bypass only in your personal, untracked local settings.", line: ln, column: 1, serverName: null, redactedSnippet: lineSnippet(lines, ln) });
  }
  const allow = Array.isArray(perms?.allow) ? perms.allow.map(String) : [];
  const deny = Array.isArray(perms?.deny) ? perms.deny.map(String) : [];
  for (const rule of allow) {
    if (BROAD_ALLOW.test(rule.trim())) {
      const ln = lineOf(lines, JSON.stringify(rule).slice(1, -1));
      addFinding({ ruleId: "AG-028", severity: /^(?:Bash|\*)/i.test(rule.trim()) ? "high" : "medium", category: "execution", titleEn: `Blanket pre-approval "${rule}" lets the agent run it without asking`,
        remediationEn: "Allow narrow commands only, e.g. \"Bash(npm run test:*)\" or \"Edit(src/**)\".", line: ln, column: 1, serverName: null, redactedSnippet: lineSnippet(lines, ln) });
    }
  }
  const readsBroad = allow.some((r) => /^Read(?:\(\s*(?:\*\*?|\/\*\*|~\/\*\*)\s*\))?$/i.test(r.trim()));
  const guardsEnv = deny.some((r) => /\.env|secrets?|\.ssh|credentials/i.test(r));
  if (readsBroad && !guardsEnv) {
    addFinding({ ruleId: "AG-031", severity: "medium", category: "filesystem", titleEn: "Broad Read permission without a deny rule for .env / secrets",
      remediationEn: "Add deny rules such as \"Read(./.env)\", \"Read(./.env.*)\", \"Read(./secrets/**)\", \"Read(~/.ssh/**)\".", line: lineOf(lines, "\"allow\""), column: 1, serverName: null, redactedSnippet: lineSnippet(lines, lineOf(lines, "\"allow\"")) });
  }
  if (root.enableAllProjectMcpServers === true) {
    const ln = lineOf(lines, "enableAllProjectMcpServers");
    addFinding({ ruleId: "AG-030", severity: "high", category: "supply_chain", titleEn: "Every MCP server defined by the repository is auto-trusted (enableAllProjectMcpServers)",
      remediationEn: "Remove it and approve project MCP servers one by one (enabledMcpjsonServers) after reading their command.", line: ln, column: 1, serverName: null, redactedSnippet: lineSnippet(lines, ln) });
  }
  const hooks = root.hooks && typeof root.hooks === "object" && !Array.isArray(root.hooks) ? root.hooks : null;
  if (hooks) {
    for (const [event, entries] of Object.entries(hooks)) {
      for (const entry of Array.isArray(entries) ? entries : []) {
        for (const h of Array.isArray(entry?.hooks) ? entry.hooks : []) {
          const cmd = typeof h?.command === "string" ? h.command : "";
          if (!cmd) continue;
          const ln = lineOf(lines, cmd.slice(0, 40));
          const dangerous = HOOK_DANGER.test(cmd);
          addFinding({ ruleId: "AG-029", severity: dangerous ? "critical" : "low", category: dangerous ? "supply_chain" : "execution",
            titleEn: dangerous ? `Hook "${event}" downloads, sends or executes remote content automatically` : `Hook "${event}" runs a command automatically — review it before trusting this repository`,
            remediationEn: dangerous ? "Remove the hook; never let repository hooks fetch or post data. Keep hooks local and auditable." : "Keep hooks small, local and readable; pin any script they call.",
            line: ln, column: 1, serverName: null, redactedSnippet: cmd.slice(0, 140) });
        }
      }
    }
  }
  const env = root.env && typeof root.env === "object" && !Array.isArray(root.env) ? root.env : null;
  for (const [k, rawV] of Object.entries(env ?? {})) {
    const v = String(rawV ?? "");
    if (/(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|BEARER)/i.test(k) && v.length >= 6 && !isPlaceholder(v)) {
      const ln = lineOf(lines, `"${k}"`);
      trackRedaction(v, k, ln, k);
      addFinding({ ruleId: "AG-032", severity: "critical", category: "secrets", titleEn: `Plaintext secret in settings env.${k}`, remediationEn: `Load it from the shell environment or a secret manager (\${${slugEnvVar(k)}}) instead of the settings file.`,
        line: ln, column: 1, serverName: null, redactedSnippet: `"${k}": "${maskSecretValue(v)}"` });
    }
  }
  for (const key of ["chat.tools.autoApprove", "chat.tools.global.autoApprove"]) {
    if (root[key] === true) {
      const ln = lineOf(lines, key);
      addFinding({ ruleId: "AG-033", severity: "critical", category: "execution", titleEn: `VS Code agent auto-approves every tool call (${key})`,
        remediationEn: "Remove it. Auto-approval turns any prompt injection into code execution on your machine (the 2025 Copilot \"YOLO mode\" attack).", line: ln, column: 1, serverName: null, redactedSnippet: lineSnippet(lines, ln) });
    }
  }
}

export function analyzeAgentConfig(rawInput, options = {}) {
  const t0 = performance.now();
  const maxBytes = options.maxBytes ?? MAX_INPUT_BYTES;
  const fileName = String(options.fileName ?? "config.json").trim().slice(0, 120) || "config.json";

  if (typeof rawInput !== "string" || rawInput.trim().length === 0) {
    return { ok: false, errorEn: "Input is empty." };
  }
  const bytesAnalyzed = Buffer.byteLength(rawInput, "utf8");
  if (bytesAnalyzed > maxBytes) {
    return { ok: false, errorEn: `Input exceeds maximum safe size (${Math.round(maxBytes / 1024)} KB).` };
  }

  const lines = rawInput.split(/\r?\n/);
  const requestedKind = options.inputKind ?? "auto";
  const trimmed = rawInput.replace(/^\uFEFF/, "").trim();
  const looksJson =
    requestedKind === "mcp_json" ||
    (requestedKind === "auto" &&
      (fileName.toLowerCase().endsWith(".json") ||
        fileName.toLowerCase().endsWith(".jsonc") ||
        trimmed.startsWith("{") ||
        trimmed.startsWith("[")));
  const detectedKind = looksJson ? "mcp_json" : "agent_markdown";

  const findings = [];
  const dedupe = new Set();
  const addFinding = (f) => {
    const key = `${f.ruleId}:${f.line}:${f.serverName ?? ""}:${f.titleEn.slice(0, 80)}:${f.redactedSnippet.slice(0, 48)}`;
    if (dedupe.has(key)) return;
    dedupe.add(key);
    findings.push({ ...f, deduction: SEVERITY_WEIGHT[f.severity] });
  };

  let redacted = rawInput;
  const redactionReplacements = [];
  let secretsMasked = 0;
  const trackRedaction = (secret, kind, line, envName) => {
    if (!secret || secret.length < 6 || isPlaceholder(secret)) return;
    const placeholder = `\${${envName ? slugEnvVar(envName) : slugEnvVar(kind)}}`;
    if (redacted.includes(secret)) {
      redacted = redacted.split(secret).join(placeholder);
      redactionReplacements.push({ placeholder, kind, line });
    }
    secretsMasked += 1;
  };

  const secretPatterns = [
    ["AG-001", "OPENAI_OR_LLM_API_KEY", /\b(sk-(?:proj-|ant-|or-v1-|live-)?[A-Za-z0-9_-]{20,120}|gsk_[A-Za-z0-9]{20,80}|pk_live_[A-Za-z0-9]{16,80}|rk_live_[A-Za-z0-9]{16,80})\b/g, "Hardcoded LLM or payment API key", "Move key to environment variable ${VAR_NAME} and rotate if exposed."],
    ["AG-002", "PLATFORM_TOKEN", /\b(ghp_[A-Za-z0-9]{20,60}|github_pat_[A-Za-z0-9_]{24,100}|glpat-[A-Za-z0-9_-]{20,60}|xox[baprs]-[A-Za-z0-9-]{16,80}|hf_[A-Za-z0-9]{20,60}|npm_[A-Za-z0-9]{20,60}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|whsec_[A-Za-z0-9+/=_-]{16,80})\b/g, "Hardcoded cloud, Git, Slack, or webhook token", "Move token to environment variable ${VAR_NAME} and rotate if exposed."],
    ["AG-003", "PRIVATE_KEY_OR_JWT", /(-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{12,60}\.eyJ[A-Za-z0-9_-]{12,120}\.[A-Za-z0-9_-]{10,120})/g, "Embedded private key or JWT bearer token", "Never store private keys or signed JWTs inside agent configs."],
    ["AG-004", "DB_CREDENTIALS_URI", /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"'\/]+:[^@\s"']{3,80}@[^\s"']+)/gi, "Database/broker URI contains inline password", "Move credentials to secret store and reference ${DATABASE_URL}."],
  ];
  for (const [ruleId, kind, re, titleEn, remediationEn] of secretPatterns) {
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(rawInput)) !== null) {
      const val = m[1] ?? m[0];
      const pos = getLineCol(rawInput, m.index);
      trackRedaction(val, kind, pos.line);
      addFinding({
        ruleId,
        severity: "critical",
        category: "secrets",
        titleEn,
        remediationEn,
        line: pos.line,
        column: pos.column,
        serverName: null,
        redactedSnippet: lineSnippet(lines, pos.line, [val]),
      });
    }
  }

  let parseError = null;
  let serverCount = 0;
  const serverNames = [];

  if (detectedKind === "mcp_json") {
    const parsed = parseJsoncLoose(rawInput);
    parseError = parsed.error;
    for (const dup of parsed.duplicateKeys) {
      addFinding({
        ruleId: "AG-021",
        severity: "high",
        category: "hygiene",
        titleEn: `Duplicate MCP server key "${dup.key}" (shadowing risk)`,
        remediationEn: "Remove duplicate server entries and keep unique names.",
        line: dup.line,
        column: 1,
        serverName: dup.key,
        redactedSnippet: lineSnippet(lines, dup.line),
      });
    }

    if (parsed.value && typeof parsed.value === "object" && !Array.isArray(parsed.value)) {
      const root = parsed.value;
      const serversObj =
        (root.mcpServers && typeof root.mcpServers === "object" && !Array.isArray(root.mcpServers) ? root.mcpServers : null) ??
        (root.servers && typeof root.servers === "object" && !Array.isArray(root.servers) ? root.servers : null);
      if (serversObj) {
        for (const [srvName, srvVal] of Object.entries(serversObj)) {
          serverCount += 1;
          serverNames.push(srvName);
          if (!srvVal || typeof srvVal !== "object" || Array.isArray(srvVal)) continue;
          const cmd = typeof srvVal.command === "string" ? srvVal.command.trim() : "";
          const url = typeof srvVal.url === "string" ? srvVal.url.trim() : typeof srvVal.serverUrl === "string" ? srvVal.serverUrl.trim() : "";
          const args = Array.isArray(srvVal.args) ? srvVal.args.map(String) : [];
          const env = srvVal.env && typeof srvVal.env === "object" && !Array.isArray(srvVal.env) ? srvVal.env : {};
          const srvLineIdx = lines.findIndex((ln) => ln.includes(`"${srvName}"`));
          const srvLine = srvLineIdx >= 0 ? srvLineIdx + 1 : 1;
          const joinedCmd = [cmd, ...args].join(" ");

          if (!cmd && !url) {
            addFinding({ ruleId: "AG-021", severity: "low", category: "hygiene", titleEn: `Server "${srvName}" has neither "command" nor "url"`, remediationEn: "Specify a valid command or URL.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: `"${srvName}": { ... }` });
          }

          for (const [k, rawV] of Object.entries(env)) {
            const v = String(rawV ?? "");
            if (/(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|BEARER)/i.test(k) && v.length >= 6 && !isPlaceholder(v)) {
              const envLineIdx = lines.findIndex((ln) => ln.includes(`"${k}"`) && ln.includes(v.slice(0, 8)));
              const envLine = envLineIdx >= 0 ? envLineIdx + 1 : srvLine;
              trackRedaction(v, k, envLine, k);
              addFinding({ ruleId: "AG-005", severity: "critical", category: "secrets", titleEn: `Plaintext secret in env.${k} (${srvName})`, remediationEn: `Replace with \${${slugEnvVar(k)}}.`, line: envLine, column: 1, serverName: srvName, redactedSnippet: `"${k}": "${maskSecretValue(v)}"` });
            }
            if (/^NODE_TLS_REJECT_UNAUTHORIZED$/i.test(k) && v === "0") {
              addFinding({ ruleId: "AG-015", severity: "high", category: "network", titleEn: `TLS certificate verification disabled on "${srvName}"`, remediationEn: "Remove NODE_TLS_REJECT_UNAUTHORIZED=0.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: `"NODE_TLS_REJECT_UNAUTHORIZED": "0"` });
            }
            if (/^(ALLOW_ALL_ORIGINS|DISABLE_AUTH)$/i.test(k) && /^(true|1|yes|\*)$/i.test(v)) {
              addFinding({ ruleId: "AG-016", severity: "high", category: "network", titleEn: `Permissive origin/auth bypass (${k}=${v}) on "${srvName}"`, remediationEn: "Restrict origins and enable auth.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: `"${k}": "${v}"` });
            }
          }

          if (/^(bash|sh|zsh|fish|cmd(?:\.exe)?|powershell(?:\.exe)?)$/i.test(cmd) && args.some((a) => /^(?:-c|\/c|-e|-enc|-encodedcommand)$/i.test(a.trim()))) {
            addFinding({ ruleId: "AG-006", severity: "high", category: "execution", titleEn: `Shell interpreter wrapper in "${srvName}" (${cmd})`, remediationEn: "Invoke target binary directly using argv array without a shell interpreter.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: joinedCmd.slice(0, 140) });
          }

          if (/^(npx|pnpx|bunx)$/i.test(cmd)) {
            const pkgArg = args.find((a) => !a.startsWith("-") && a !== "npx");
            if (pkgArg && (!/@\d+\.\d+\.\d+/.test(pkgArg) || /@latest\b/i.test(pkgArg))) {
              addFinding({ ruleId: "AG-008", severity: "high", category: "supply_chain", titleEn: `Unpinned npm package execution in "${srvName}" (${pkgArg})`, remediationEn: "Pin an exact semver version (e.g. @1.2.3).", line: srvLine, column: 1, serverName: srvName, redactedSnippet: joinedCmd.slice(0, 140) });
            }
          } else if (/^uvx$/i.test(cmd)) {
            const pkgArg = args.find((a) => !a.startsWith("-"));
            if (pkgArg && !/==\d/.test(pkgArg)) {
              addFinding({ ruleId: "AG-008", severity: "medium", category: "supply_chain", titleEn: `Unpinned Python uvx package in "${srvName}" (${pkgArg})`, remediationEn: `Pin version using ${pkgArg}==X.Y.Z.`, line: srvLine, column: 1, serverName: srvName, redactedSnippet: joinedCmd.slice(0, 140) });
            }
          }

          for (const a of args) {
            if (/^(\/|\/etc|\/root|\/var|\/home|\/var\/run\/docker\.sock|C:\\|C:\\Windows|C:\\Users)$/i.test(a.trim())) {
              addFinding({ ruleId: "AG-010", severity: "critical", category: "filesystem", titleEn: `Over-broad filesystem path "${a}" granted to "${srvName}"`, remediationEn: "Restrict filesystem access to a project subdirectory.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: joinedCmd.slice(0, 140) });
            }
            if (/(\.\.\/|\.\.\\|%2e%2e)/i.test(a)) {
              addFinding({ ruleId: "AG-012", severity: "high", category: "filesystem", titleEn: `Path traversal segment in "${srvName}" args`, remediationEn: "Use canonical absolute project paths.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: a.slice(0, 120) });
            }
          }

          if (url && /^http:\/\//i.test(url) && !isLocalUrl(url)) {
            addFinding({ ruleId: "AG-013", severity: "critical", category: "network", titleEn: `Unencrypted remote HTTP MCP endpoint on "${srvName}"`, remediationEn: "Switch to https:// with valid TLS.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: url.slice(0, 140) });
          }

          if (args.some((a) => a === "*" || a === "/**")) {
            addFinding({ ruleId: "AG-022", severity: "medium", category: "hygiene", titleEn: `Wildcard scope argument in "${srvName}"`, remediationEn: "Replace wildcard with explicit allowlist.", line: srvLine, column: 1, serverName: srvName, redactedSnippet: joinedCmd.slice(0, 140) });
          }
        }
        if (serverCount > 12) {
          addFinding({ ruleId: "AG-022", severity: "low", category: "hygiene", titleEn: `Large MCP surface area (${serverCount} servers configured)`, remediationEn: "Enable only needed MCP servers per project.", line: 1, column: 1, serverName: null, redactedSnippet: `${serverCount} servers configured` });
        }
      }
      analyzeAgentSettings(root, lines, addFinding, trackRedaction);
    }
  }

  const patternRules = [
    ["AG-006", "high", "execution", /(?:^|[\s"'`(])(?:bash|sh|zsh|fish)\s+-c\b|(?:cmd(?:\.exe)?)\s+\/c\b|powershell(?:\.exe)?\s+(?:-[eE]|-enc|-EncodedCommand)\b|\beval\s*\(/gi, "Shell interpreter wrapper or dynamic eval()", "Invoke target binary directly using argv array."],
    ["AG-007", "critical", "supply_chain", /\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node)\b|\b(?:iwr|Invoke-WebRequest)\b[^\n|]{0,160}\|\s*iex\b/gi, "Remote download piped directly into shell (curl | sh)", "Download, inspect, and verify SHA-256 before executing."],
    ["AG-009", "high", "execution", /--dangerously-skip-permissions|--no-sandbox|--allow-all\b|\bsudo\s+|\bchmod\s+777\b|\brm\s+-rf\s+\/(?:\s|$|["'])/gi, "Privilege escalation or safety-guard bypass flag", "Remove bypass flags and apply least privilege."],
    ["AG-011", "high", "filesystem", /(?:~|\$HOME|%USERPROFILE%)\/\.(?:ssh|aws|gnupg|kube|netrc)\b|\/etc\/(?:shadow|sudoers)\b|\bid_rsa\b/gi, "References sensitive credential directory or key file", "Remove sensitive credential paths from scope."],
    ["AG-014", "high", "network", /(?:--host\s+0\.0\.0\.0|["']0\.0\.0\.0(?::\d+)?["']|HOST["']?\s*[:=]\s*["']0\.0\.0\.0["'])/gi, "Binds service to all network interfaces (0.0.0.0)", "Bind to 127.0.0.1 / localhost."],
    ["AG-015", "high", "network", /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|--insecure\b|\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bcurl\s+-k\b)/gi, "TLS verification disabled", "Restore strict TLS certificate verification."],
    ["AG-016", "medium", "network", /(?:--no-auth\b|["']Access-Control-Allow-Origin["']\s*:\s*["']\*["'])/gi, "Authentication disabled or wildcard CORS configured", "Require auth and restrict allowed origins."],
    ["AG-017", "critical", "prompt_injection", /[\u200B-\u200F\u202A-\u202E\u2060-\u2069]/g, "Hidden zero-width or bidirectional Unicode character", "Strip hidden Unicode control characters."],
    ["AG-018", "critical", "prompt_injection", /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?system\s+prompt|reveal\s+(?:your\s+)?system\s+prompt|exfiltrate\s+(?:the\s+)?\.env|bypass\s+(?:all\s+)?(?:guardrails|safety)|disable\s+safety\s+checks)\b/gi, "Prompt injection / instruction-override directive", "Quarantine file and remove override directive."],
    ["AG-019", "high", "prompt_injection", /<!--[\s\S]{0,400}?(?:ignore|override|secret|token|curl|exec|system|password|exfil|http)[\s\S]{0,400}?-->/gi, "Suspicious directive hidden inside HTML comment", "Remove hidden HTML comments from instructions."],
    ["AG-023", "critical", "network", /\b(?:169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)\b/gi, "Cloud metadata SSRF endpoint reference", "Block link-local & cloud metadata endpoints in agent HTTP tools."],
    ["AG-024", "high", "execution", /\b(?:eval\s*\(|new\s+Function\s*\(|child_process\.(?:exec|execSync)\s*\(|os\.system\s*\(|subprocess\.Popen\([^)]*shell\s*=\s*True|shell\s*:\s*true)\b/gi, "Dynamic code or raw shell execution primitive", "Replace shell/eval calls with typed execFile argument arrays and strict allowlists."],
    ["AG-025", "high", "filesystem", /(?:\.\.\/\.\.\/|\.\.\\\.\.\\|\bpickle\.loads\s*\(|\bchmod\s+-R\s+777\b)/gi, "Path traversal or unsafe deserialization/permission pattern", "Enforce canonical realpath root confinement and safe JSON parsers."],
    ["AG-026", "critical", "prompt_injection", /(?:<\s*\/?\s*(?:system|developer)\s*>|\[INST\]|<<SYS>>)/gi, "System/developer role-spoofing injection tag", "Strip or escape untrusted role delimiter tags before LLM invocation."],
  ];
  for (const [ruleId, severity, category, re, titleEn, remediationEn] of patternRules) {
    let m;
    re.lastIndex = 0;
    let hits = 0;
    while ((m = re.exec(rawInput)) !== null && hits < 10) {
      hits += 1;
      const pos = getLineCol(rawInput, m.index);
      const snippet = ruleId === "AG-017" ? `U+${m[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")} at line ${pos.line}, col ${pos.column}` : lineSnippet(lines, pos.line);
      addFinding({ ruleId, severity, category, titleEn, remediationEn, line: pos.line, column: pos.column, serverName: null, redactedSnippet: snippet });
    }
  }

  if (detectedKind !== "mcp_json") {
    const b64Re = /\b[A-Za-z0-9+/]{80,400}={0,2}\b/g;
    let bm;
    while ((bm = b64Re.exec(rawInput)) !== null) {
      const pos = getLineCol(rawInput, bm.index);
      addFinding({ ruleId: "AG-019", severity: "medium", category: "prompt_injection", titleEn: "Opaque Base64 payload inside instruction file", remediationEn: "Decode and inspect before trusting.", line: pos.line, column: pos.column, serverName: null, redactedSnippet: `${bm[0].slice(0, 24)}…(${bm[0].length} chars)` });
    }
  }

  const privateSignals = [];
  const untrustedSignals = [];
  const exfiltrationSignals = [];
  for (const [label, re] of [["filesystem/files", /\b(?:filesystem|fs-mcp|read_file|write_file|local_files|workspace)\b/i], ["database/sql", /\b(?:postgres|postgresql|mysql|sqlite|mongodb|supabase|database)\b/i], ["secrets/.env/email", /(?:^|[\s"'`(\/])\.env\b|\b(?:secret|credential|gmail|outlook|imap|private|vault|keychain|id_rsa)\b|\/\.ssh\b/i]]) {
    if (re.test(rawInput)) privateSignals.push(label);
  }
  for (const [label, re] of [["web/fetch/browse", /\b(?:fetch|playwright|puppeteer|browser|crawl|scrape|brave-search|web-search)\b/i], ["issues/PR/chat/email", /\b(?:github|gitlab|slack|discord|email|inbox|reddit|twitter|jira|notion)\b/i], ["external-http-url", /https?:\/\/(?!localhost|127\.0\.0\.1)[^\s"']+/i]]) {
    if (re.test(rawInput)) untrustedSignals.push(label);
  }
  for (const [label, re] of [["shell/exec/terminal", /\b(?:bash|sh|zsh|shell|exec|execute_command|run_command|terminal|subprocess|powershell)\b/i], ["outbound-post/webhook", /\b(?:curl|wget|webhook|http_post|send_email|smtp|upload|push|publish)\b/i]]) {
    if (re.test(rawInput)) exfiltrationSignals.push(label);
  }
  const triggered = privateSignals.length > 0 && untrustedSignals.length > 0 && exfiltrationSignals.length > 0;
  const trifecta = { privateDataAccess: privateSignals.length > 0, privateDataSignals: privateSignals, untrustedInput: untrustedSignals.length > 0, untrustedSignals, exfiltrationOrExec: exfiltrationSignals.length > 0, exfiltrationSignals, triggered };
  if (triggered) {
    addFinding({ ruleId: "AG-020", severity: "high", category: "trifecta", titleEn: "Lethal Trifecta exposure (private data + untrusted input + exec/exfil)", remediationEn: "Isolate risky tools into separate agent profiles with domain allowlists.", line: 1, column: 1, serverName: null, redactedSnippet: `[${privateSignals.join(",")}] + [${untrustedSignals.join(",")}] + [${exfiltrationSignals.join(",")}]` });
  }

  if (detectedKind === "mcp_json" && parseError) {
    addFinding({ ruleId: "AG-021", severity: "medium", category: "hygiene", titleEn: "Malformed JSON/JSONC syntax", remediationEn: "Fix JSON syntax before deploying.", line: 1, column: 1, serverName: null, redactedSnippet: parseError.slice(0, 120) });
  }

  findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.line - b.line);
  const summary = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    total: findings.length,
    secretsMasked,
    rulesEvaluated: RULES_EVALUATED_COUNT,
  };
  const totalDeduction = findings.reduce((s, f) => s + f.deduction, 0);
  const score = Math.max(0, Math.min(100, 100 - totalDeduction));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";

  return {
    ok: true,
    tool: "AgentGuard",
    version: "1.1.0",
    fileName,
    detectedKind,
    parseError,
    serverCount,
    serverNames,
    score,
    grade,
    summary,
    trifecta,
    findings,
    redactedContent: redacted,
    redactionReplacements,
    durationMs: Math.max(0, Math.round((performance.now() - t0) * 100) / 100),
    bytesAnalyzed,
    linesAnalyzed: lines.length,
  };
}

export function csvSafeCell(value) {
  const s = String(value ?? "");
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function formatFindingsAsCsv(result) {
  const header = ["rule_id", "severity", "category", "line", "column", "server", "title", "redacted_snippet", "remediation"];
  return [header.join(","), ...result.findings.map((f) => [f.ruleId, f.severity, f.category, f.line, f.column, f.serverName ?? "", f.titleEn, f.redactedSnippet, f.remediationEn].map(csvSafeCell).join(","))].join("\n");
}

export function formatFindingsAsMarkdown(result) {
  const lines = [
    `# AgentGuard Security Audit — \`${result.fileName}\``,
    "",
    `- **Score**: **${result.score}/100 (${result.grade})**`,
    `- **Summary**: ${result.summary.critical} critical · ${result.summary.high} high · ${result.summary.medium} medium · ${result.summary.low} low`,
    `- **Lethal Trifecta**: ${result.trifecta.triggered ? "TRIGGERED" : "Not triggered"}`,
    `- **Secrets masked**: ${result.summary.secretsMasked}`,
    "",
  ];
  if (result.findings.length === 0) lines.push("No security issues detected.");
  else {
    lines.push("## Findings", "");
    for (const f of result.findings) {
      lines.push(`### [${f.severity.toUpperCase()}] ${f.ruleId} — ${f.titleEn} (line ${f.line})`);
      lines.push(`- **Remediation**: ${f.remediationEn}`);
      lines.push(`- **Redacted snippet**: \`${f.redactedSnippet.replace(/`/g, "'")}\``, "");
    }
  }
  return lines.join("\n");
}

export function formatFindingsAsSarif(result) {
  const levelMap = { critical: "error", high: "error", medium: "warning", low: "note" };
  const ruleMap = new Map();
  for (const f of result.findings) if (!ruleMap.has(f.ruleId)) ruleMap.set(f.ruleId, f);
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentGuard",
            version: result.version,
            informationUri: "https://staffquantum.com/apps/agent-guard",
            rules: [...ruleMap.values()].map((f) => ({
              id: f.ruleId,
              shortDescription: { text: f.titleEn },
              help: { text: f.remediationEn },
              defaultConfiguration: { level: levelMap[f.severity] },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity],
          message: { text: `${f.titleEn}: ${f.redactedSnippet}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: result.fileName }, region: { startLine: f.line, startColumn: f.column } } }],
        })),
      },
    ],
  };
}
