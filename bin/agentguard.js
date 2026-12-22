#!/usr/bin/env node
/**
 * AgentGuard CLI v1.1.0 — Local zero-dependency MCP & AI agent config security auditor.
 * Zero uploads. Zero network calls. Safe symlink handling.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  MAX_INPUT_BYTES,
  analyzeAgentConfig,
  formatFindingsAsCsv,
  formatFindingsAsMarkdown,
  formatFindingsAsSarif,
} from "../src/core.mjs";

const VERSION = "1.1.0";
const SEVERITY_ORDER = { none: -1, critical: 0, high: 1, medium: 2, low: 3 };
const SCAN_EXTS = new Set([".json", ".jsonc", ".md", ".txt", ".cursorrules", ".windsurfrules"]);
const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "coverage", "__pycache__"]);

function printHelp() {
  console.log(`AgentGuard v${VERSION} — Zero-upload MCP & AI Agent Config Security Auditor

Usage:
  agentguard scan <file|dir|-> [options]
  agentguard init-ci                  Write .github/workflows/agentguard.yml (GitHub Code Scanning)

Options:
  --format <text|json|sarif|md|csv>   Output format (default: text)
  --fail-on <critical|high|medium|low|none>
                                      Exit 1 if any finding >= severity (default: high)
  --redact <output-file>              Write redacted copy (single-file mode only)
  --out <report-file>                 Write formatted report to file instead of stdout
  --max-bytes <bytes>                 Max bytes per file (default: ${MAX_INPUT_BYTES}, max: 2097152)
  --baseline <file>                   Ignore findings already accepted in this baseline file (CI adoption)
  --write-baseline <file>             Record all current findings as accepted, then exit 0
  --version                          Show version
  --help                              Show this help

Examples:
  agentguard scan ./examples/risky-mcp.json
  agentguard scan ./examples/risky-mcp.json --redact ./safe.json --fail-on critical
  agentguard scan ./configs/ --format sarif --out report.sarif
  cat claude_desktop_config.json | agentguard scan - --format json
  agentguard scan .claude/settings.json
  agentguard scan . --baseline .agentguard-baseline.json --fail-on high
`);
}

function parseArgs(argv) {
  const args = { cmd: null, target: null, format: "text", failOn: "high", redact: null, out: null, maxBytes: MAX_INPUT_BYTES, baseline: null, writeBaseline: null };
  let i = 0;
  if (argv[0] === "--help" || argv[0] === "-h" || argv.length === 0) return { help: true };
  if (argv[0] === "--version" || argv[0] === "-v") return { version: true };
  if (argv[0] === "init-ci") return { initCi: true };
  if (argv[0] === "scan") {
    args.cmd = "scan";
    args.target = argv[1] && !argv[1].startsWith("--") ? argv[1] : null;
    i = args.target ? 2 : 1;
  } else {
    args.cmd = "scan";
    args.target = argv[0];
    i = 1;
  }
  while (i < argv.length) {
    const flag = argv[i];
    if (flag === "--help" || flag === "-h") return { help: true };
    if (flag === "--version" || flag === "-v") return { version: true };
    if (flag === "--format") args.format = String(argv[++i] ?? "text").toLowerCase();
    else if (flag === "--fail-on") args.failOn = String(argv[++i] ?? "high").toLowerCase();
    else if (flag === "--redact") args.redact = argv[++i] ?? null;
    else if (flag === "--out") args.out = argv[++i] ?? null;
    else if (flag === "--baseline") args.baseline = argv[++i] ?? null;
    else if (flag === "--write-baseline") args.writeBaseline = argv[++i] ?? null;
    else if (flag === "--max-bytes") args.maxBytes = Math.min(2 * 1024 * 1024, Math.max(1024, Number(argv[++i]) || MAX_INPUT_BYTES));
    else throw new Error(`Unknown option: ${flag}`);
    i++;
  }
  if (!["text", "json", "sarif", "md", "csv"].includes(args.format)) throw new Error(`Unsupported --format: ${args.format}`);
  if (!(args.failOn in SEVERITY_ORDER)) throw new Error(`Unsupported --fail-on: ${args.failOn}`);
  if (!args.target) throw new Error("Missing target file, directory, or '-' for stdin.");
  return args;
}

function collectFiles(targetPath, baseRoot) {
  const out = [];
  const stat = fs.lstatSync(targetPath);
  if (stat.isSymbolicLink()) return out; // security: skip symlinks to avoid escaping scan root
  if (stat.isFile()) return [targetPath];
  if (!stat.isDirectory()) return out;
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(targetPath, entry.name);
    const resolved = path.resolve(full);
    if (!resolved.startsWith(baseRoot)) continue;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      out.push(...collectFiles(full, baseRoot));
    } else if (entry.isFile()) {
      const lower = entry.name.toLowerCase();
      const ext = path.extname(lower);
      if (SCAN_EXTS.has(ext) || lower === ".cursorrules" || lower === ".windsurfrules") {
        out.push(full);
      }
    }
  }
  return out.slice(0, 200);
}

function formatText(results) {
  const lines = [];
  for (const r of results) {
    lines.push(`=== ${r.fileName} | Score: ${r.score}/100 (${r.grade}) | Trifecta: ${r.trifecta.triggered ? "TRIGGERED" : "ok"} | ${r.durationMs}ms ===`);
    if (r.findings.length === 0) {
      lines.push("  [PASS] No security issues detected.");
    } else {
      for (const f of r.findings) {
        lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} line ${f.line}:${f.column} — ${f.titleEn}`);
        lines.push(`    snippet: ${f.redactedSnippet}`);
        lines.push(`    fix:     ${f.remediationEn}`);
      }
    }
    lines.push("");
  }
  return lines.join("\n");
}

function shouldFail(results, failOn) {
  const threshold = SEVERITY_ORDER[failOn];
  if (threshold < 0) return false;
  for (const r of results) {
    for (const f of r.findings) {
      if (SEVERITY_ORDER[f.severity] <= threshold) return true;
    }
  }
  return false;
}

// Baseline = accepted findings, keyed by rule + file + snippet (not line numbers, so edits elsewhere don't break it).
function fingerprint(fileName, f) {
  return crypto.createHash("sha256").update(`${f.ruleId}|${fileName.replace(/\\/g, "/")}|${f.redactedSnippet}`).digest("hex").slice(0, 24);
}

const CI_WORKFLOW = `name: AgentGuard
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  agentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: jehad0798148293-source/agentguard@v1
        with:
          path: .
          fail-on: high
`;

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }
  if (opts.initCi) {
    const wf = path.resolve(".github/workflows/agentguard.yml");
    if (fs.existsSync(wf)) {
      console.error(`Exists, not overwritten: ${wf}`);
      process.exit(2);
    }
    fs.mkdirSync(path.dirname(wf), { recursive: true });
    fs.writeFileSync(wf, CI_WORKFLOW, "utf8");
    console.log(`Wrote ${path.relative(process.cwd(), wf)} — commit it to scan every pull request.`);
    process.exit(0);
  }

  const results = [];
  if (opts.target === "-") {
    const raw = fs.readFileSync(0, "utf8");
    const r = analyzeAgentConfig(raw, { fileName: "stdin", maxBytes: opts.maxBytes });
    if (!r.ok) {
      console.error(`Error: ${r.errorEn}`);
      process.exit(2);
    }
    results.push(r);
  } else {
    const resolvedTarget = path.resolve(opts.target);
    if (!fs.existsSync(resolvedTarget)) {
      console.error(`Error: Target not found: ${opts.target}`);
      process.exit(2);
    }
    const baseRoot = fs.statSync(resolvedTarget).isDirectory() ? resolvedTarget : path.dirname(resolvedTarget);
    const files = collectFiles(resolvedTarget, baseRoot);
    if (files.length === 0) {
      console.error("Error: No scannable config or instruction files found.");
      process.exit(2);
    }
    const own = new Set([opts.baseline, opts.writeBaseline, opts.out].filter(Boolean).map((p) => path.resolve(p)));
    for (const file of files) {
      if (own.has(path.resolve(file)) || /(?:^|[\\/])\.agentguard-baseline\.json$|\.sarif$/i.test(file)) continue; // never scan our own outputs
      const raw = fs.readFileSync(file, "utf8");
      if (/^\s*\{\s*"tool"\s*:\s*"AgentGuard"/.test(raw)) continue;
      const relName = path.relative(process.cwd(), file) || path.basename(file);
      const r = analyzeAgentConfig(raw, { fileName: relName, maxBytes: opts.maxBytes });
      if (!r.ok) {
        console.error(`Skipping ${relName}: ${r.errorEn}`);
        continue;
      }
      results.push(r);
    }
  }

  if (results.length === 0) {
    console.error("Error: No files could be analyzed.");
    process.exit(2);
  }

  if (opts.writeBaseline) {
    const accepted = results.flatMap((r) => r.findings.map((f) => ({ id: fingerprint(r.fileName, f), rule: f.ruleId, file: r.fileName, title: f.titleEn })));
    fs.writeFileSync(path.resolve(opts.writeBaseline), JSON.stringify({ tool: "AgentGuard", version: VERSION, accepted }, null, 2) + "\n", "utf8");
    console.log(`Baseline written: ${accepted.length} accepted finding(s) -> ${opts.writeBaseline}`);
    process.exit(0);
  }
  if (opts.baseline) {
    let ids;
    try {
      ids = new Set((JSON.parse(fs.readFileSync(path.resolve(opts.baseline), "utf8")).accepted ?? []).map((a) => a.id));
    } catch (err) {
      console.error(`Error: cannot read baseline ${opts.baseline}: ${err.message}`);
      process.exit(2);
    }
    let suppressed = 0;
    for (const r of results) {
      const keep = r.findings.filter((f) => !ids.has(fingerprint(r.fileName, f)));
      suppressed += r.findings.length - keep.length;
      r.findings = keep;
    }
    if (suppressed) console.error(`Baseline: ${suppressed} accepted finding(s) suppressed.`);
  }

  if (opts.redact) {
    if (results.length !== 1) {
      console.error("Error: --redact requires a single input file or stdin.");
      process.exit(2);
    }
    fs.writeFileSync(path.resolve(opts.redact), results[0].redactedContent, { encoding: "utf8", mode: 0o600 });
  }

  let output = "";
  if (opts.format === "text") {
    output = formatText(results);
  } else if (opts.format === "json") {
    output = JSON.stringify(results.length === 1 ? results[0] : results, null, 2);
  } else if (opts.format === "md") {
    output = results.map((r) => formatFindingsAsMarkdown(r)).join("\n\n");
  } else if (opts.format === "csv") {
    output = results.map((r) => formatFindingsAsCsv(r)).join("\n");
  } else if (opts.format === "sarif") {
    const mergedRuns = results.flatMap((r) => formatFindingsAsSarif(r).runs);
    output = JSON.stringify(
      {
        $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        version: "2.1.0",
        runs: mergedRuns,
      },
      null,
      2,
    );
  }

  if (opts.out) {
    fs.writeFileSync(path.resolve(opts.out), output, "utf8");
  } else {
    process.stdout.write(output.endsWith("\n") ? output : `${output}\n`);
  }

  process.exit(shouldFail(results, opts.failOn) ? 1 : 0);
}

main();
