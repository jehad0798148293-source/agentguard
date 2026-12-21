import fs from "node:fs";
import path from "node:path";
import { analyzeAgentConfig } from "../src/core.mjs";

const risky = fs.readFileSync(path.resolve(import.meta.dirname, "../examples/risky-mcp.json"), "utf8");
const skill = fs.readFileSync(path.resolve(import.meta.dirname, "../examples/risky-SKILL.md"), "utf8");
const big = risky.repeat(100).slice(0, 100 * 1024);

const N = 200;
const t0 = performance.now();
for (let i = 0; i < N; i++) {
  analyzeAgentConfig(risky, { fileName: "risky-mcp.json" });
  analyzeAgentConfig(skill, { fileName: "SKILL.md" });
}
const dt = performance.now() - t0;

const t1 = performance.now();
const rBig = analyzeAgentConfig(big, { fileName: "large-100kb.json" });
const dtBig = performance.now() - t1;

console.log(JSON.stringify({
  iterations: N * 2,
  totalMs: Number(dt.toFixed(2)),
  avgPerScanMs: Number((dt / (N * 2)).toFixed(3)),
  large100kbMs: Number(dtBig.toFixed(2)),
  large100kbFindings: rBig.summary?.total ?? 0,
}, null, 2));
