// Required-failure checks: representative missing defenses must be detected.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { join } from "node:path";

const directory = fileURLToPath(new URL(".", import.meta.url));
const source = readFileSync(new URL("./history.mjs", import.meta.url), "utf8");
const mutations = [
  ["signature equation", "assert(verify(null, canonical(payload), ctx.key, signature));", "", "none"],
  ["unique leaves", "value > 0n && !seen.has(leaf)", "value > 0n", "none"],
  ["nonzero leaves", "value > 0n && !seen.has(leaf)", "!seen.has(leaf)", "none"],
  ["leaf field range", "integer(leaf, FIELD - 1n)", "integer(leaf, FIELD)", "none"],
  ["nonempty Append", "batch.length > 0 && minted === old.minted", "minted === old.minted", "none"],
  ["safe integers", "assert(number <= max);", "", "counts"],
  ["checkpoint length", "n <= 10000n && count <= 10000n", "count <= 10000n", "counts"],
  ["checkpoint members", "n <= 10000n && count <= 10000n", "n <= 10000n", "counts"],
  ["entry limit", "entries.length <= 10000", "true", "entries"],
  ["leaf limit", "members <= issued && members <= 10000n", "members <= issued", "leaves"],
  ["byte guard", "Buffer.isBuffer(bytes) && bytes.length <= limit", "Buffer.isBuffer(bytes)", "bytes"],
  ["prime subgroup", "p.isTorsionFree()", "!p.isSmallOrder()", "none"],
  ["deployment cap", "/^[\\x20-\\x7e]{1,128}$/.test(deployment)", "true", "none"],
];
const temp = mkdtempSync(join(directory, ".history-mutants-"));
try {
  for (const [name, before, after, boundary] of mutations) {
    assert.equal(source.split(before).length, 2, `unique edit: ${name}`);
    const filename = join(temp, "history.mjs");
    writeFileSync(filename, source.replace(before, after));
    const result = spawnSync(process.execPath, ["check_history.mjs"], {
      cwd: directory, encoding: "utf8", timeout: 120000,
      env: { ...process.env, HISTORY_MODULE: pathToFileURL(filename).href, HISTORY_BOUNDARY: boundary }
    });
    assert(!result.error, `${name}: checker failed to execute: ${result.error}`);
    assert(result.status !== 0 && result.stderr.includes("ERR_ASSERTION"),
      `${name}: missing defense escaped detection or failed for a non-assertion reason\n${result.stdout}\n${result.stderr}`);
    console.log(`PASS required failure: ${name}`);
  }
} finally {
  rmSync(temp, { recursive: true, force: true });
}
console.log(`PASS history mutations: ${mutations.length}/${mutations.length} missing defenses detected`);
