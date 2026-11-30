import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { trust, evaluate, checkpoint } from "../../interop/history.mjs";
const value = JSON.parse(readFileSync(0, "utf8"));
const ctx = trust(Buffer.from(value.manifest), value.fingerprint);
const result = evaluate(ctx, Buffer.from(value.history), Buffer.from(value.checkpoint),
  null, null, null, Buffer.from(JSON.stringify(value.members)));
assert.equal(result.status, "advanced");
assert.equal(checkpoint(ctx, Buffer.from(value.checkpoint)).id, value.checkpointId);
console.log("PASS Rust snapshot → reviewed JS verifier");
