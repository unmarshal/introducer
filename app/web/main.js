import "./style.css";
import { trust, evaluate } from "./history.js";
import { newPhrase, entropy, deriveFromEntropy } from "./identity.js";
import { storeEntropy, completePRFStore, PRFAssertionRequired, unlockEntropy, clearCustody } from "./custody.js";
import { loadPin, savePin, bindTrust } from "./pins.js";
const $ = id => document.getElementById(id);
const API_ORIGIN = (import.meta.env.VITE_API_ORIGIN ?? "").replace(/\/$/, "");
const api = (path, options) => fetch(API_ORIGIN + path, {
  credentials: "omit", ...(API_ORIGIN && { mode: "cors", redirect: "error" }), ...options
});
let ctx = null, generated = null, own = null, busy = false;
let confirmedEntropy = null, pendingCredentialId = null;
function forgetConfirmed() {
  confirmedEntropy?.fill(0); confirmedEntropy = null; pendingCredentialId = null;
}
function forgetGenerated() {
  generated?.fill(0); generated = null;
  $("phrase").textContent = ""; $("phrase").hidden = true; $("hide").hidden = true;
}
const status = text => { $("status").textContent = text; };
function controls() {
  $("generate").disabled = busy || !ctx;
  $("trust").disabled = busy;
  $("confirm").disabled = busy || !ctx || !$("phrase").hidden;
  for (const id of ["redeem", "verify"]) $(id).disabled = busy || !own || !ctx;
  $("cancel").disabled = busy || !ctx;
  $("unlockCustody").disabled = $("clearCustody").disabled = busy || !ctx;
  $("saveLocal").disabled = $("savePrf").disabled = busy || !ctx || !own || !confirmedEntropy;
  $("completePrf").hidden = !pendingCredentialId;
  $("completePrf").disabled = $("savePrf").disabled || !pendingCredentialId;
}
function action(id, fn) {
  $(id).onclick = async () => {
    if (busy) return;
    busy = true; controls();
    try { await fn(); } catch (error) { status(`Error: ${error.message}`); }
    finally { busy = false; controls(); }
  };
}
async function snapshot() {
  const response = await api("/api/history", { cache: "no-store" });
  if (!response.ok) throw Error("History unavailable");
  const text = await response.text();
  if (text.length > 12 * 1024 * 1024) throw Error("History response too large");
  return JSON.parse(text);
}
function displayed() {
  const id = $("displayId").value.trim(), checkpoint = $("displayCheckpoint").value.trim();
  if (!id && !checkpoint) return null;
  if (!id || !checkpoint) throw Error("Supply both displayed checkpoint ID and envelope");
  return { id, checkpoint };
}
async function verifyMembership() {
  $("forkEvidence").hidden = true; $("evidence").textContent = "";
  const bundle = await snapshot();
  // Re-validate manifest against the fixed external fingerprint every time.
  trust(bundle.manifest, ctx.f);
  for (let attempt = 0; attempt < 4; attempt++) {
    let pin, storageError = null;
    try { pin = await loadPin(ctx.d); }
    catch (e) {
      if (e.name === "PinInvalidError") throw e;
      pin = null; storageError = e;
    }
    if (pin !== null && (typeof pin !== "object" || pin.fingerprint !== ctx.f ||
      !(pin.checkpoint === null || typeof pin.checkpoint === "string"))) throw Error("Stored trust/pin conflict; explicit recovery required");
    const result = evaluate(ctx, bundle, pin?.checkpoint ?? null, displayed(), own);
    if (!["advanced", "same"].includes(result.status)) {
      if (result.evidence) {
        $("evidence").textContent = JSON.stringify(result.evidence, null, 2);
        $("forkEvidence").hidden = false;
      }
      throw Error(`History rejected: ${result.status}`);
    }
    let persistence = "not persisted";
    if (!storageError) {
      let saved;
      try {
        saved = await savePin(ctx.d, ctx.f, pin, result);
      } catch (e) { storageError = e; }
      if (saved === "retry") continue;
      if (saved === "trust-conflict" || saved === "pin-invalid") throw Error("Stored trust/pin changed; explicit recovery required");
      if (saved) persistence = saved === "same" ? "pin unchanged" : "pin persisted";
    }
    const freshness = result.displayedConfirmed
      ? `displayed checkpoint confirmed${result.included ? (result.includedAtDisplay
        ? "; included at displayed checkpoint" : "; included only in a later checkpoint") : ""}`
      : "final-event freshness not checked";
    status(`${result.included ? "Enrollment complete: verified sealed inclusion" : "Not yet sealed: no verified inclusion"}. ${persistence}; ${freshness}${storageError ? ` (${storageError.message}; no cross-session rollback protection)` : ""}.`);
    return;
  }
  throw Error("Pin changed repeatedly; retry verification");
}
action("trust", async () => {
  forgetConfirmed(); forgetGenerated(); own = null;
  $("phraseInput").value = ""; $("commitment").textContent = ""; ctx = null;
  const bundle = await snapshot(), candidate = trust(bundle.manifest, $("fingerprint").value.trim());
  let stored;
  try { stored = await loadPin(candidate.d); }
  catch (e) { if (e.name === "PinInvalidError") throw e; stored = null; }
  if (stored && (stored.fingerprint !== candidate.f ||
    !(stored.checkpoint === null || typeof stored.checkpoint === "string")))
    throw Error("Stored deployment trust conflicts; explicit recovery required");
  if (stored && stored.checkpoint !== null && evaluate(candidate, bundle, stored.checkpoint).status === "pin-invalid")
    throw Error("Stored pin is corrupt; explicit recovery required");
  let binding;
  try { binding = await bindTrust(candidate.d, candidate.f); }
  catch { binding = "not-persisted"; }
  if (binding === "trust-conflict") throw Error("Concurrent deployment trust conflict");
  ctx = candidate; $("deployment").textContent = candidate.d;
  status(`Manifest authenticated${binding === "not-persisted" ? " (trust not persisted)" : ""}. Generate a phrase or restore an existing one.`);
});
action("generate", async () => {
  forgetConfirmed(); forgetGenerated();
  const phrase = newPhrase(); generated = entropy(phrase); own = null;
  $("phrase").textContent = phrase; $("phrase").hidden = false; $("hide").hidden = false;
  $("phraseInput").value = ""; $("commitment").textContent = "";
  status("Save all twelve words, then hide them and re-enter.");
});
action("hide", async () => {
  $("phrase").textContent = ""; $("phrase").hidden = true; $("hide").hidden = true;
  status("Re-enter the saved phrase; checksum validation alone is not confirmation.");
});
action("confirm", async () => {
  if (!$("phrase").hidden) throw Error("Hide the displayed phrase first");
  const entered = entropy($("phraseInput").value);
  try {
    if (generated && !generated.every((v, i) => v === entered[i])) throw Error("Phrase does not match generated identity");
    own = await deriveFromEntropy(entered, ctx.d);
    forgetConfirmed(); confirmedEntropy = entered;
  } finally { if (confirmedEntropy !== entered) entered.fill(0); }
  forgetGenerated(); $("phraseInput").value = ""; $("commitment").textContent = `Commitment: ${own}`;
  status("Identity ready. Redeem a code, or verify an existing sealed membership.");
});
function saved() {
  forgetConfirmed();
  status("Identity saved on this device.");
}
action("savePrf", async () => {
  pendingCredentialId = null;
  try { await storeEntropy(ctx.d, confirmedEntropy, "prf"); }
  catch (error) {
    if (!(error instanceof PRFAssertionRequired)) throw error;
    pendingCredentialId = error.credentialId;
    status(error.message); return;
  }
  saved();
});
action("completePrf", async () => {
  await completePRFStore(ctx.d, confirmedEntropy, pendingCredentialId); saved();
});
action("saveLocal", async () => {
  await storeEntropy(ctx.d, confirmedEntropy, "local"); saved();
});
action("unlockCustody", async () => {
  const bytes = await unlockEntropy(ctx.d);
  try { own = await deriveFromEntropy(bytes, ctx.d); }
  finally { bytes.fill(0); }
  forgetGenerated(); forgetConfirmed(); $("phraseInput").value = "";
  $("commitment").textContent = `Commitment: ${own}`;
  status("Identity unlocked. Redeem a code, or verify an existing sealed membership.");
});
action("clearCustody", async () => {
  await clearCustody(ctx.d); forgetConfirmed(); status("Saved identity cleared.");
});
action("redeem", async () => {
  const code = $("code").value.trim();
  if (!/^[0-9a-f]{32}$/.test(code)) throw Error("Invalid invitation encoding");
  let response;
  try {
    response = await api("/api/redeem", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, commitment: own }) });
  } catch { throw Error("Redemption outcome uncertain; retry the same code and identity"); }
  if (!response.ok) throw Error(response.status >= 500
    ? "Redemption outcome uncertain; retry the same code and identity" : "Malformed redemption request rejected");
  let result;
  try {
    result = await response.json();
    if (!["accepted", "already-enrolled", "used", "invalid"].includes(result?.result))
      throw Error("Unexpected result");
  } catch { throw Error("Redemption outcome uncertain; retry the same code and identity"); }
  status(`Redemption: ${result.result}. This reply does not confirm sealed inclusion.`);
});
action("cancel", async () => {
  const response = await api("/api/cancel", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: $("code").value.trim() }) });
  if (!response.ok) throw Error("Cancellation request failed");
  status("Cancellation request processed; no invitation status disclosed.");
});
action("verify", verifyMembership);
// Extract once; never put either secret or fragment into telemetry or requests.
const fragment = new URLSearchParams(location.hash.slice(1));
$("fingerprint").value = fragment.get("f") ?? "";
$("code").value = fragment.get("code") ?? "";
history.replaceState(null, "", location.pathname + location.search);
controls();
