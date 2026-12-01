// Local encryption only. No WebAuthn assertion, extension result, entropy or
// credential ID goes to a server. The default RP ID is the PWA's own hostname.
const aes = { name: "AES-GCM", length: 256 };
const usages = ["encrypt", "decrypt"];
const random = n => crypto.getRandomValues(new Uint8Array(n));
const version = 1;

function checkDeployment(d) {
  if (typeof d !== "string" || !d.length || d.length > 128 || /[^\x20-\x7e]/.test(d))
    throw new TypeError("Expected 1–128 printable ASCII characters");
}

function context(d, purpose) {
  return new TextEncoder().encode(JSON.stringify(["introducer/custody", version, d, purpose]));
}

function bytes(value, length) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length)
    throw new TypeError(`Expected Uint8Array of length ${length}`);
  return value;
}

function idBytes(id) {
  if (!(id instanceof ArrayBuffer) || !id.byteLength || id.byteLength > 1023)
    throw Error("Invalid credential ID");
  return new Uint8Array(id);
}

// Client capability only, never proof about the selected credential/provider.
export async function detectPRFSupport() {
  const pk = globalThis.PublicKeyCredential;
  if (!globalThis.isSecureContext || !pk || !navigator.credentials) return "unsupported";
  try {
    const capabilities = await pk.getClientCapabilities?.();
    if (typeof capabilities?.["extension:prf"] === "boolean")
      return capabilities["extension:prf"] ? "supported" : "unsupported";
  } catch { /* Older clients may not implement the probe. */ }
  return "unknown";
}

export class PRFAssertionRequired extends Error {
  constructor(credentialId) {
    super("Tap again to evaluate the registered passkey");
    this.name = "PRFAssertionRequired";
    this.credentialId = credentialId;
  }
}

async function register(d) {
  const credential = await navigator.credentials.create({ publicKey: {
    challenge: random(32), rp: { name: "Introducer" },
    user: { id: random(32), name: "local-custody", displayName: "Introducer custody" },
    pubKeyCredParams: [-7, -257].map(alg => ({ type: "public-key", alg })),
    authenticatorSelection: {
      userVerification: "required", residentKey: "required"
    },
    extensions: { prf: { eval: { first: context(d, "prf-input") } } }
  } });
  if (credential?.type !== "public-key") throw Error("No public-key credential");
  const prf = credential.getClientExtensionResults().prf;
  if (prf?.results?.first === undefined && prf?.enabled !== true)
    throw new DOMException("Selected credential lacks PRF", "NotSupportedError");
  idBytes(credential.rawId);
  // A get after an awaited create may lack transient activation on WebKit.
  if (prf?.results?.first === undefined) throw new PRFAssertionRequired(credential.rawId);
  return { id: credential.rawId, key: await deriveWrapKey(d, prf.results.first) };
}

async function assertionKey(d, id) {
  const expected = idBytes(id);
  const credential = await navigator.credentials.get({ publicKey: {
    challenge: random(32), userVerification: "required",
    allowCredentials: [{ type: "public-key", id }],
    extensions: { prf: { eval: { first: context(d, "prf-input") } } }
  } });
  if (credential?.type !== "public-key") throw Error("No assertion");
  const actual = idBytes(credential.rawId);
  if (actual.length !== expected.length || !actual.every((v, i) => v === expected[i]))
    throw Error("Wrong credential");
  const first = credential.getClientExtensionResults().prf?.results?.first;
  if (first === undefined) throw new DOMException("Assertion lacks PRF", "NotSupportedError");
  return deriveWrapKey(d, first);
}

function copyPRF(first) {
  if (!(first instanceof ArrayBuffer) && !ArrayBuffer.isView(first)) throw Error("Invalid PRF result");
  if (first.byteLength !== 32) throw Error("Expected 32 PRF bytes");
  const view = ArrayBuffer.isView(first)
    ? new Uint8Array(first.buffer, first.byteOffset, first.byteLength)
    : new Uint8Array(first);
  return view.slice(); // Wipe only our copy, never the authenticator's buffer.
}

async function deriveWrapKey(d, first) {
  const secret = copyPRF(first);
  try {
    const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey({
      name: "HKDF", hash: "SHA-256", salt: context(d, "hkdf-salt"), info: context(d, "aes-key")
    }, material, aes, false, usages);
  } finally { secret.fill(0); }
}

async function transaction(write, operation) {
  const db = await new Promise((resolve, reject) => {
    const req = indexedDB.open("introducer-custody-v1", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("records");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("records", write ? "readwrite" : "readonly",
        write ? { durability: "strict" } : undefined);
      // Some engines silently ignore transaction options. Never claim a durable save.
      if (write && tx.durability !== "strict") {
        tx.abort();
        reject(Error("Strict IndexedDB durability unavailable"));
        return;
      }
      const request = operation(tx.objectStore("records"));
      tx.oncomplete = () => resolve(request.result);
      tx.onabort = () => reject(tx.error ?? Error("Custody transaction aborted"));
      tx.onerror = () => {};
    });
  } finally { db.close(); }
}

const aead = (d, mode, iv) => ({
  name: "AES-GCM", iv: bytes(iv, 12), additionalData: context(d, `${mode}/entropy`), tagLength: 128
});

function readRecord(deployment) {
  return transaction(false, store => {
    const req = store.openCursor(IDBKeyRange.only(deployment));
    let out = { present: false, value: null };
    req.onsuccess = () => {
      const c = req.result;
      if (c) out = { present: true, value: c.value };
    };
    return { get result() { return out; } };
  });
}

export function storeEntropy(deployment, entropy, mode = "prf") {
  return store(deployment, entropy, mode);
}

export async function completePRFStore(deployment, entropy, credentialId) {
  // Snapshot the ID used for both the assertion and the persisted record.
  const id = idBytes(credentialId).slice().buffer;
  return store(deployment, entropy, "prf", id);
}

async function store(deployment, entropy, mode, credentialId) {
  checkDeployment(deployment);
  if (!["prf", "local"].includes(mode)) throw Error("Unknown custody mode");
  const plain = new Uint8Array(bytes(entropy, 16));
  try {
    const record = { version, mode, iv: random(12) };
    let key;
    if (mode === "local") {
      record.key = key = await crypto.subtle.generateKey(aes, false, usages);
    } else if (credentialId) {
      record.id = credentialId;
      key = await assertionKey(deployment, credentialId);
    } else {
      if ((await readRecord(deployment)).present) throw new DOMException("Custody already exists", "ConstraintError");
      const registration = await register(deployment);
      record.id = registration.id;
      key = registration.key;
    }
    record.ciphertext = bytes(new Uint8Array(await crypto.subtle.encrypt(
      aead(deployment, mode, record.iv), key, plain)), 32);
    // add (not put): even concurrent enrollment cannot overwrite a good record.
    await transaction(true, store => store.add(record, deployment));
  } finally { plain.fill(0); }
}

export async function unlockEntropy(deployment) {
  checkDeployment(deployment);
  const { present, value: r } = await readRecord(deployment);
  if (!present) throw Error("Custody missing; restore from cold backup");
  if (r?.version !== version || !["prf", "local"].includes(r.mode)) throw Error("Invalid custody record");
  const algorithm = aead(deployment, r.mode, r.iv);
  const ciphertext = bytes(r.ciphertext, 32);
  const key = r.mode === "prf" ? await assertionKey(deployment, r.id) : r.key;
  if (!(key instanceof CryptoKey) || key.type !== "secret" || key.extractable ||
      key.algorithm.name !== aes.name || key.algorithm.length !== 256 ||
      !usages.every(usage => key.usages.includes(usage))) throw Error("Invalid wrap key");
  // AEAD failure, denied UV or missing PRF never changes the record.
  return bytes(new Uint8Array(await crypto.subtle.decrypt(algorithm, key, ciphertext)), 16);
}

export async function clearCustody(deployment) {
  checkDeployment(deployment);
  await transaction(true, store => store.delete(deployment));
}
