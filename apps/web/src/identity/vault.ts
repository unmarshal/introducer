import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";

const encoder = new TextEncoder();
const MAX_BACKUP_BYTES = 16_384;
const FORMAT = "introducer-vault";
const ALGORITHM = "HKDF-SHA256/AES-256-GCM";

export interface Identity {
  deploymentId: string;
  id: string;
  publicKey: string;
  // Runtime key handle only; never render or persist this object.
  signingKey: CryptoKey;
}

export interface Backup {
  format: typeof FORMAT;
  version: 1;
  deploymentId: string;
  algorithm: typeof ALGORITHM;
  salt: string;
  nonce: string;
  ciphertext: string;
}

interface Header extends Omit<Backup, "ciphertext"> {}

function encode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

function decode(value: unknown, length?: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || value.length > MAX_BACKUP_BYTES) {
    throw new Error("Invalid backup encoding.");
  }
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  } catch {
    throw new Error("Invalid backup encoding.");
  }
  if (encode(bytes) !== value || (length !== undefined && bytes.length !== length)) {
    throw new Error("Invalid backup encoding.");
  }
  return bytes;
}

export function normalizePhrase(phrase: string): string {
  return phrase.normalize("NFKD").toLowerCase()
    .replace(/(^|\s)\d{1,2}[.)]\s*/gu, "$1")
    .trim().split(/\s+/u).join(" ");
}

function recoveryEntropy(phrase: string): Uint8Array<ArrayBuffer> {
  const normalized = normalizePhrase(phrase);
  if (normalized.split(" ").length !== 12) {
    throw new Error("Enter all 12 recovery words in order.");
  }
  try {
    return new Uint8Array(mnemonicToEntropy(normalized, wordlist));
  } catch {
    throw new Error("The recovery phrase is not valid. Check the words and their order.");
  }
}

async function wrappingKey(
  phrase: string,
  deploymentId: string,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const entropy = recoveryEntropy(phrase);
  try {
    const material = await crypto.subtle.importKey("raw", entropy, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info: encoder.encode(JSON.stringify(["introducer-vault-wrap", 1, deploymentId])),
      },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    entropy.fill(0);
  }
}

function assertDeployment(id: string): void {
  if (!id || id.length > 256 || id.trim() !== id) {
    throw new Error("Invalid deployment ID.");
  }
}

async function identityId(deploymentId: string, publicKey: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(JSON.stringify(["introducer-membership-key", 1, deploymentId, publicKey])),
  );
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Creates key material, not an issued membership credential. No network/storage access. */
export async function createVault(deploymentId: string): Promise<{
  identity: Identity;
  phrase: string;
  backup: Backup;
}> {
  assertDeployment(deploymentId);
  const entropy = crypto.getRandomValues(new Uint8Array(16));
  const phrase = entropyToMnemonic(entropy, wordlist);
  entropy.fill(0);
  const keys = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const privateBytes = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keys.privateKey));
  try {
    const publicKey = encode(new Uint8Array(await crypto.subtle.exportKey("spki", keys.publicKey)));
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const header: Header = {
      format: FORMAT,
      version: 1,
      deploymentId,
      algorithm: ALGORITHM,
      salt: encode(salt),
      nonce: encode(nonce),
    };
    const wrapping = await wrappingKey(phrase, deploymentId, salt);
    const plaintext = encoder.encode(JSON.stringify({
      version: 1,
      deploymentId,
      keyAlgorithm: "ECDSA-P256",
      publicKey,
      privateKey: encode(privateBytes),
    }));
    try {
      const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: encoder.encode(JSON.stringify(header)), tagLength: 128 },
        wrapping,
        plaintext,
      );
      const signingKey = await crypto.subtle.importKey(
        "pkcs8", privateBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
      );
      return {
        phrase,
        backup: { ...header, ciphertext: encode(new Uint8Array(ciphertext)) },
        identity: { deploymentId, publicKey, id: await identityId(deploymentId, publicKey), signingKey },
      };
    } finally {
      plaintext.fill(0);
    }
  } finally {
    privateBytes.fill(0);
  }
}

export function serializeBackup(backup: Backup): string {
  return JSON.stringify(backup, null, 2);
}

/** All metadata is authenticated; unknown formats are rejected, never guessed. */
export async function restoreVault(
  serialized: string,
  phrase: string,
  expectedDeploymentId: string,
): Promise<Identity> {
  assertDeployment(expectedDeploymentId);
  if (encoder.encode(serialized).length > MAX_BACKUP_BYTES) {
    throw new Error("Backup is too large.");
  }
  let input;
  try {
    input = JSON.parse(serialized);
  } catch {
    throw new Error("Choose a valid Introducer backup JSON file.");
  }
  if (!input || input.format !== FORMAT || input.version !== 1 || input.algorithm !== ALGORITHM) {
    throw new Error("Unsupported backup format or version.");
  }
  if (input.deploymentId !== expectedDeploymentId) {
    throw new Error("This backup belongs to a different community.");
  }
  const salt = decode(input.salt, 32);
  const nonce = decode(input.nonce, 12);
  const ciphertext = decode(input.ciphertext);
  const header: Header = {
    format: FORMAT,
    version: 1,
    deploymentId: expectedDeploymentId,
    algorithm: ALGORITHM,
    salt: input.salt,
    nonce: input.nonce,
  };
  const key = await wrappingKey(phrase, expectedDeploymentId, salt);
  let plaintext: Uint8Array<ArrayBuffer>;
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: encoder.encode(JSON.stringify(header)), tagLength: 128 },
      key,
      ciphertext,
    ));
  } catch {
    throw new Error("Could not unlock this backup. The phrase is wrong or the backup was modified.");
  }
  try {
    const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
    if (payload.version !== 1 || payload.deploymentId !== expectedDeploymentId ||
        payload.keyAlgorithm !== "ECDSA-P256") {
      throw new Error("Invalid identity inside backup.");
    }
    const privateBytes = decode(payload.privateKey);
    let signingKey: CryptoKey;
    try {
      signingKey = await crypto.subtle.importKey(
        "pkcs8", privateBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
      );
    } finally {
      privateBytes.fill(0);
    }
    const publicKey = await crypto.subtle.importKey(
      "spki", decode(payload.publicKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"],
    );
    // Reject an internally inconsistent keypair rather than displaying the wrong identity.
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signingKey, challenge);
    if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, signature, challenge)) {
      throw new Error("Backup contains mismatched identity keys.");
    }
    return {
      deploymentId: expectedDeploymentId,
      publicKey: payload.publicKey,
      id: await identityId(expectedDeploymentId, payload.publicKey),
      signingKey,
    };
  } finally {
    plaintext.fill(0);
  }
}
