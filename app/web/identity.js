import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { Identity } from "@semaphore-protocol/identity";
import { commitment } from "./history.js";
export const normalize = s => s.normalize("NFKD").trim().toLowerCase().replace(/\s+/gu, " ");
export function newPhrase() {
  if (!globalThis.crypto?.subtle) throw Error("Secure-context cryptography unavailable");
  return entropyToMnemonic(crypto.getRandomValues(new Uint8Array(16)), wordlist);
}
export function entropy(phrase) {
  const p = normalize(phrase);
  if (!/^[a-z]+(?: [a-z]+){11}$/.test(p)) throw Error("Enter exactly twelve English words");
  const bytes = mnemonicToEntropy(p, wordlist);
  if (bytes.length !== 16) throw Error("Wrong entropy length");
  return bytes;
}
export async function derive(phrase, deployment) {
  const bytes = entropy(phrase);
  try { return await deriveFromEntropy(bytes, deployment); }
  finally { bytes.fill(0); }
}
export async function deriveFromEntropy(entropyBytes, deployment) {
  if (!(entropyBytes instanceof Uint8Array) || entropyBytes.byteLength !== 16)
    throw new TypeError("Expected 16 bytes of entropy");
  if (!globalThis.crypto?.subtle) throw Error("Secure-context cryptography unavailable");
  if (!/^[\x20-\x7e]{1,128}$/.test(deployment)) throw Error("Invalid deployment");
  const encode = s => new TextEncoder().encode(s);
  const material = await crypto.subtle.importKey("raw", entropyBytes, "HKDF", false, ["deriveBits"]);
  const salt = await crypto.subtle.digest("SHA-256", encode("introducer/hkdf/v1"));
  const key = new Uint8Array(await crypto.subtle.deriveBits({
    name: "HKDF", hash: "SHA-256", salt, info: encode(JSON.stringify([deployment, "membership", 1]))
  }, material, 256));
  if (key.length !== 32) throw Error("Wrong identity input length");
  return commitment(new Identity(key).commitment.toString());
}
