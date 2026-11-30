import { describe, expect, it } from "vitest";
import { createVault, restoreVault, serializeBackup } from "../src/identity/vault";

const deployment = "introducer:test-community";

describe("browser identity vault", () => {
  it("restores the same identity and can sign with a non-extractable key", async () => {
    const created = await createVault(deployment);
    expect(created.phrase.split(" ")).toHaveLength(12);
    const restored = await restoreVault(
      serializeBackup(created.backup),
      `  ${created.phrase.toUpperCase().replaceAll(" ", "\n")}  `,
      deployment,
    );
    expect(restored.id).toBe(created.identity.id);
    expect(restored.publicKey).toBe(created.identity.publicKey);
    expect(restored.signingKey.extractable).toBe(false);
    const challenge = new TextEncoder().encode("membership possession challenge");
    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, restored.signingKey, challenge,
    );
    const publicBytes = Uint8Array.from(atob(created.identity.publicKey), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "spki", publicBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"],
    );
    expect(await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, signature, challenge,
    )).toBe(true);
  });

  it("rejects another valid phrase, invalid words, and a different deployment", async () => {
    const created = await createVault(deployment);
    const other = await createVault(deployment);
    const backup = serializeBackup(created.backup);
    await expect(restoreVault(backup, other.phrase, deployment)).rejects.toThrow("Could not unlock");
    await expect(restoreVault(backup, "wrong phrase", deployment)).rejects.toThrow("12 recovery words");
    await expect(restoreVault(backup, Array(12).fill("notaword").join(" "), deployment))
      .rejects.toThrow("not valid");
    await expect(restoreVault(backup, created.phrase, "another-community"))
      .rejects.toThrow("different community");
    const relabeled = { ...created.backup, deploymentId: "another-community" };
    await expect(restoreVault(serializeBackup(relabeled), created.phrase, "another-community"))
      .rejects.toThrow("Could not unlock");
  });

  it("restores numbered phrases copied into secure notes", async () => {
    const created = await createVault(deployment);
    for (const punctuation of [".", ")"]) {
      const numbered = created.phrase.split(" ")
        .map((word, index) => `${index + 1}${punctuation} ${word}`).join("\n");
      const restored = await restoreVault(serializeBackup(created.backup), numbered, deployment);
      expect(restored.id).toBe(created.identity.id);
    }
  });

  it("authenticates ciphertext, nonce and salt", async () => {
    const created = await createVault(deployment);
    for (const field of ["ciphertext", "nonce", "salt"] as const) {
      const backup = { ...created.backup };
      const bytes = Uint8Array.from(atob(backup[field]), (c) => c.charCodeAt(0));
      bytes[0] ^= 1;
      backup[field] = btoa(String.fromCharCode(...bytes));
      await expect(restoreVault(serializeBackup(backup), created.phrase, deployment))
        .rejects.toThrow("Could not unlock");
    }
  });

  it("rejects unsupported, malformed and oversized backups", async () => {
    const created = await createVault(deployment);
    for (const invalid of ["null", "{}", "{", JSON.stringify({ ...created.backup, version: 2 })]) {
      await expect(restoreVault(invalid, created.phrase, deployment)).rejects.toThrow();
    }
    await expect(restoreVault(" ".repeat(16_385), created.phrase, deployment))
      .rejects.toThrow("too large");
    await expect(restoreVault(
      JSON.stringify({ ...created.backup, nonce: "!!" }), created.phrase, deployment,
    )).rejects.toThrow("encoding");
  });

  it("creates independent keys and backups for each enrollment", async () => {
    const first = await createVault(deployment);
    const second = await createVault(deployment);
    expect(first.identity.id).not.toBe(second.identity.id);
    expect(first.phrase).not.toBe(second.phrase);
    expect(first.backup.ciphertext).not.toBe(second.backup.ciphertext);
    expect(serializeBackup(first.backup)).not.toContain(first.phrase);
    expect(serializeBackup(first.backup)).not.toContain(first.identity.publicKey);
  });
});
