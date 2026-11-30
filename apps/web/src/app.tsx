import { useState } from "preact/hooks";
import { deployment } from "./config";
import { createVault, normalizePhrase, restoreVault, serializeBackup } from "./identity/vault";
import type { Backup, Identity } from "./identity/vault";

type Pending = Awaited<ReturnType<typeof createVault>>;
type Screen = "start" | "phrase" | "confirm" | "backup" | "restore" | "ready";

function download(backup: Backup) {
  const url = URL.createObjectURL(new Blob([serializeBackup(backup)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "introducer-backup.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function confirmationPositions(): number[] {
  const positions = new Set<number>();
  while (positions.size < 3) {
    const random = crypto.getRandomValues(new Uint8Array(1))[0];
    if (random < 252) positions.add(random % 12);
  }
  return [...positions].sort((a, b) => a - b);
}

export function App() {
  const [screen, setScreen] = useState<Screen>("start");
  const [pending, setPending] = useState<Pending | null>(null);
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [positions, setPositions] = useState<number[]>([]);
  const [answers, setAnswers] = useState<string[]>(["", "", ""]);
  const [saved, setSaved] = useState(false);
  const [downloaded, setDownloaded] = useState(false);
  const [restorePhrase, setRestorePhrase] = useState("");
  const [backupFile, setBackupFile] = useState<File | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [copyStatus, setCopyStatus] = useState("");
  const numberedPhrase = pending?.phrase.split(" ")
    .map((word, index) => `${index + 1}. ${word}`).join("\n") ?? "";

  async function copyPhrase() {
    if (!pending) return;
    try {
      await navigator.clipboard.writeText(numberedPhrase);
      setCopyStatus("Copied. Paste it into your secure notes.");
    } catch {
      // Embedded browsers may deny the Clipboard API. Fall back to a selected
      // text field so native Copy remains available even when scripted copy fails.
      setCopyStatus("Automatic copy was blocked. Use Copy on the selected phrase below.");
      setManualCopy(true);
      requestAnimationFrame(() => {
        const field = document.getElementById("phrase-copy") as HTMLTextAreaElement | null;
        field?.focus();
        field?.select();
      });
    }
  }
  const [manualCopy, setManualCopy] = useState(false);

  function reset() {
    setPending(null);
    setIdentity(null);
    setRestorePhrase("");
    setBackupFile(null);
    setAnswers(["", "", ""]);
    setSaved(false);
    setDownloaded(false);
    setError("");
    setCopyStatus("");
    setManualCopy(false);
    setScreen("start");
  }

  async function create() {
    setBusy(true);
    setError("");
    try {
      setPending(await createVault(deployment.id));
      setPositions(confirmationPositions());
      setScreen("phrase");
    } catch {
      setError("Could not create keys. Use a current browser over HTTPS (or localhost for development).");
    } finally {
      setBusy(false);
    }
  }

  function confirm() {
    if (!pending) return;
    const words = pending.phrase.split(" ");
    if (!positions.every((position, index) => normalizePhrase(answers[index]) === words[position])) {
      setError("Those words do not match. Check your written phrase and try again.");
      return;
    }
    setAnswers(["", "", ""]);
    setError("");
    setScreen("backup");
  }

  async function restore() {
    setError("");
    if (!backupFile) {
      setError("Choose your encrypted backup file.");
      return;
    }
    if (backupFile.size > 16_384) {
      setError("Backup is too large.");
      return;
    }
    setBusy(true);
    try {
      const restored = await restoreVault(await backupFile.text(), restorePhrase, deployment.id);
      setIdentity(restored);
      setRestorePhrase("");
      setBackupFile(null);
      setScreen("ready");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not restore the backup.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="page">
      <header>
        <span class="wordmark">introducer<span aria-hidden="true">.</span></span>
        <span class="badge">Key recovery prototype</span>
      </header>
      <main>
        <p class="eyebrow">{deployment.name}</p>
        {screen === "start" && <>
          <h1>Your identity.<br />Your keys.</h1>
          <p class="intro">
            Create a private identity on this device, then recover it with a
            written phrase and an encrypted backup.
          </p>
          <div class="actions">
            <button type="button" disabled={busy} onClick={create}>
              {busy ? "Creating keys…" : "Create an identity"}
            </button>
            <button type="button" class="secondary" disabled={busy}
              onClick={() => { setError(""); setScreen("restore"); }}>
              Restore an identity
            </button>
          </div>
          <p class="prototype-note">
            Local prototype: no invitation is redeemed and no membership is issued.
            Nothing is uploaded. You must keep both your phrase and backup file.
          </p>
        </>}

        {screen === "phrase" && pending && <>
          <p class="step">Step 1 of 3 · Recovery phrase</p>
          <h1>Write these words down.</h1>
          <p class="intro">
            Keep all 12 words in order, somewhere private. Anyone with these words
            and your backup can use your identity. We cannot restore it for you.
          </p>
          <ol class="phrase-grid" aria-label="Recovery phrase">
            {pending.phrase.split(" ").map((word, index) => <li key={index}>{word}</li>)}
          </ol>
          <button type="button" class="secondary" onClick={copyPhrase}>
            Copy recovery phrase
          </button>
          <p role="status" class="prototype-note">{copyStatus}</p>
          {manualCopy && <label>
            Recovery phrase — select and copy
            <textarea id="phrase-copy" readOnly rows={12} value={numberedPhrase}
              spellcheck={false} autoComplete="off"
              onFocus={(event) => event.currentTarget.select()} />
          </label>}
          <label class="check">
            <input type="checkbox" checked={saved}
              onChange={(event) => setSaved(event.currentTarget.checked)} />
            I have written down all 12 words in order.
          </label>
          <button type="button" disabled={!saved} onClick={() => setScreen("confirm")}>
            Check my phrase
          </button>
        </>}

        {screen === "confirm" && pending && <>
          <p class="step">Step 2 of 3 · Confirm your phrase</p>
          <h1>Check your written copy.</h1>
          <p class="intro">Enter these three words from the phrase you wrote down.</p>
          <form onSubmit={(event) => { event.preventDefault(); confirm(); }} autoComplete="off">
            <div class="word-inputs">
              {positions.map((position, index) => <label key={position}>
                Word {position + 1}
                <input value={answers[index]} required spellcheck={false} autoCapitalize="none"
                  autoComplete="off" type="text"
                  onInput={(event) => setAnswers(answers.map((answer, i) =>
                    i === index ? event.currentTarget.value : answer))} />
              </label>)}
            </div>
            <div class="actions">
              <button type="submit">Confirm words</button>
              <button type="button" class="secondary" onClick={() => {
                setAnswers(["", "", ""]); setError(""); setScreen("phrase");
              }}>Show phrase again</button>
            </div>
          </form>
        </>}

        {screen === "backup" && pending && <>
          <p class="step">Step 3 of 3 · Encrypted backup</p>
          <h1>Save your backup file.</h1>
          <p class="intro">
            This file contains your encrypted keys. You need it together with
            your phrase to restore this identity. The phrase alone is not enough.
          </p>
          <button type="button" onClick={() => { download(pending.backup); setDownloaded(true); }}>
            Download encrypted backup
          </button>
          {downloaded && <div class="backup-confirm">
            <p>Check that your browser saved <code>introducer-backup.json</code>.</p>
            <button type="button" onClick={() => {
              setIdentity(pending.identity); setPending(null); setScreen("ready");
            }}>I have saved the file</button>
          </div>}
        </>}

        {screen === "restore" && <>
          <h1>Restore your identity.</h1>
          <p class="intro">Your backup and phrase are processed on this device. Neither is uploaded.</p>
          <form onSubmit={(event) => { event.preventDefault(); void restore(); }} autoComplete="off">
            <label>
              Encrypted backup
              <input type="file" disabled={busy}
                onChange={(event) => setBackupFile(event.currentTarget.files?.[0] ?? null)} />
            </label>
            <label>
              Your 12 recovery words
              <textarea rows={3} value={restorePhrase} required autoComplete="off"
                spellcheck={false} autoCapitalize="none" disabled={busy}
                onInput={(event) => setRestorePhrase(event.currentTarget.value)} />
            </label>
            <p class="prototype-note">Words are visible here. Enter them somewhere private.</p>
            <button type="submit" disabled={busy}>{busy ? "Restoring…" : "Restore identity"}</button>
          </form>
        </>}

        {screen === "ready" && identity && <>
          <h1>Your keys are ready.</h1>
          <p class="intro">
            This device holds your identity key. Your fingerprint stays the same
            when you restore the backup.
          </p>
          <section class="identity-details" aria-label="Identity details">
            <h2>Identity fingerprint</h2>
            <code>{identity.id}</code>
            <h2>Community deployment</h2>
            <code>{identity.deploymentId}</code>
          </section>
          <p class="prototype-note">
            This is a keypair, not an issued membership. Keys are held only in
            this page's memory; refreshing closes access until you restore.
          </p>
          <button type="button" onClick={reset}>Close identity</button>
        </>}
        {error && <p role="alert" class="error">{error}</p>}
        {screen !== "start" && screen !== "ready" && <button type="button"
          class="text-button" disabled={busy} onClick={reset}>Cancel and discard this session</button>}
      </main>
      <footer>Introducer <span aria-hidden="true">/</span> Private keys stay on your device.</footer>
    </div>
  );
}
