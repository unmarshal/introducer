import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { hex, publicKey, randomBytes, requireValue, unhex } from '../sdk/crypto.mjs';

export function loadAdminKey(dataDir, configuredSeed = process.env.STEWARD_ADMIN_SEED) {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const path = join(dataDir, 'admin-seed.hex');
  let encoded;
  try {
    encoded = readFileSync(path, 'utf8').trim();
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    encoded = configuredSeed ?? hex(randomBytes(32));
    unhex(encoded, 32);
    writeFileSync(path, encoded + '\n', { mode: 0o600, flag: 'wx' });
  }
  if (configuredSeed !== undefined) {
    requireValue(encoded === configuredSeed, 'Configured administrator key differs from persisted key');
  }
  const seed = unhex(encoded, 32);
  return { seed, publicKey: publicKey(seed) };
}

if (import.meta.main) {
  const key = loadAdminKey(process.argv[2]);
  console.log(key.publicKey);
  key.seed.fill(0);
}
