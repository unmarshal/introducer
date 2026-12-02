import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { hex, publicKey, randomBytes, requireValue, unhex } from '../sdk/crypto.mjs';

function parseAdminConfig(configuredSeed, environment) {
  const { STEWARD_ADMIN_SEED: seed, STEWARD_ADMIN_SEED_HEX: seedHex, STEWARD_ADMIN_PUBKEY: expectedPublicKey } = environment;
  if (seed !== undefined && seedHex !== undefined) {
    requireValue(seed === seedHex, 'Conflicting STEWARD_ADMIN_SEED and STEWARD_ADMIN_SEED_HEX');
  }
  const encoded = configuredSeed ?? seed ?? seedHex;
  if (encoded !== undefined) unhex(encoded, 32);
  if (expectedPublicKey !== undefined) unhex(expectedPublicKey, 32);
  return { encoded, expectedPublicKey };
}

function parseAdminKey(encoded, expectedPublicKey) {
  const seed = unhex(encoded, 32);
  const derivedPublicKey = publicKey(seed);
  if (expectedPublicKey !== undefined && derivedPublicKey !== expectedPublicKey) {
    seed.fill(0);
    throw new Error('Derived administrator public key differs from STEWARD_ADMIN_PUBKEY');
  }
  return { seed, publicKey: derivedPublicKey };
}

export function loadAdminKey(dataDir, configuredSeed, environment = process.env) {
  const config = parseAdminConfig(configuredSeed, environment);
  const path = join(dataDir, 'admin-seed.hex');
  let encoded;
  try {
    encoded = readFileSync(path, 'utf8').trim();
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    encoded = config.encoded ?? hex(randomBytes(32));
    const key = parseAdminKey(encoded, config.expectedPublicKey);
    try {
      mkdirSync(dataDir, { recursive: true, mode: 0o700 });
      writeFileSync(path, encoded + '\n', { mode: 0o600, flag: 'wx' });
      return key;
    } catch (error) {
      key.seed.fill(0);
      throw error;
    }
  }
  if (config.encoded !== undefined) {
    requireValue(encoded === config.encoded, 'Configured administrator key differs from persisted key');
  }
  return parseAdminKey(encoded, config.expectedPublicKey);
}

if (import.meta.main) {
  const key = loadAdminKey(process.argv[2]);
  console.log(key.publicKey);
  key.seed.fill(0);
}
