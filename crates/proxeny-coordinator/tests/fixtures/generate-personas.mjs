// Run from the repository root: node crates/proxeny-coordinator/tests/fixtures/generate-personas.mjs
// Real Semaphore proofs provide Rust/JS wire compatibility coverage without a test verifier bypass.
import { writeFileSync } from 'node:fs';
import { blindRenewal, importEpochKey, unblindRenewal, digest, membershipCommitment, signValue, unhex } from '../../../../sdk/crypto.mjs';
import {
  derivePersonaKey, personaClaimSigValue, personaActivateSigValue, personaBurnSigValue,
  boardPersonaSigValue, boardPersonaPayloadDigest,
} from '../../../../sdk/persona.mjs';
import { personaSlotScope, personaClaimMessage, personaActivateMessage,
  messageHash, scopeHash, proveMembership, terminateZk } from '../../../../sdk/zk.mjs';

import { generateEpochKey, parseEpochKey, blindSign } from '../../../../sdk/rsa-server.mjs';

const D = 'reference-test';
const entropy = new Uint8Array(16).fill(7);
const keys = [0, 1, 2].map(generation => derivePersonaKey(entropy, D, generation));
const members = epoch => [membershipCommitment(entropy, D, epoch)];
const proof = (epoch, message, scope) => proveMembership(entropy, D, epoch, members(epoch), message, scope);
const claim = async (key, handle_hash, slot) => {
  const box = { iv_hex: 'ef'.repeat(12), ciphertext_hex: 'cd'.repeat(272) };
  const hash = digest(unhex(box.ciphertext_hex, 272));
  return { epoch: 1, slot, persona_pk: key.persona_pk, handle_hash, ...box,
    persona_sig: signValue(key.seed, personaClaimSigValue(D, 1, key.persona_pk, handle_hash, hash)),
    proof: await proof(1, personaClaimMessage(D, 1, key.persona_pk_hash, handle_hash, hash), personaSlotScope(D, 1, slot)) };
};
const activate = async (key, epoch, slot) => ({
  epoch, slot, persona_pk: key.persona_pk,
  persona_sig: signValue(key.seed, personaActivateSigValue(D, epoch, key.persona_pk)),
  proof: await proof(epoch, personaActivateMessage(D, epoch, key.persona_pk_hash), personaSlotScope(D, epoch, slot)),
});
const post = async (key, epoch, slot) => {
  const post_id = 'ab'.repeat(15) + '0' + epoch;
  const box = { iv_hex: 'ef'.repeat(12), ciphertext_hex: 'cd'.repeat(4112) };
  const hash = digest(unhex(box.ciphertext_hex, 4112));
  return { epoch, period: '2026-01-01', slot, post_id, ...box, persona_pk: key.persona_pk,
    persona_sig: signValue(key.seed, boardPersonaSigValue(D, epoch, post_id, hash)),
    proof: await proof(epoch, messageHash(D, epoch, 'request', boardPersonaPayloadDigest(post_id, key.persona_pk_hash, hash)),
      scopeHash(D, epoch, 'request', '2026-01-01', slot)) };
};
try {
  const rsa = generateEpochKey();
  const rsaKey = await importEpochKey(rsa.spki, rsa.key_id);
  const blinded = blindRenewal(entropy, D, 2, rsaKey);
  const signature = blindSign(blinded.blinded_msg, parseEpochKey(rsa.spki), rsa.privateKey);
  const fixture = {
    epoch2Spki: rsa.spki,
    redemption2: { epoch: 2, commitment: members(2)[0], token_msg: blinded.token_msg,
      token_sig: await unblindRenewal(blinded, signature, rsaKey) },
    commitments: [members(1)[0], members(2)[0]],
    hashes: keys.map(key => key.persona_pk_hash),
    claim: await claim(keys[0], 'aa'.repeat(32), 0),
    duplicateHandle: await claim(keys[1], 'aa'.repeat(32), 1),
    duplicatePersona: await claim(keys[0], 'bb'.repeat(32), 1),
    rotation: await claim(keys[1], 'bb'.repeat(32), 1),
    exhausted: await claim(keys[2], 'cc'.repeat(32), 1),
    activateBurned: await activate(keys[0], 2, 0),
    activate: await activate(keys[1], 2, 0),
    activateAgain: await activate(keys[1], 2, 1),
    post: await post(keys[0], 1, 0),
    post2: await post(keys[1], 2, 0),
    burns: keys.map(key => ({ persona_pk: key.persona_pk,
      persona_sig: signValue(key.seed, personaBurnSigValue(D, key.persona_pk)) })),
  };
  writeFileSync(new URL('./personas.json', import.meta.url), JSON.stringify(fixture, null, 2) + '\n');
} finally {
  keys.forEach(key => key.seed.fill(0));
  await terminateZk();
}
