// Run from the repository root: node crates/proxeny-coordinator/tests/fixtures/generate-persona-refinement.mjs
// Generates real Semaphore depth-16 Groth16 proofs for Alice and Bob across Epoch 1 (both eligible)
// and Epoch 2 (Bob revoked / excluded) so Rust refinement and TLC trace checks never bypass ZK verification.
import { writeFileSync } from 'node:fs';
import {
  blindRenewal, digest, importEpochKey, membershipCommitment, signValue, unblindRenewal, unhex,
} from '../../../../sdk/crypto.mjs';
import {
  boardPersonaPayloadDigest, boardPersonaSigValue, derivePersonaKey,
  personaActivateSigValue, personaBurnSigValue, personaClaimSigValue,
} from '../../../../sdk/persona.mjs';
import {
  messageHash, personaActivateMessage, personaClaimMessage, personaSlotScope,
  proveMembership, scopeHash, terminateZk,
} from '../../../../sdk/zk.mjs';
import { blindSign, generateEpochKey, parseEpochKey } from '../../../../sdk/rsa-server.mjs';

const D = 'persona-refinement';
const aliceEntropy = new Uint8Array(16).fill(11);
const bobEntropy = new Uint8Array(16).fill(22);

const actors = {
  Alice: {
    entropy: aliceEntropy,
    keys: [0, 1].map(g => derivePersonaKey(aliceEntropy, D, g)),
    commitments: { 1: membershipCommitment(aliceEntropy, D, 1), 2: membershipCommitment(aliceEntropy, D, 2) },
  },
  Bob: {
    entropy: bobEntropy,
    keys: [0, 1].map(g => derivePersonaKey(bobEntropy, D, g)),
    commitments: { 1: membershipCommitment(bobEntropy, D, 1), 2: membershipCommitment(bobEntropy, D, 2) },
  },
};

const handles = { H1: '11'.repeat(32), H2: '22'.repeat(32), H3: '33'.repeat(32) };
const members = {
  1: [actors.Alice.commitments[1], actors.Bob.commitments[1]],
  2: [actors.Alice.commitments[2]],
};

const prove = (actorName, epoch, message, scope, overrideMembers) =>
  proveMembership(actors[actorName].entropy, D, epoch, overrideMembers ?? members[epoch], message, scope);

async function makeClaim(actorName, gen, handleName, epoch, slot) {
  const key = actors[actorName].keys[gen];
  const handle_hash = handles[handleName];
  const box = { iv_hex: 'ef'.repeat(12), ciphertext_hex: 'cd'.repeat(272) };
  const hash = digest(unhex(box.ciphertext_hex, 272));
  const proof = await prove(
    actorName,
    epoch,
    personaClaimMessage(D, epoch, key.persona_pk_hash, handle_hash, hash),
    personaSlotScope(D, epoch, slot),
  );
  return {
    epoch,
    slot,
    persona_pk: key.persona_pk,
    handle_hash,
    ...box,
    persona_sig: signValue(key.seed, personaClaimSigValue(D, epoch, key.persona_pk, handle_hash, hash)),
    proof,
  };
}

async function makeActivate(actorName, gen, epoch, slot, overrideMembers) {
  const key = actors[actorName].keys[gen];
  const proof = await prove(
    actorName,
    epoch,
    personaActivateMessage(D, epoch, key.persona_pk_hash),
    personaSlotScope(D, epoch, slot),
    overrideMembers,
  );
  return {
    epoch,
    slot,
    persona_pk: key.persona_pk,
    persona_sig: signValue(key.seed, personaActivateSigValue(D, epoch, key.persona_pk)),
    proof,
  };
}

async function makePost(actorName, gen, epoch, postSlot, postIndex, overrideMembers) {
  const key = actors[actorName].keys[gen];
  const post_id = [
    actorName === 'Alice' ? 'aa' : 'bb',
    String(gen).padStart(2, '0'),
    String(epoch).padStart(2, '0'),
    String(postSlot).padStart(2, '0'),
    String(postIndex).padStart(2, '0'),
  ].join('').padEnd(32, '0');
  const box = { iv_hex: 'ef'.repeat(12), ciphertext_hex: 'cd'.repeat(4112) };
  const hash = digest(unhex(box.ciphertext_hex, 4112));
  const proof = await prove(
    actorName,
    epoch,
    messageHash(D, epoch, 'request', boardPersonaPayloadDigest(post_id, key.persona_pk_hash, hash)),
    scopeHash(D, epoch, 'request', '2026-01-01', postSlot),
    overrideMembers,
  );
  return {
    epoch,
    period: '2026-01-01',
    slot: postSlot,
    post_id,
    ...box,
    persona_pk: key.persona_pk,
    persona_sig: signValue(key.seed, boardPersonaSigValue(D, epoch, post_id, hash)),
    proof,
  };
}

function makeBurn(actorName, gen) {
  const key = actors[actorName].keys[gen];
  return {
    persona_pk: key.persona_pk,
    persona_sig: signValue(key.seed, personaBurnSigValue(D, key.persona_pk)),
  };
}

async function makeRedemption(rsa, actorName, epoch) {
  const imported = await importEpochKey(rsa.spki, rsa.key_id);
  const blinded = blindRenewal(actors[actorName].entropy, D, epoch, imported);
  const blindSig = blindSign(blinded.blinded_msg, parseEpochKey(rsa.spki), rsa.privateKey);
  return {
    epoch,
    commitment: actors[actorName].commitments[epoch],
    token_msg: blinded.token_msg,
    token_sig: await unblindRenewal(blinded, blindSig, imported),
  };
}

try {
  const rsa1 = generateEpochKey();
  const rsa2 = generateEpochKey();
  const claims = {};
  for (const actorName of ['Alice', 'Bob']) {
    for (const gen of [0, 1]) {
      for (const handleName of ['H1', 'H2', 'H3']) {
        for (const slot of [0, 1]) {
          claims[`${actorName}:${gen}:${handleName}:1:${slot}`] = await makeClaim(actorName, gen, handleName, 1, slot);
        }
      }
    }
  }
  for (const gen of [0, 1]) {
    for (const handleName of ['H1', 'H2', 'H3']) {
      for (const slot of [0, 1]) {
        claims[`Alice:${gen}:${handleName}:2:${slot}`] = await makeClaim('Alice', gen, handleName, 2, slot);
      }
    }
  }

  const activations = {};
  for (const gen of [0, 1]) {
    for (const slot of [0, 1]) {
      activations[`Alice:${gen}:1:${slot}`] = await makeActivate('Alice', gen, 1, slot);
      activations[`Bob:${gen}:1:${slot}`] = await makeActivate('Bob', gen, 1, slot);
      activations[`Alice:${gen}:2:${slot}`] = await makeActivate('Alice', gen, 2, slot);
      // Forged/stale-root activation attempt by revoked Bob in Epoch 2 (must always be rejected).
      activations[`Bob:${gen}:2:${slot}`] = await makeActivate(
        'Bob', gen, 2, slot, [actors.Alice.commitments[2], actors.Bob.commitments[2]],
      );
    }
  }

  const posts = {};
  for (const gen of [0, 1]) {
    for (const postSlot of [0, 1, 2, 3]) {
      posts[`Alice:${gen}:1:${postSlot}`] = await makePost('Alice', gen, 1, postSlot, postSlot);
      posts[`Bob:${gen}:1:${postSlot}`] = await makePost('Bob', gen, 1, postSlot, postSlot);
      posts[`Alice:${gen}:2:${postSlot}`] = await makePost('Alice', gen, 2, postSlot, postSlot);
    }
    posts[`Bob:${gen}:2:0`] = await makePost(
      'Bob', gen, 2, 0, 0, [actors.Alice.commitments[2], actors.Bob.commitments[2]],
    );
  }

  const burns = {};
  const pkHashes = {};
  for (const actorName of ['Alice', 'Bob']) {
    for (const gen of [0, 1]) {
      burns[`${actorName}:${gen}`] = makeBurn(actorName, gen);
      pkHashes[`${actorName}:${gen}`] = actors[actorName].keys[gen].persona_pk_hash;
    }
  }

  const fixture = {
    deployment: D,
    handles,
    pkHashes,
    epoch1Spki: rsa1.spki,
    epoch2Spki: rsa2.spki,
    redemptions1: [
      await makeRedemption(rsa1, 'Alice', 1),
      await makeRedemption(rsa1, 'Bob', 1),
    ],
    redemptions2: [
      await makeRedemption(rsa2, 'Alice', 2),
    ],
    claims,
    activations,
    posts,
    burns,
  };

  writeFileSync(new URL('./persona-refinement.json', import.meta.url), JSON.stringify(fixture, null, 2) + '\n');
} finally {
  for (const actor of Object.values(actors)) {
    for (const key of actor.keys) key.seed.fill(0);
  }
  await terminateZk();
}
