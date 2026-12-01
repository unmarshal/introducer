import assert from "node:assert/strict"
import {
    constants, createHash, createPrivateKey, createPublicKey, generateKeyPairSync,
    hkdfSync, randomBytes, randomInt, sign, verify
} from "node:crypto"
import { readFileSync } from "node:fs"
import { entropyToMnemonic, mnemonicToEntropy } from "../../interop/node_modules/@scure/bip39/index.js"
import { wordlist } from "../../interop/node_modules/@scure/bip39/wordlists/english.js"
import { Identity } from "../../interop/node_modules/@semaphore-protocol/identity/dist/index.js"
import { LeanIMT } from "../../interop/node_modules/@zk-kit/lean-imt/dist/index.js"
import { poseidon2 } from "../../interop/node_modules/poseidon-lite/poseidon2.js"

assert.equal(process.versions.node.split(".")[0], "24")
for (const [name, version] of Object.entries({
    "@scure/bip39": "2.0.1",
    "@semaphore-protocol/identity": "4.14.0",
    "@zk-kit/lean-imt": "2.2.5",
    "poseidon-lite": "0.3.0"
})) {
    const manifest = new URL(`../../interop/node_modules/${name}/package.json`, import.meta.url)
    assert.equal(JSON.parse(readFileSync(manifest, "utf8")).version, version, name)
}

const D = "introducer-renewal-spike"
const epoch = 1
const fieldModulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617n
const sha256 = (bytes) => createHash("sha256").update(bytes).digest()
const sha384 = (bytes) => createHash("sha384").update(bytes).digest()
const salt = sha256(Buffer.from("introducer/hkdf/v1", "utf8"))
const json = (value) => Buffer.from(JSON.stringify(value), "utf8")
const hkdf = (ikm, info, length) => Buffer.from(hkdfSync("sha256", ikm, salt, json(info), length))
const os2ip = (bytes) => BigInt(`0x${bytes.toString("hex")}`)
const fromJwk = (value) => os2ip(Buffer.from(value, "base64url"))
const digest = (bytes) => sha256(bytes).toString("hex")
const hashNode = (left, right) => poseidon2([left, right])

function i2osp(value, size) {
    assert(value >= 0n && value < (1n << BigInt(8 * size)))
    return Buffer.from(value.toString(16).padStart(2 * size, "0"), "hex")
}

function modPow(base, power, n) {
    let result = 1n
    while (power > 0n) {
        if (power & 1n) result = (result * base) % n
        base = (base * base) % n
        power >>= 1n
    }
    return result
}

function gcd(a, b) {
    while (b !== 0n) [a, b] = [b, a % b]
    return a
}

function inverse(value, n) {
    let [a, b] = [n, value]
    let [x, y] = [0n, 1n]
    while (b !== 0n) {
        const remainder = a % b
        const coefficient = x - (a / b) * y
        a = b
        b = remainder
        x = y
        y = coefficient
    }
    assert.equal(a, 1n, "not invertible")
    return (x % n + n) % n
}

function mgf1(seed, length) {
    const blocks = []
    for (let counter = 0; counter * 48 < length; counter++) {
        blocks.push(sha384(Buffer.concat([seed, i2osp(BigInt(counter), 4)])))
    }
    return Buffer.concat(blocks).subarray(0, length)
}

function emsaPssEncode(msg, pssSalt, emBits) {
    assert.equal(pssSalt.length, 48)
    const emLen = Math.ceil(emBits / 8)
    assert(emLen >= 48 + pssSalt.length + 2)
    const h = sha384(Buffer.concat([Buffer.alloc(8), sha384(msg), pssSalt]))
    const db = Buffer.concat([Buffer.alloc(emLen - 48 - pssSalt.length - 2), Buffer.of(1), pssSalt])
    const mask = mgf1(h, db.length)
    const maskedDb = db.map((byte, index) => byte ^ mask[index])
    maskedDb[0] &= 0xff >>> (8 * emLen - emBits)
    return Buffer.concat([maskedDb, h, Buffer.of(0xbc)])
}

function parsePublicKey(publicKey) {
    const { n: modulus, e: exponent } = publicKey.export({ format: "jwk" })
    const n = fromJwk(modulus)
    const modBits = n.toString(2).length
    return {
        publicKey, n, exponent: fromJwk(exponent), modBits, k: Math.ceil(modBits / 8),
        keyId: digest(publicKey.export({ format: "der", type: "spki" }))
    }
}

function deriveBlind(seed, { n, modBits, k, keyId }) {
    // Rejection sampling over Z*_n with pseudorandom, key-separated candidates.
    for (let counter = 0; counter < 2 ** 32; counter++) {
        const bytes = hkdf(seed, ["renewal-blind-r-v1", keyId, counter], k)
        bytes[0] &= 0xff >>> (8 * k - modBits)
        const r = os2ip(bytes)
        if (r > 0n && r < n && gcd(r, n) === 1n) return r
    }
    throw new Error("blinding rejection limit")
}

function deriveMember(phrase, targetEpoch, key) {
    const normalized = phrase.normalize("NFKD").trim().toLowerCase().replace(/\s+/gu, " ")
    assert.match(normalized, /^[a-z]+(?: [a-z]+){11}$/)
    const entropy = mnemonicToEntropy(normalized, wordlist)
    assert.equal(entropy.length, 16)

    const authSeed = hkdf(entropy, [D, "directory-auth", 1], 32)
    const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex")
    const authSk = createPrivateKey({ key: Buffer.concat([pkcs8Prefix, authSeed]), format: "der", type: "pkcs8" })
    const authPk = createPublicKey(authSk)
    const authPubkey = Buffer.from(authPk.export({ format: "jwk" }).x, "base64url").toString("hex")
    const identity = new Identity(hkdf(entropy, [D, "membership-epoch", 1, targetEpoch], 32))
    assert.equal(identity.commitment, poseidon2(identity.publicKey))
    const commitment = identity.commitment.toString()

    const renewal = hkdf(entropy, [D, "renewal-blind", 1, targetEpoch], 112)
    const tokenMsg = renewal.subarray(0, 32)
    const pssSalt = renewal.subarray(32, 80)
    const r = deriveBlind(renewal.subarray(80), key)
    const m = os2ip(emsaPssEncode(tokenMsg, pssSalt, key.modBits - 1))
    assert(m > 0n && m < key.n && gcd(m, key.n) === 1n, "invalid PSS representative")
    const blindedMsg = i2osp((m * modPow(r, key.exponent, key.n)) % key.n, key.k)
    return { authSk, authPk, authPubkey, commitment, tokenMsg, pssSalt, r, m, blindedMsg }
}

function blindSign(blindedMsg, { n, exponent, k, d }) {
    assert.equal(blindedMsg.length, k, "invalid blinded message width")
    const b = os2ip(blindedMsg)
    assert(b > 0n && b < n && gcd(b, n) === 1n, "invalid blinded representative")
    // Variable-time fixture arithmetic with a disposable key.
    const bs = modPow(b, d, n)
    assert.equal(modPow(bs, exponent, n), b, "RSA signing fault")
    return i2osp(bs, k)
}

function verifyToken(msg, sig, { publicKey, k }) {
    return sig.length === k && verify("sha384", msg, {
        key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48
    }, sig)
}

function finalize({ tokenMsg, r }, blindSig, key) {
    assert.equal(blindSig.length, key.k, "invalid blind signature width")
    const bs = os2ip(blindSig)
    assert(bs > 0n && bs < key.n, "invalid blind signature representative")
    const sig = i2osp((bs * inverse(r, key.n)) % key.n, key.k)
    assert(verifyToken(tokenMsg, sig, key), "invalid unblinded signature")
    return sig
}

const issueBytes = (pseudonymId, targetEpoch, keyId, blindedMsg) =>
    json(["renewal-issue-v1", D, String(targetEpoch), keyId, pseudonymId, blindedMsg.toString("hex")])

function standingDirectory(signers) {
    const records = new Map()
    const authIndex = new Map()
    const ledger = new Map()
    const closed = new Set()
    return {
        register(authPk, authPubkey) {
            assert(!authIndex.has(authPubkey), "duplicate auth key")
            const pseudonymId = randomBytes(16).toString("hex")
            assert(!records.has(pseudonymId), "pseudonym collision")
            records.set(pseudonymId, { authPk, standing: "active" })
            authIndex.set(authPubkey, pseudonymId)
            return pseudonymId
        },
        lookup(authPubkey) {
            const pseudonymId = authIndex.get(authPubkey)
            return { pseudonymId, standing: records.get(pseudonymId)?.standing }
        },
        revoke(pseudonymId) {
            records.get(pseudonymId).standing = "revoked"
        },
        close(targetEpoch) {
            closed.add(targetEpoch)
        },
        issue(pseudonymId, targetEpoch, blindedMsg, authSig) {
            const signer = signers.get(targetEpoch)
            const record = records.get(pseudonymId)
            assert(signer && record, "unknown epoch or pseudonym")
            assert.equal(blindedMsg.length, signer.k, "invalid blinded message width")
            assert(verify(null, issueBytes(pseudonymId, targetEpoch, signer.keyId, blindedMsg),
                record.authPk, authSig), "invalid directory authorization")
            assert.equal(record.standing, "active", "revoked pseudonym")
            assert(!closed.has(targetEpoch), "issuance closed")
            const slot = json([pseudonymId, targetEpoch]).toString("utf8")
            const blindedMsgHash = digest(blindedMsg)
            const saved = ledger.get(slot)
            if (saved) {
                assert.equal(saved.blindedMsgHash, blindedMsgHash, "different blinded message")
                return Buffer.from(saved.blindSig)
            }
            const blindSig = blindSign(blindedMsg, signer)
            ledger.set(slot, { blindedMsgHash, blindSig })
            return Buffer.from(blindSig)
        }
    }
}

function coordinator(epochKeys) {
    const state = new Map([...epochKeys.keys()].map((e) => [
        e, { pending: new Map(), spent: new Set(), tree: new LeanIMT(hashNode), open: true }
    ]))
    return {
        redeem(targetEpoch, tokenMsg, tokenSig, commitment) {
            const key = epochKeys.get(targetEpoch)
            const record = state.get(targetEpoch)
            assert(key && tokenMsg.length === 32 && tokenSig.length === key.k, "malformed token")
            assert.match(commitment, /^[1-9][0-9]{0,76}$/)
            const c = BigInt(commitment)
            assert(c < fieldModulus, "commitment outside field")
            const { pending, spent, tree } = record
            const h = digest(tokenMsg)
            if (pending.get(h) === c) return "accepted"
            if ([...pending.values()].includes(c) || tree.indexOf(c) !== -1) return "already-enrolled"
            if (spent.has(h)) return "used"
            if (!record.open || !verifyToken(tokenMsg, tokenSig, key)) return "invalid"
            // Mock one serialized transaction. Durable storage is outside this check.
            spent.add(h)
            pending.set(h, c)
            return "accepted"
        },
        close(targetEpoch) {
            state.get(targetEpoch).open = false
        },
        seal(targetEpoch) {
            const { pending, tree } = state.get(targetEpoch)
            const leaves = [...pending.values()]
            for (let i = leaves.length - 1; i > 0; i--) {
                const j = randomInt(i + 1)
                const leaf = leaves[i]
                leaves[i] = leaves[j]
                leaves[j] = leaf
            }
            if (leaves.length) tree.insertMany(leaves)
            pending.clear()
            return tree
        }
    }
}

function epochKey() {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072, publicExponent: 65537 })
    const key = parsePublicKey(publicKey)
    const { d, p } = privateKey.export({ format: "jwk" })
    return [key, { ...key, d: fromJwk(d) }, fromJwk(p)]
}

const [key, signer, nonUnit] = epochKey()
const [nextKey, nextSigner] = epochKey()
const directory = standingDirectory(new Map([[epoch, signer], [epoch + 1, nextSigner]]))
const coord = coordinator(new Map([[epoch, key], [epoch + 1, nextKey]]))
const [alicePhrase, bobPhrase, carolPhrase] = Array.from({ length: 3 },
    () => entropyToMnemonic(randomBytes(16), wordlist))
const alice = deriveMember(alicePhrase, epoch, key)
const bob = deriveMember(bobPhrase, epoch, key)
const carol = deriveMember(carolPhrase, epoch, key)
const aliceId = directory.register(alice.authPk, alice.authPubkey)
const bobId = directory.register(bob.authPk, bob.authPubkey)
const carolId = directory.register(carol.authPk, carol.authPubkey)
assert.equal(new Set([aliceId, bobId, carolId]).size, 3)
assert.match(aliceId, /^[a-f0-9]{32}$/)

function request(member, pseudonymId, e = epoch, pk = key, blinded = member.blindedMsg) {
    return directory.issue(pseudonymId, e, blinded, sign(null, issueBytes(pseudonymId, e, pk.keyId, blinded), member.authSk))
}

const lostReply = request(alice, aliceId)
const restored = deriveMember(alicePhrase, epoch, key)
for (const field of ["authPubkey", "commitment", "tokenMsg", "pssSalt", "r", "blindedMsg"]) {
    assert.deepEqual(restored[field], alice[field], field)
}
const recovered = directory.lookup(restored.authPubkey)
assert.deepEqual(recovered, { pseudonymId: aliceId, standing: "active" })
const originalRequest = issueBytes(aliceId, epoch, key.keyId, alice.blindedMsg)
const restoredRequest = issueBytes(recovered.pseudonymId, epoch, key.keyId, restored.blindedMsg)
assert.deepEqual(restoredRequest, originalRequest)
assert.deepEqual(sign(null, restoredRequest, restored.authSk), sign(null, originalRequest, alice.authSk))
const retried = request(restored, recovered.pseudonymId)
assert.deepEqual(retried, lostReply)
assert.throws(() => request(bob, aliceId), /invalid directory authorization/)
const wrongEpochAuth = sign(null, issueBytes(aliceId, epoch, key.keyId, alice.blindedMsg), alice.authSk)
assert.throws(() => directory.issue(aliceId, epoch + 1, alice.blindedMsg, wrongEpochAuth), /invalid directory authorization/)
assert.throws(() => request(restored, aliceId, epoch, key, bob.blindedMsg), /different blinded message/)
console.log("Phrase restore passed: auth lookup and byte-identical token, salt, blind, request and retry response")
console.log("Directory authorization passed: wrong key, wrong epoch and a second blind rejected")

directory.revoke(bobId)
assert.equal(directory.lookup(bob.authPubkey).standing, "revoked")
assert.throws(() => request(bob, bobId), /revoked pseudonym/)
assert.throws(() => request(carol, carolId, epoch, key, Buffer.alloc(key.k)), /invalid blinded representative/)
assert.throws(() => request(carol, carolId, epoch, key, i2osp(key.n, key.k)), /invalid blinded representative/)
assert.throws(() => request(carol, carolId, epoch, key, i2osp(nonUnit, key.k)), /invalid blinded representative/)
const carolBlindSig = request(carol, carolId)
directory.revoke(carolId)
assert.throws(() => request(carol, carolId), /revoked pseudonym/)
const aliceNext = deriveMember(alicePhrase, epoch + 1, nextKey)
assert.equal(aliceNext.authPubkey, alice.authPubkey)
for (const field of ["commitment", "tokenMsg", "pssSalt", "r", "blindedMsg"]) {
    assert.notDeepEqual(aliceNext[field], alice[field], field)
}
const carolNext = deriveMember(carolPhrase, epoch + 1, nextKey)
assert.throws(() => request(carolNext, carolId, epoch + 1, nextKey), /revoked pseudonym/)
const nextSig = finalize(aliceNext, request(aliceNext, aliceId, epoch + 1, nextKey), nextKey)
assert(verifyToken(aliceNext.tokenMsg, nextSig, nextKey))
console.log("Standing and epoch isolation passed: pre-issue revocation and revoked retries blocked, next epoch uses its own key and slot")

const aliceSig = finalize(restored, retried, key)
const carolSig = finalize(carol, carolBlindSig, key)
const tamperedMsg = Buffer.from(alice.tokenMsg)
tamperedMsg[0] ^= 1
const tamperedSig = Buffer.from(aliceSig)
tamperedSig[tamperedSig.length - 1] ^= 1
assert(!verifyToken(tamperedMsg, aliceSig, key))
assert(!verifyToken(alice.tokenMsg, tamperedSig, key))
assert(!verifyToken(alice.tokenMsg, aliceSig, nextKey))
assert(!verify("sha384", alice.tokenMsg, {
    key: key.publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 0
}, aliceSig))
assert.throws(() => finalize(alice, carolBlindSig, key), /invalid unblinded signature/)
console.log("Native RSA-PSS-SHA384 passed: 48-byte salt, modified message/signature and wrong key or salt length rejected")

// Every valid transcript/output pairing has a compatible algebraic blind.
for (const [blinded, blindSig] of [[alice.blindedMsg, retried], [carol.blindedMsg, carolBlindSig]]) {
    for (const [m, sig] of [[alice.m, aliceSig], [carol.m, carolSig]]) {
        const candidate = (os2ip(blindSig) * inverse(os2ip(sig), key.n)) % key.n
        assert.equal((m * modPow(candidate, key.exponent, key.n)) % key.n, os2ip(blinded))
    }
}
console.log("Blind transcript check passed: both matchings satisfy the RSA equations")

assert.equal(coord.redeem(epoch + 1, alice.tokenMsg, aliceSig, aliceNext.commitment), "invalid")
assert.equal(coord.redeem(epoch, alice.tokenMsg, tamperedSig, alice.commitment), "invalid")
assert.equal(coord.redeem(epoch, alice.tokenMsg, aliceSig, alice.commitment), "accepted")
assert.equal(coord.redeem(epoch, carol.tokenMsg, carolSig, alice.commitment), "already-enrolled")
assert.equal(coord.redeem(epoch, alice.tokenMsg, aliceSig, bob.commitment), "used")
assert.equal(coord.redeem(epoch, carol.tokenMsg, carolSig, carol.commitment), "accepted")
directory.close(epoch)
assert.throws(() => request(alice, aliceId), /issuance closed/)
coord.close(epoch)
assert.equal(coord.redeem(epoch, alice.tokenMsg, aliceSig, alice.commitment), "accepted")
const tree = coord.seal(epoch)
assert.equal(tree.size, 2)
assert.equal(tree.root, hashNode(...tree.leaves))
for (const member of [alice, carol]) {
    const leaf = BigInt(member.commitment)
    const proof = tree.generateProof(tree.indexOf(leaf))
    assert.equal(proof.leaf, leaf)
    assert.equal(proof.root, tree.root)
    assert.equal(proof.siblings.length, 1)
    assert(tree.verifyProof(proof))
    assert(!tree.verifyProof({ ...proof, leaf: BigInt(bob.commitment) }))
}
assert.equal(tree.indexOf(BigInt(bob.commitment)), -1)
assert.equal(coord.redeem(epoch, alice.tokenMsg, aliceSig, alice.commitment), "already-enrolled")
assert.equal(coord.redeem(epoch, alice.tokenMsg, aliceSig, bob.commitment), "used")
coord.close(epoch + 1)
assert.equal(coord.redeem(epoch + 1, aliceNext.tokenMsg, nextSig, aliceNext.commitment), "invalid")
console.log("Coordinator passed: ordered redemption, atomic mock spend, post-issue revocation race and two sealed LeanIMT proofs")
