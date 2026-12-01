import assert from "node:assert/strict"
import { createHash, randomBytes } from "node:crypto"
import { readFileSync } from "node:fs"
import { Identity } from "../../interop/node_modules/@semaphore-protocol/identity/dist/index.js"
import { Base8, addPoint, inCurve, mulPointEscalar, order, r, subOrder } from "../../interop/node_modules/@zk-kit/baby-jubjub/dist/index.js"
import { derivePublicKey, deriveSecretScalar } from "../../interop/node_modules/@zk-kit/eddsa-poseidon/dist/index.js"
import { LeanIMT } from "../../interop/node_modules/@zk-kit/lean-imt/dist/index.js"
import { poseidon2 } from "../../interop/node_modules/poseidon-lite/poseidon2.js"

for (const [name, version] of Object.entries({
    "@semaphore-protocol/identity": "4.14.0",
    "@zk-kit/baby-jubjub": "1.0.3",
    "@zk-kit/eddsa-poseidon": "1.0.4",
    "@zk-kit/lean-imt": "2.2.5",
    "poseidon-lite": "0.3.0"
})) {
    const manifest = new URL(`../../interop/node_modules/${name}/package.json`, import.meta.url)
    assert.equal(JSON.parse(readFileSync(manifest, "utf8")).version, version, name)
}

const hash = (left, right) => poseidon2([left, right])
const leaves = ["left", "right", "unpaired"].map((label) => new Identity(`revocation-spike/${label}`).commitment)
const [left, right, unpaired] = leaves
const zeroCases = [
    [0, "left child", hash(hash(0n, right), unpaired)],
    [1, "right child", hash(hash(left, 0n), unpaired)],
    [2, "leaf with absent right sibling", hash(hash(left, right), 0n)]
]

for (const [index, label, expectedRoot] of zeroCases) {
    const tree = new LeanIMT(hash, [...leaves])
    const oldRoot = tree.root
    const oldProof = tree.generateProof(index)
    assert.equal(oldRoot, hash(hash(left, right), unpaired))
    assert.equal(oldProof.leaf, leaves[index])
    assert(tree.verifyProof(oldProof))

    tree.update(index, 0n)
    assert.equal(tree.size, leaves.length)
    assert.equal(tree.leaves[index], 0n)
    assert.equal(tree.indexOf(oldProof.leaf), -1)
    assert.notEqual(tree.root, oldRoot)
    assert.equal(tree.root, expectedRoot)
    // verifyProof trusts the root in its argument. The caller selects the root.
    assert(tree.verifyProof(oldProof))
    assert(!tree.verifyProof({ ...oldProof, root: tree.root }))

    for (const [i, leaf] of leaves.entries()) {
        if (i === index) continue
        const proof = tree.generateProof(i)
        assert.equal(proof.leaf, leaf)
        assert.equal(proof.root, tree.root)
        assert(tree.verifyProof(proof))
        if ((i ^ 1) === index) assert.equal(proof.siblings[0], 0n)
    }

    if (index === 2) {
        const appended = new Identity("revocation-spike/appended").commitment
        tree.insert(appended)
        assert.equal(tree.root, hash(hash(left, right), hash(0n, appended)))
        assert.equal(tree.generateProof(3).siblings[0], 0n)
        assert(tree.verifyProof(tree.generateProof(3)))
    }
    console.log(`LeanIMT Zero passed: ${label}`)
}

const q = subOrder
const neutral = [0n, 1n]
const threshold = 3
const equalPoints = (a, b) => a[0] === b[0] && a[1] === b[1]
const mod = (value) => ((value % q) + q) % q
const negate = ([x, y]) => [(r - x) % r, y]

function randomScalar(nonzero = false) {
    // Rejection sampling avoids modulo bias. q is 251 bits.
    for (;;) {
        const bytes = randomBytes(32)
        bytes[0] &= 0x07
        const scalar = BigInt(`0x${bytes.toString("hex")}`)
        if (scalar < q && (!nonzero || scalar > 0n)) return scalar
    }
}

function inverse(value) {
    assert.notEqual(value, 0n)
    let base = value
    let power = q - 2n
    let result = 1n
    while (power > 0n) {
        if (power & 1n) result = mod(result * base)
        base = mod(base * base)
        power >>= 1n
    }
    return result
}

function isSubgroupPoint(point) {
    return Array.isArray(point) && point.length === 2 &&
        point.every((x) => typeof x === "bigint" && x >= 0n && x < r) &&
        inCurve(point) && equalPoints(mulPointEscalar(point, q), neutral)
}

function interpolatePoints(shares, pointOf) {
    return shares.reduce((sum, share) => {
        let numerator = 1n
        let denominator = 1n
        for (const other of shares) {
            if (other.index === share.index) continue
            numerator = mod(numerator * -other.index)
            denominator = mod(denominator * (share.index - other.index))
        }
        const weight = mod(numerator * inverse(denominator))
        return addPoint(sum, mulPointEscalar(pointOf(share), weight))
    }, neutral)
}

function challenge(ciphertext, index, publicShare, partial, t1, t2) {
    // Fixed-width big-endian integers and a domain bound to this fixture's opening.
    const transcript = createHash("sha512").update("introducer/revocation-spike/dleq/v1\0deployment-1\0key-1\0action-1\0")
    const fields = [index, ...Base8, ...ciphertext.c1, ...ciphertext.c2, ...publicShare, ...partial, ...t1, ...t2]
    for (const field of fields) {
        transcript.update(Buffer.from(field.toString(16).padStart(64, "0"), "hex"))
    }
    return mod(BigInt(`0x${transcript.digest("hex")}`))
}

function makeShare(ciphertext, { index, scalar, publicShare }) {
    const partial = mulPointEscalar(ciphertext.c1, scalar)
    const nonce = randomScalar(true)
    const t1 = mulPointEscalar(Base8, nonce)
    const t2 = mulPointEscalar(ciphertext.c1, nonce)
    const z = mod(nonce + challenge(ciphertext, index, publicShare, partial, t1, t2) * scalar)
    return { index, partial, t1, t2, z }
}

function verifyShare(ciphertext, { index, partial, t1, t2, z }, publicShares) {
    const publicShare = publicShares.get(index)
    if (!publicShare || typeof z !== "bigint" || z < 0n || z >= q ||
        ![partial, t1, t2].every(isSubgroupPoint)) return false
    const c = challenge(ciphertext, index, publicShare, partial, t1, t2)
    return equalPoints(mulPointEscalar(Base8, z), addPoint(t1, mulPointEscalar(publicShare, c))) &&
        equalPoints(mulPointEscalar(ciphertext.c1, z), addPoint(t2, mulPointEscalar(partial, c)))
}

function open(ciphertext, shares, publicShares) {
    assert(new Set(shares.map(({ index }) => index)).size === shares.length, "duplicate steward")
    assert(shares.length >= threshold, "insufficient shares")
    assert(shares.every((share) => verifyShare(ciphertext, share, publicShares)), "invalid DLEQ proof")
    return addPoint(ciphertext.c2, negate(interpolatePoints(shares, (share) => share.partial)))
}

assert.equal(q, order >> 3n)
assert.notEqual(q, r)
assert(isSubgroupPoint(Base8))
assert(!equalPoints(Base8, neutral))

const identity = new Identity(randomBytes(32))
const A = identity.publicKey
assert.equal(identity.secretScalar, deriveSecretScalar(identity.privateKey))
assert(identity.secretScalar >= 0n && identity.secretScalar < q)
assert.deepEqual(A, derivePublicKey(identity.privateKey))
assert.deepEqual(A, mulPointEscalar(Base8, identity.secretScalar))
assert(isSubgroupPoint(A))
assert(identity.commitment >= 0n && identity.commitment < r)
assert.equal(poseidon2(A), identity.commitment)

// Centralized dealer for the spike. Production stewards would run a verified DKG.
const [secret, linear, quadratic] = [randomScalar(true), randomScalar(), randomScalar(true)]
const stewards = [1n, 2n, 3n, 4n, 5n].map((index) => {
    const scalar = mod(secret + linear * index + quadratic * index * index)
    assert.notEqual(scalar, 0n, "degenerate steward share")
    return { index, scalar, publicShare: mulPointEscalar(Base8, scalar) }
})
const PK = mulPointEscalar(Base8, secret)
assert(isSubgroupPoint(PK) && !equalPoints(PK, neutral))
const publicShares = new Map(stewards.map(({ index, publicShare }) => [index, publicShare]))
assert([...publicShares.values()].every(isSubgroupPoint))

const k = randomScalar(true)
const ciphertext = {
    c1: mulPointEscalar(Base8, k),
    c2: addPoint(A, mulPointEscalar(PK, k))
}
assert(isSubgroupPoint(ciphertext.c1) && !equalPoints(ciphertext.c1, neutral))
assert(isSubgroupPoint(ciphertext.c2))
const shares = stewards.map((steward) => makeShare(ciphertext, steward))
for (const share of shares) assert(verifyShare(ciphertext, share, publicShares))

let pairs = 0
let triples = 0
for (const [i, first] of shares.entries()) {
    for (const [j, second] of shares.entries()) {
        if (j <= i) continue
        const pair = [first, second]
        assert.throws(() => open(ciphertext, pair, publicShares), /insufficient shares/)
        const wrongMask = interpolatePoints(pair, (share) => share.partial)
        assert(!equalPoints(addPoint(ciphertext.c2, negate(wrongMask)), A))
        pairs++
        for (const third of shares.slice(j + 1)) {
            const triple = [...pair, third]
            assert.deepEqual(interpolatePoints(triple, (share) => publicShares.get(share.index)), PK)
            const recovered = open(ciphertext, triple, publicShares)
            assert.deepEqual(recovered, A)
            assert.equal(poseidon2(recovered), identity.commitment)
            triples++
        }
    }
}
assert.equal(pairs, 10)
assert.equal(triples, 10)

const [first, second, third] = shares
const forged = { ...first, partial: addPoint(first.partial, Base8) }
assert(isSubgroupPoint(forged.partial))
assert(!verifyShare(ciphertext, forged, publicShares))
assert(!verifyShare(ciphertext, { ...first, z: mod(first.z + 1n) }, publicShares))
assert(!verifyShare({ ...ciphertext, c2: addPoint(ciphertext.c2, Base8) }, first, publicShares))
assert.throws(() => open(ciphertext, [forged, second, third], publicShares), /invalid DLEQ proof/)
assert.throws(() => open(ciphertext, [first, first, second], publicShares), /duplicate steward/)
console.log(`Baby Jubjub ElGamal passed: ${triples} triples recover A and C, ${pairs} pairs fail, forged and duplicate shares rejected`)
