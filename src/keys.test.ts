import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  derivePqKeyId,
  generateKeyPair,
  generatePqKeyPair,
  loadAnchorPqSigningKey,
  loadPqSigningKeyFrom,
  loadPqVerifyKey,
  pqRuntimeReady,
  resetPqProbeForTests,
  setPqProbeFaultForTests,
  signHash,
  signHashPq,
  verifyHash,
  verifyHashPq,
  writePqKeyPairFiles,
} from './keys.js'

const dirs: string[] = []

/** This process can generate an ML-DSA-87 key. Node 20 and 22 cannot. Does not touch the cached probe. */
function mlDsaAvailable(): boolean {
  try {
    const generate = generateKeyPairSync as unknown as (
      type: 'ml-dsa-87',
    ) => { publicKey: { asymmetricKeyType?: string } }
    const { publicKey } = generate('ml-dsa-87')
    return publicKey.asymmetricKeyType === 'ml-dsa-87'
  } catch {
    return false
  }
}

const mlDsa = mlDsaAvailable()

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'cnr-pq-'))
  dirs.push(dir)
  return dir
}

afterEach(() => {
  resetPqProbeForTests()
  while (dirs.length) {
    rmSync(dirs.pop() as string, { recursive: true, force: true })
  }
})

describe('ML-DSA-87 keys', () => {
  it('keeps Ed25519 sign and verify on the same functions', () => {
    const pair = generateKeyPair('ed-still')
    const signing = { keyId: pair.keyId, privateKey: createPrivateKey(pair.privatePem) }
    const verify = { keyId: pair.keyId, publicKey: createPublicKey(pair.publicPem) }
    const hash = 'sha256:' + 'ab'.repeat(32)
    const sig = signHash(signing, hash)
    expect(verifyHash(verify, hash, sig)).toBe(true)
    expect(verifyHash(verify, hash + 'x', sig)).toBe(false)
  })

  it.skipIf(!mlDsa)('generates an ML-DSA-87 pair whose key id is derived from the SPKI', () => {
    const pair = generatePqKeyPair()
    const publicKey = createPublicKey(pair.publicPem)
    const privateKey = createPrivateKey(pair.privatePem)
    expect(publicKey.asymmetricKeyType).toBe('ml-dsa-87')
    expect(privateKey.asymmetricKeyType).toBe('ml-dsa-87')
    expect(pair.keyId).toBe(derivePqKeyId(publicKey))
    expect(pair.keyId).toMatch(/^[0-9a-f]{16}$/)
  })

  it.skipIf(!mlDsa)('signs and verifies a hash, and one changed byte fails', () => {
    const pair = generatePqKeyPair()
    const signing = { keyId: pair.keyId, privateKey: createPrivateKey(pair.privatePem) }
    const verify = { keyId: pair.keyId, publicKey: createPublicKey(pair.publicPem) }
    const hash = 'sha256:' + 'cd'.repeat(32)
    const sig = signHashPq(signing, hash)
    expect(verifyHashPq(verify, hash, sig)).toBe(true)
    expect(verifyHashPq(verify, hash + 'x', sig)).toBe(false)
    const flipped = Buffer.from(sig, 'base64')
    flipped[0] ^= 0xff
    expect(verifyHashPq(verify, hash, flipped.toString('base64'))).toBe(false)
  })

  it.skipIf(!mlDsa)('loads a private PEM and a public PEM when the sidecar matches the derived id', () => {
    const dir = scratch()
    const written = writePqKeyPairFiles(join(dir, 'pq'))
    const signing = loadPqSigningKeyFrom(written.privatePath)
    const verify = loadPqVerifyKey(written.publicPath)
    expect(signing.keyId).toBe(written.keyId)
    expect(verify.keyId).toBe(written.keyId)
    const hash = 'sha256:' + 'ef'.repeat(32)
    expect(verifyHashPq(verify, hash, signHashPq(signing, hash))).toBe(true)
  })

  it.skipIf(!mlDsa)('uses the derived id when the PQ sidecar is absent', () => {
    const dir = scratch()
    const pair = generatePqKeyPair()
    const path = join(dir, 'pq.pem')
    writeFileSync(path, pair.privatePem, { mode: 0o600 })
    const signing = loadPqSigningKeyFrom(path)
    expect(signing.keyId).toBe(pair.keyId)
  })

  it.skipIf(!mlDsa)('refuses an empty PQ key-id sidecar instead of treating it as absent', () => {
    const dir = scratch()
    const pair = generatePqKeyPair()
    const privatePath = join(dir, 'pq.pem')
    const publicPath = join(dir, 'pq.pub.pem')
    writeFileSync(privatePath, pair.privatePem, { mode: 0o600 })
    writeFileSync(publicPath, pair.publicPem)
    writeFileSync(privatePath + '.keyid', '\n')
    writeFileSync(publicPath + '.keyid', '   \n')
    expect(() => loadPqSigningKeyFrom(privatePath)).toThrow(/empty keyId sidecar/)
    expect(() => loadPqVerifyKey(publicPath)).toThrow(/empty keyId sidecar/)
  })

  it.skipIf(!mlDsa)('refuses a PQ sidecar that is not the derived id', () => {
    const dir = scratch()
    const pair = generatePqKeyPair()
    const path = join(dir, 'pq.pem')
    writeFileSync(path, pair.privatePem, { mode: 0o600 })
    writeFileSync(path + '.keyid', 'not-the-derived-id\n')
    expect(() => loadPqSigningKeyFrom(path)).toThrow(/ML-DSA-87/)
    expect(() => loadPqSigningKeyFrom(path)).toThrow(/keyId/)
  })

  it('refuses an Ed25519 key loaded as ML-DSA-87, by name', () => {
    const dir = scratch()
    const pair = generateKeyPair('not-pq')
    const path = join(dir, 'ed.pem')
    writeFileSync(path, pair.privatePem, { mode: 0o600 })
    writeFileSync(path + '.keyid', pair.keyId + '\n')
    expect(() => loadPqSigningKeyFrom(path)).toThrow(/ML-DSA-87/)
    expect(() => loadPqSigningKeyFrom(path)).toThrow(/ed25519/)
  })

  it.skipIf(!mlDsa)('refuses a public PEM whose sidecar does not match, and a private PEM presented as public', () => {
    const dir = scratch()
    const written = writePqKeyPairFiles(join(dir, 'pq'))
    writeFileSync(written.publicKeyIdPath, 'ffffeeeeddddcccc\n')
    expect(() => loadPqVerifyKey(written.publicPath)).toThrow(/ML-DSA-87/)
    expect(() => loadPqVerifyKey(written.privatePath)).toThrow(/private PEM/)
  })

  it.skipIf(!mlDsa)('reads CONARIUM_ANCHOR_PQ_SIGNING_KEY and refuses a mismatched CONARIUM_ANCHOR_PQ_KEY_ID', () => {
    const dir = scratch()
    const written = writePqKeyPairFiles(join(dir, 'anchor-pq'))
    const prevPath = process.env.CONARIUM_ANCHOR_PQ_SIGNING_KEY
    const prevId = process.env.CONARIUM_ANCHOR_PQ_KEY_ID
    process.env.CONARIUM_ANCHOR_PQ_SIGNING_KEY = written.privatePath
    delete process.env.CONARIUM_ANCHOR_PQ_KEY_ID
    try {
      expect(loadAnchorPqSigningKey().keyId).toBe(written.keyId)
      process.env.CONARIUM_ANCHOR_PQ_KEY_ID = 'ffffeeeeddddcccc'
      expect(() => loadAnchorPqSigningKey()).toThrow(/ML-DSA-87/)
    } finally {
      if (prevPath === undefined) delete process.env.CONARIUM_ANCHOR_PQ_SIGNING_KEY
      else process.env.CONARIUM_ANCHOR_PQ_SIGNING_KEY = prevPath
      if (prevId === undefined) delete process.env.CONARIUM_ANCHOR_PQ_KEY_ID
      else process.env.CONARIUM_ANCHOR_PQ_KEY_ID = prevId
    }
  })

  it('caches the runtime probe, and a fault set before the first probe fails closed until reset', () => {
    resetPqProbeForTests()
    expect(pqRuntimeReady()).toBe(mlDsa)
    setPqProbeFaultForTests('both')
    expect(pqRuntimeReady()).toBe(mlDsa)

    resetPqProbeForTests()
    setPqProbeFaultForTests('sign')
    expect(pqRuntimeReady()).toBe(false)
    expect(pqRuntimeReady()).toBe(false)

    resetPqProbeForTests()
    setPqProbeFaultForTests('verify')
    expect(pqRuntimeReady()).toBe(false)

    resetPqProbeForTests()
    expect(pqRuntimeReady()).toBe(mlDsa)
  })
})
