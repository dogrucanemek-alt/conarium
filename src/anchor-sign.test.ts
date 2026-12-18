import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'crypto'
import { afterEach, describe, expect, it } from 'vitest'
import {
  countersignBody,
  countersignDigest,
  isServablePublicPem,
  signAnchorRecord,
  verifyAnchorRecord,
  verifyCountersignRecord,
  type CountersignPolicy,
} from './anchor-sign.js'
import {
  generateKeyPair,
  generatePqKeyPair,
  resetPqProbeForTests,
  setPqProbeFaultForTests,
  signHash,
  signHashPq,
  verifyHash,
  verifyHashPq,
} from './keys.js'

/** Node 20 and 22 throw on ML-DSA-87. The classic suite below does not need it. */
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

function keys() {
  const pair = generateKeyPair('sign-test')
  return {
    signing: { keyId: pair.keyId, privateKey: createPrivateKey(pair.privatePem) },
    verify: { keyId: pair.keyId, publicKey: createPublicKey(pair.publicPem) },
    publicPem: pair.publicPem,
    privatePem: pair.privatePem,
  }
}

describe('anchor countersign', () => {
  it('signs with receipt canonicalize and fails if one byte changes', () => {
    const { signing, verify } = keys()
    const signed = signAnchorRecord(
      { id: 'a', hash: 'sha256:' + 'ab'.repeat(32), owner: 'acme', seq: 1 },
      signing,
    )
    expect(signed.sig.alg).toBe('Ed25519')
    expect(signed.sig.keyId).toBe('sign-test')
    expect(verifyAnchorRecord(signed, verify)).toBe(true)

    const flipped = { ...signed, owner: 'globex' }
    expect(verifyAnchorRecord(flipped, verify)).toBe(false)
    expect(countersignDigest(signed)).toBe(countersignDigest({ ...signed, sig: { alg: 'Ed25519', keyId: 'x', value: 'y' } }))
  })

  it('refuses a private PEM the way the proof route does', () => {
    const { publicPem, privatePem } = keys()
    expect(isServablePublicPem(publicPem)).toBe(true)
    expect(isServablePublicPem(privatePem)).toBe(false)
    expect(isServablePublicPem('not a key')).toBe(false)
  })
})

function flipCanonical(b64: string): string {
  const buf = Buffer.from(b64, 'base64')
  buf[0] ^= 0xff
  return buf.toString('base64')
}

function hybridInput(type: 'submit' | 'stamp' | 'upgrade') {
  return {
    type,
    id: 'a',
    digest: 'sha256:' + 'ab'.repeat(32),
    hash: '11'.repeat(32),
    owner: 'acme',
    seq: 1,
    prevHash: '00'.repeat(32),
  }
}

function resign(
  body: Record<string, unknown>,
  ed: { keyId: string; privateKey: ReturnType<typeof createPrivateKey> },
  pq: { keyId: string; privateKey: ReturnType<typeof createPrivateKey> },
) {
  const digest = countersignDigest(body)
  return {
    ...body,
    sig: { alg: 'Ed25519' as const, keyId: ed.keyId, value: signHash(ed, digest) },
    pqSig: { alg: 'ML-DSA-87' as const, keyId: pq.keyId, value: signHashPq(pq, digest) },
  }
}

afterEach(() => {
  resetPqProbeForTests()
})

describe.skipIf(!mlDsa)('hybrid countersign records', () => {
  function material() {
    const ed = keys()
    const pqPair = generatePqKeyPair()
    const pq = {
      signing: { keyId: pqPair.keyId, privateKey: createPrivateKey(pqPair.privatePem) },
      verify: { keyId: pqPair.keyId, publicKey: createPublicKey(pqPair.publicPem) },
      publicPem: pqPair.publicPem,
      privatePem: pqPair.privatePem,
    }
    const pins = { ed25519: ed.verify, pq: pq.verify }
    return { ed, pq, pins }
  }

  it('is byte-for-byte today when no PQ key is passed', () => {
    const { signing } = keys()
    const input = { id: 'a', hash: 'sha256:' + 'ab'.repeat(32), owner: 'acme', seq: 1 }
    const signed = signAnchorRecord(input, signing)
    expect(JSON.stringify(signed)).toBe(JSON.stringify(signAnchorRecord(input, signing, undefined)))
    expect(Object.keys(signed)).toEqual(['id', 'hash', 'owner', 'seq', 'sig'])
    expect(signed.pqSig).toBeUndefined()
    expect('edKeyId' in signed).toBe(false)
    expect('pqKeyId' in signed).toBe(false)
    expect('role' in signed).toBe(false)
  })

  it('names both keys and the role in the body, and both signatures cover that digest', () => {
    const { ed, pq, pins } = material()
    for (const type of ['submit', 'stamp', 'upgrade'] as const) {
      const signed = signAnchorRecord(hybridInput(type), ed.signing, pq.signing)
      expect(signed.role).toBe(`countersign-${type}`)
      expect(signed.edKeyId).toBe(ed.signing.keyId)
      expect(signed.pqKeyId).toBe(pq.signing.keyId)
      expect(signed.pqSig.alg).toBe('ML-DSA-87')
      expect(signed.pqSig.keyId).toBe(pq.signing.keyId)
      const digest = countersignDigest(signed)
      expect(verifyHash(ed.verify, digest, signed.sig.value)).toBe(true)
      expect(verifyHashPq(pq.verify, digest, signed.pqSig.value)).toBe(true)
      expect(verifyAnchorRecord(signed, ed.verify)).toBe(true)
      expect(verifyCountersignRecord(signed, 'hybrid-required', pins).ok).toBe(true)
    }
  })

  it('drops sig and pqSig from the countersign body', () => {
    const { ed, pq } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)
    const body = countersignBody(signed)
    expect(body.sig).toBeUndefined()
    expect(body.pqSig).toBeUndefined()
    expect(body.pqKeyId).toBe(pq.signing.keyId)
    expect(body.role).toBe('countersign-submit')
    expect(countersignDigest(signed)).toBe(
      countersignDigest({
        ...signed,
        sig: { alg: 'Ed25519', keyId: 'other', value: 'AAAA' },
        pqSig: { alg: 'ML-DSA-87', keyId: 'other', value: 'AAAA' },
      }),
    )
  })

  it('refuses a hybrid record whose pqSig was removed', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)
    const stripped = { ...signed }
    delete stripped.pqSig
    expect(verifyAnchorRecord(stripped, ed.verify)).toBe(true)
    const verdict = verifyCountersignRecord(stripped, 'hybrid-optional', pins)
    expect(verdict.ok).toBe(false)
    expect(verdict.pq.status).toBe('missing')
    expect(verdict.refusal).toBe('pq-missing')
    expect(verdict.ed25519.status).toBe('ok')
  })

  it('refuses one changed byte of the Ed25519 signature and of the PQ signature', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)
    const badEd = { ...signed, sig: { ...signed.sig, value: flipCanonical(signed.sig.value) } }
    const edVerdict = verifyCountersignRecord(badEd, 'hybrid-optional', pins)
    expect(edVerdict.ok).toBe(false)
    expect(edVerdict.ed25519.status).toBe('invalid')
    expect(verifyAnchorRecord(badEd, ed.verify)).toBe(false)

    const badPq = { ...signed, pqSig: { ...signed.pqSig, value: flipCanonical(signed.pqSig.value) } }
    const pqVerdict = verifyCountersignRecord(badPq, 'hybrid-optional', pins)
    expect(pqVerdict.ok).toBe(false)
    expect(pqVerdict.pq.status).toBe('invalid')
    expect(pqVerdict.refusal).toBe('pq-invalid')
    expect(pqVerdict.ed25519.status).toBe('ok')
  })

  it('refuses a pqSig whose keyId is not the one the body names', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)
    const moved = { ...signed, pqSig: { ...signed.pqSig, keyId: 'ffffeeeeddddcccc' } }
    const verdict = verifyCountersignRecord(moved, 'hybrid-optional', pins)
    expect(verdict.ok).toBe(false)
    expect(verdict.pq.status).toBe('invalid')
    expect(verdict.refusal).toBe('pq-key-mismatch')
  })

  it('verifies a classic record for an Ed25519 caller and refuses it when a PQ key is pinned or required', () => {
    const { ed, pq } = material()
    const input = { id: 'a', hash: 'sha256:' + 'ab'.repeat(32), owner: 'acme', seq: 1 }
    const signed = signAnchorRecord(input, ed.signing)
    expect(verifyAnchorRecord(signed, ed.verify)).toBe(true)
    expect(verifyCountersignRecord(signed, 'legacy', { ed25519: ed.verify }).ok).toBe(true)
    expect(verifyCountersignRecord(signed, 'hybrid-optional', { ed25519: ed.verify }).pq.status).toBe('missing')
    expect(verifyCountersignRecord(signed, 'hybrid-optional', { ed25519: ed.verify }).ok).toBe(true)

    const policies: CountersignPolicy[] = ['legacy', 'hybrid-optional', 'hybrid-required']
    for (const policy of policies) {
      const pinned = verifyCountersignRecord(signed, policy, { ed25519: ed.verify, pq: pq.verify })
      expect(pinned.ok).toBe(false)
      expect(pinned.pq.status).toBe('missing')
      expect(pinned.refusal).toBe('pq-missing')
    }
    const required = verifyCountersignRecord(signed, 'hybrid-required', { ed25519: ed.verify })
    expect(required.ok).toBe(false)
    expect(required.refusal).toBe('pq-missing')
  })

  it('refuses a hybrid record that omits role even when both signatures verify', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)
    const body = countersignBody(signed)
    delete body.role
    const resigned = resign(body, ed.signing, pq.signing)
    const verdict = verifyCountersignRecord(resigned, 'legacy', pins)
    expect(verdict.ok).toBe(false)
    expect(verdict.refusal).toBe('wrong-role')
    expect(verdict.ed25519.status).toBe('ok')
    expect(verdict.pq.status).toBe('ok')
  })

  it('refuses a hybrid record that omits edKeyId even when both signatures verify', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('stamp'), ed.signing, pq.signing)
    const body = countersignBody(signed)
    delete body.edKeyId
    const resigned = resign(body, ed.signing, pq.signing)
    const verdict = verifyCountersignRecord(resigned, 'legacy', pins)
    expect(verdict.ok).toBe(false)
    expect(verdict.ed25519.status).toBe('invalid')
    expect(verdict.pq.status).toBe('ok')
    expect(verdict.refusal).toBe('ed25519-invalid')
  })

  it('refuses a pinned PQ signature that does not verify, including under legacy', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)
    const bad = { ...signed, pqSig: { ...signed.pqSig, value: flipCanonical(signed.pqSig.value) } }
    const verdict = verifyCountersignRecord(bad, 'legacy', pins)
    expect(verdict.ok).toBe(false)
    expect(verdict.pq.status).toBe('invalid')
    expect(verdict.refusal).toBe('pq-invalid')
    expect(verdict.ed25519.status).toBe('ok')
  })

  it('refuses an orphan pqSig, a wrong role, and a wrong algorithm by name', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)

    const orphanBody = countersignBody(signed)
    delete orphanBody.pqKeyId
    const orphan = resign(orphanBody, ed.signing, pq.signing)
    const orphanVerdict = verifyCountersignRecord(orphan, 'legacy', pins)
    expect(orphanVerdict.ok).toBe(false)
    expect(orphanVerdict.refusal).toBe('pq-orphaned')

    const roleBody = countersignBody(signed)
    roleBody.role = 'countersign-stamp'
    const wrongRole = resign(roleBody, ed.signing, pq.signing)
    const roleVerdict = verifyCountersignRecord(wrongRole, 'hybrid-required', pins)
    expect(roleVerdict.ok).toBe(false)
    expect(roleVerdict.refusal).toBe('wrong-role')
    expect(roleVerdict.ed25519.status).toBe('ok')
    expect(roleVerdict.pq.status).toBe('ok')

    const wrongPqAlg = { ...signed, pqSig: { ...signed.pqSig, alg: 'ML-DSA-44' } }
    const algVerdict = verifyCountersignRecord(wrongPqAlg, 'hybrid-optional', pins)
    expect(algVerdict.ok).toBe(false)
    expect(algVerdict.refusal).toBe('wrong-algorithm')
    expect(algVerdict.pq.detail).toMatch(/ML-DSA-87/)
    expect(algVerdict.pq.detail).toMatch(/ML-DSA-44/)

    const wrongEdAlg = { ...signed, sig: { ...signed.sig, alg: 'EdDSA' } }
    const edAlg = verifyCountersignRecord(wrongEdAlg, 'legacy', { ed25519: ed.verify })
    expect(edAlg.ok).toBe(false)
    expect(edAlg.refusal).toBe('wrong-algorithm')
    expect(edAlg.ed25519.detail).toMatch(/Ed25519/)
  })

  it('trusts the pinned public key, not the key id alone', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('submit'), ed.signing, pq.signing)
    const otherPair = generatePqKeyPair()
    const other = { keyId: otherPair.keyId, publicKey: createPublicKey(otherPair.publicPem) }
    const wrongPin = verifyCountersignRecord(signed, 'hybrid-optional', { ed25519: ed.verify, pq: other })
    expect(wrongPin.ok).toBe(false)
    expect(wrongPin.refusal).toBe('pq-key-mismatch')

    const sameIdDifferentKey = { keyId: ed.signing.keyId, publicKey: createPublicKey(generateKeyPair('other-ed').publicPem) }
    expect(verifyAnchorRecord(signed, sameIdDifferentKey)).toBe(false)
    expect(verifyCountersignRecord(signed, 'hybrid-optional', pins).ok).toBe(true)
  })

  it('accepts legacy when a pinned PQ signature cannot be checked, and refuses the stricter policies', () => {
    const { ed, pq, pins } = material()
    const signed = signAnchorRecord(hybridInput('upgrade'), ed.signing, pq.signing)
    resetPqProbeForTests()
    setPqProbeFaultForTests('verify')
    const optional = verifyCountersignRecord(signed, 'hybrid-optional', pins)
    expect(optional.ok).toBe(false)
    expect(optional.pq.status).toBe('unsupported-runtime')
    expect(optional.refusal).toBe('pq-unsupported-runtime')
    expect(optional.ed25519.status).toBe('ok')

    const required = verifyCountersignRecord(signed, 'hybrid-required', pins)
    expect(required.ok).toBe(false)
    expect(required.pq.status).toBe('unsupported-runtime')

    const legacy = verifyCountersignRecord(signed, 'legacy', pins)
    expect(legacy.ok).toBe(true)
    expect(legacy.pq.status).toBe('unsupported-runtime')
    expect(legacy.refusal).toBeUndefined()
  })

  it('refuses a private ML-DSA-87 PEM the way it refuses a private Ed25519 PEM', () => {
    const pair = generatePqKeyPair()
    expect(isServablePublicPem(pair.publicPem)).toBe(true)
    expect(isServablePublicPem(pair.privatePem)).toBe(false)
  })
})
