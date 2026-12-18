/**
 * Countersign records shared by the Node CLI test and the Go diff.
 *
 * Signed here with node:crypto, not through dist/ or supertest, so the
 * Go differential job can run this file without an install or a build.
 * Hybrid cases need ML-DSA-87. A runtime that cannot generate that key
 * (Node 20 and 22) skips them and still returns the classic cases.
 */
import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const HASH = 'sha256:' + 'ab'.repeat(32)
const HASH2 = 'sha256:' + 'cd'.repeat(32)
const ML_DSA_87_SIG_LEN = 4627
export const HYBRID_SKIP_REASON = 'this runtime cannot generate ML-DSA-87; classic vectors still run'

function canonicalize(obj) {
  return canonValue(obj)
}

function canonValue(v) {
  if (v === null) return 'null'
  if (v === undefined) throw new Error('canonicalize: undefined is not allowed (omit the field)')
  if (typeof v === 'boolean') return v ? 'true' : 'false'
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('canonicalize: non-finite number')
    return JSON.stringify(v)
  }
  if (typeof v === 'string') return JSON.stringify(v)
  if (Array.isArray(v)) return '[' + v.map(canonValue).join(',') + ']'
  if (typeof v === 'object') {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort()
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonValue(v[k])).join(',') + '}'
  }
  throw new Error(`canonicalize: unsupported type ${typeof v}`)
}

function countersignDigest(record) {
  const copy = { ...record }
  delete copy.sig
  delete copy.pqSig
  return 'sha256:' + createHash('sha256').update(canonicalize(copy)).digest('hex')
}

function derivePqKeyId(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(der).digest().subarray(0, 8).toString('hex')
}

function tryMlDsaKeyPair() {
  try {
    const pair = generateKeyPairSync('ml-dsa-87')
    if (pair.publicKey.asymmetricKeyType !== 'ml-dsa-87') return null
    const message = Buffer.from('conarium-pq-probe-v1')
    const signature = cryptoSign(null, message, pair.privateKey)
    if (signature.length !== ML_DSA_87_SIG_LEN) return null
    if (!cryptoVerify(null, message, pair.publicKey, signature)) return null
    return pair
  } catch {
    return null
  }
}

function flipB64(value) {
  const buf = Buffer.from(value, 'base64')
  buf[0] ^= 0xff
  return buf.toString('base64')
}

function writeRecord(dir, name, record) {
  const file = join(dir, name)
  writeFileSync(file, JSON.stringify(record) + '\n')
  return file
}

function signEd(privateKey, digest) {
  return cryptoSign(null, Buffer.from(digest, 'utf8'), privateKey).toString('base64')
}

function signPq(privateKey, digest) {
  return cryptoSign(null, Buffer.from(digest, 'utf8'), privateKey).toString('base64')
}

function withEd(body, ed) {
  const digest = countersignDigest(body)
  return {
    ...body,
    sig: { alg: 'Ed25519', keyId: ed.id, value: signEd(ed.privateKey, digest) },
  }
}

function withBoth(body, ed, pq) {
  const digest = countersignDigest(body)
  return {
    ...body,
    sig: { alg: 'Ed25519', keyId: ed.id, value: signEd(ed.privateKey, digest) },
    pqSig: { alg: 'ML-DSA-87', keyId: pq.id, value: signPq(pq.privateKey, digest) },
  }
}

function classicBody(type, digest) {
  return {
    type,
    id: `classic-${type}`,
    digest,
    hash: '22'.repeat(32),
    owner: 'acme',
    seq: 1,
    prevHash: '00'.repeat(32),
  }
}

function hybridBody(type, edId, pqId) {
  return {
    type,
    id: `hybrid-${type}`,
    digest: HASH,
    hash: '11'.repeat(32),
    owner: 'acme',
    seq: 1,
    prevHash: '00'.repeat(32),
    edKeyId: edId,
    pqKeyId: pqId,
    role: `countersign-${type}`,
  }
}

/**
 * @param {{ probe?: () => import('node:crypto').KeyPairKeyObjectResult | null, quiet?: boolean }} [opts]
 * `probe` defaults to this process. Pass `() => null` to take the incapable path.
 * `quiet` skips the reason line; the real CI path prints it.
 */
export async function buildHybridVectors(opts = {}) {
  const probe = opts.probe || tryMlDsaKeyPair
  const dir = mkdtempSync(join(tmpdir(), 'cnr-hybrid-vec-'))
  const edPair = generateKeyPairSync('ed25519')
  const ed = { id: 'hybrid-ed', privateKey: edPair.privateKey, publicKey: edPair.publicKey }
  const edPub = join(dir, 'ed.pub.pem')
  writeFileSync(edPub, ed.publicKey.export({ type: 'spki', format: 'pem' }))
  writeFileSync(edPub + '.keyid', ed.id + '\n')

  const bothOk = { exitCode: 0, ed: 'ok', pq: 'ok' }
  const unsupported = { exitCode: 13, ed: 'ok', pq: 'unsupported-runtime' }
  const cases = []

  const pqPair = probe()
  let pqPub = null
  let hybridSkipped = false
  let reason = ''
  if (!pqPair) {
    hybridSkipped = true
    reason = HYBRID_SKIP_REASON
    if (!opts.quiet) console.log(`SKIP  hybrid countersign vectors: ${reason}`)
  } else {
    const pq = {
      id: derivePqKeyId(pqPair.publicKey),
      privateKey: pqPair.privateKey,
      publicKey: pqPair.publicKey,
    }
    pqPub = join(dir, 'pq.pub.pem')
    writeFileSync(pqPub, pq.publicKey.export({ type: 'spki', format: 'pem' }))
    writeFileSync(pqPub + '.keyid', pq.id + '\n')

    const submit = withBoth(hybridBody('submit', ed.id, pq.id), ed, pq)
    const stamp = withBoth(hybridBody('stamp', ed.id, pq.id), ed, pq)
    const upgrade = withBoth(hybridBody('upgrade', ed.id, pq.id), ed, pq)
    const stripped = { ...submit }
    delete stripped.pqSig
    const wrongId = { ...upgrade, pqSig: { ...upgrade.pqSig, keyId: 'ffffeeeeddddcccc' } }
    const flippedEd = { ...stamp, sig: { ...stamp.sig, value: flipB64(stamp.sig.value) } }
    const flippedPq = { ...submit, pqSig: { ...submit.pqSig, value: flipB64(submit.pqSig.value) } }
    const noRole = withBoth((() => {
      const body = hybridBody('submit', ed.id, pq.id)
      delete body.role
      return body
    })(), ed, pq)
    const noEdKey = withBoth((() => {
      const body = hybridBody('submit', ed.id, pq.id)
      delete body.edKeyId
      return body
    })(), ed, pq)
    const pinnedLegacy = withBoth(hybridBody('upgrade', ed.id, pq.id), ed, pq)

    const pinned = (name, file, expect) => cases.push({ name, file, policy: 'hybrid-optional', pinPq: true, expect })
    pinned('valid hybrid submit', writeRecord(dir, 'submit.json', submit), { capable: bothOk, incapable: unsupported })
    pinned('valid hybrid stamp', writeRecord(dir, 'stamp.json', stamp), { capable: bothOk, incapable: unsupported })
    pinned('valid hybrid upgrade', writeRecord(dir, 'upgrade.json', upgrade), { capable: bothOk, incapable: unsupported })
    pinned('pq signature removed', writeRecord(dir, 'stripped.json', stripped), {
      capable: { exitCode: 13, ed: 'ok', pq: 'missing' },
      incapable: { exitCode: 13, ed: 'ok', pq: 'missing' },
    })
    pinned('wrong pq key id', writeRecord(dir, 'wrong-id.json', wrongId), {
      capable: { exitCode: 13, ed: 'ok', pq: 'invalid' },
      incapable: { exitCode: 13, ed: 'ok', pq: 'invalid' },
    })
    pinned('ed25519 signature byte flipped', writeRecord(dir, 'flip-ed.json', flippedEd), {
      capable: { exitCode: 13, ed: 'invalid', pq: 'ok' },
      incapable: { exitCode: 13, ed: 'invalid', pq: 'unsupported-runtime' },
    })
    pinned('pq signature byte flipped', writeRecord(dir, 'flip-pq.json', flippedPq), {
      capable: { exitCode: 13, ed: 'ok', pq: 'invalid' },
      incapable: { exitCode: 13, ed: 'ok', pq: 'unsupported-runtime' },
    })
    cases.push({
      name: 'hybrid record missing role',
      file: writeRecord(dir, 'missing-role.json', noRole),
      policy: 'legacy',
      pinPq: true,
      expect: {
        capable: { exitCode: 13, ed: 'ok', pq: 'ok' },
        incapable: { exitCode: 13, ed: 'ok', pq: 'unsupported-runtime' },
      },
    })
    cases.push({
      name: 'hybrid record missing edKeyId',
      file: writeRecord(dir, 'missing-ed.json', noEdKey),
      policy: 'legacy',
      pinPq: true,
      expect: {
        capable: { exitCode: 13, ed: 'invalid', pq: 'ok' },
        incapable: { exitCode: 13, ed: 'invalid', pq: 'unsupported-runtime' },
      },
    })
    cases.push({
      name: 'pinned pq key under legacy',
      file: writeRecord(dir, 'pinned-legacy.json', pinnedLegacy),
      policy: 'legacy',
      pinPq: true,
      expect: {
        capable: bothOk,
        incapable: { exitCode: 0, ed: 'ok', pq: 'unsupported-runtime' },
      },
    })
  }

  const classicSubmit = withEd(classicBody('submit', HASH2), ed)
  const classicStamp = withEd(classicBody('stamp', HASH2), ed)
  cases.push({
    name: 'classic record under hybrid-required',
    file: writeRecord(dir, 'classic-required.json', classicSubmit),
    policy: 'hybrid-required',
    pinPq: false,
    expect: {
      capable: { exitCode: 13, ed: 'ok', pq: 'missing' },
      incapable: { exitCode: 13, ed: 'ok', pq: 'missing' },
    },
  })
  cases.push({
    name: 'classic stamp under legacy',
    file: writeRecord(dir, 'classic-stamp.json', classicStamp),
    policy: 'legacy',
    pinPq: false,
    expect: {
      capable: { exitCode: 0, ed: 'ok', pq: 'missing' },
      incapable: { exitCode: 0, ed: 'ok', pq: 'missing' },
    },
  })

  return { dir, edPub, pqPub, cases, hybridSkipped, reason }
}
