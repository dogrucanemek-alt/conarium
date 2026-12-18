/**
 * Offline VERAX countersign checks. Node builtins only: this module imports
 * nothing from src/, so a third party can read the verifier without the package.
 *
 * The CLI entry is bin/conarium-countersign-verify.mjs. Importing this file
 * does not run main. Executing this file exits 20; it does not verify.
 * The entry calls main() on every launch, including when npm's bin link is a
 * different path than this file.
 *
 * Usage (from the entry):
 *   conarium-countersign-verify <record.json> --pubkey <path>
 *       [--pubkey-pq <path>] [--policy legacy|hybrid-optional|hybrid-required]
 *       [--inclusion <proof.json>] [--log-url <url>]
 *   conarium-countersign-verify --pq-capability
 *
 * Exit codes (same class as conarium-verify):
 *   0   signature valid; inclusion valid if a proof or log URL was given
 *  13   signature invalid / no pubkey / unknown keyId
 *  14   inclusion proof present and false (record not in the claimed path)
 *  15   log COULD NOT BE CHECKED (URL unreachable) — not the same as 14
 *  20   schema invalid / file missing
 */
import { createHash, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'crypto'
import { existsSync, readFileSync, realpathSync, writeSync } from 'fs'
import { fileURLToPath } from 'node:url'
import { resolve } from 'node:path'

function canonicalize(obj) {
  return canonValue(obj)
}

function canonValue(v) {
  if (v === null) return 'null'
  if (v === undefined) {
    throw new Error('canonicalize: undefined is not allowed (omit the field)')
  }
  if (typeof v === 'boolean') return v ? 'true' : 'false'
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('canonicalize: non-finite number')
    return JSON.stringify(v)
  }
  if (typeof v === 'string') return JSON.stringify(v)
  if (Array.isArray(v)) {
    return '[' + v.map(canonValue).join(',') + ']'
  }
  if (typeof v === 'object') {
    const keys = Object.keys(v)
      .filter((k) => v[k] !== undefined)
      .sort()
    const parts = []
    for (const k of keys) {
      parts.push(JSON.stringify(k) + ':' + canonValue(v[k]))
    }
    return '{' + parts.join(',') + '}'
  }
  throw new Error(`canonicalize: unsupported type ${typeof v}`)
}

const ML_DSA_87_SIG_LEN = 4627
const ROLES = {
  submit: 'countersign-submit',
  stamp: 'countersign-stamp',
  upgrade: 'countersign-upgrade',
}
const POLICIES = new Set(['legacy', 'hybrid-optional', 'hybrid-required'])

function countersignDigest(record) {
  const copy = { ...record }
  delete copy.sig
  delete copy.pqSig
  const digest = createHash('sha256').update(canonicalize(copy)).digest('hex')
  return `sha256:${digest}`
}

let pqProbeFault
let capabilityCache

/**
 * Test seam. Call before the first probe. Only `sign`, `verify`, and `both`
 * are stored, and each one makes the probe fail. Anything else clears it.
 * This function does not read the environment.
 */
export function setPqProbeFaultForTests(fault) {
  if (fault === 'sign' || fault === 'verify' || fault === 'both') pqProbeFault = fault
  else pqProbeFault = undefined
}

function pqCapability() {
  if (capabilityCache) return capabilityCache
  if (pqProbeFault === 'sign' || pqProbeFault === 'verify' || pqProbeFault === 'both') {
    capabilityCache = 'incapable'
    return capabilityCache
  }
  try {
    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87')
    const message = Buffer.from('conarium-pq-probe-v1')
    const signature = cryptoSign(null, message, privateKey)
    if (signature.length !== ML_DSA_87_SIG_LEN || publicKey.asymmetricKeyType !== 'ml-dsa-87') {
      capabilityCache = 'incapable'
      return capabilityCache
    }
    capabilityCache = cryptoVerify(null, message, publicKey, signature) ? 'capable' : 'incapable'
  } catch {
    capabilityCache = 'incapable'
  }
  return capabilityCache
}

function pqKeyIdFromDer(der) {
  return createHash('sha256').update(der).digest().subarray(0, 8).toString('hex')
}

function derivePqKeyId(publicKey) {
  return pqKeyIdFromDer(publicKey.export({ type: 'spki', format: 'der' }))
}

function spkiDerFromPublicPem(pem) {
  const match = String(pem).match(/-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----/)
  if (!match) return null
  const body = match[1].replace(/\s+/g, '')
  if (body.length === 0 || body.length % 4 !== 0) return null
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return null
  const der = Buffer.from(body, 'base64')
  if (der.length === 0 || der.toString('base64') !== body) return null
  return der
}

function pqSidecarError(path, keyId) {
  const sidecar = `${path}.keyid`
  if (!existsSync(sidecar)) return null
  const named = readFileSync(sidecar, 'utf-8').trim()
  if (!named) return { error: `empty keyId sidecar: ${sidecar}`, code: 13 }
  if (named !== keyId) {
    return { error: `keyId sidecar does not match the ML-DSA-87 public key at ${path}`, code: 13 }
  }
  return null
}

function isPlain(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function decodeCanonicalBase64(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length % 4 !== 0) return null
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null
  const buf = Buffer.from(s, 'base64')
  if (buf.toString('base64') !== s) return null
  return buf
}

function verifyHash(publicKey, hash, signatureBase64) {
  const sigBuf = decodeCanonicalBase64(signatureBase64)
  if (!sigBuf) return false
  try {
    return cryptoVerify(null, Buffer.from(hash, 'utf-8'), publicKey, sigBuf)
  } catch {
    return false
  }
}

function verifyInclusionProof(record, proof) {
  if (!proof || typeof proof !== 'object') return false
  if (proof.seq !== record.seq || proof.hash !== record.hash || proof.prevHash !== record.prevHash) {
    return false
  }
  if (!Array.isArray(proof.path) || proof.path.length === 0) return false
  if (proof.path[0].hash !== record.hash || proof.path[0].seq !== record.seq) return false
  let prev = record.prevHash
  for (const step of proof.path) {
    if (!step || step.prevHash !== prev) return false
    prev = step.hash
  }
  const last = proof.path[proof.path.length - 1]
  return last.hash === proof.head?.hash && last.seq === proof.head?.seq
}

function usage(msg) {
  if (msg) console.error(msg)
  console.error(
    'Usage: conarium-countersign-verify <record.json> --pubkey <path> [--pubkey-pq <path>] [--policy legacy|hybrid-optional|hybrid-required] [--inclusion <proof.json>] [--log-url <url>]',
  )
}

function parseArgs(argv) {
  const out = { target: null, pubkey: null, pubkeyPq: null, inclusion: null, logUrl: null, policy: 'legacy', pqCapability: false }
  const args = [...argv]
  while (args.length) {
    const a = args.shift()
    if (a === '--pubkey') {
      const p = args.shift()
      if (!p) throw new Error('--pubkey requires a path')
      out.pubkey = p
    } else if (a === '--inclusion') {
      const p = args.shift()
      if (!p) throw new Error('--inclusion requires a path')
      out.inclusion = p
    } else if (a === '--log-url') {
      const p = args.shift()
      if (!p) throw new Error('--log-url requires a URL')
      out.logUrl = p
    } else if (a === '--pubkey-pq') {
      const p = args.shift()
      if (!p) throw new Error('--pubkey-pq requires a path')
      out.pubkeyPq = p
    } else if (a === '--policy') {
      const p = args.shift()
      if (!p) throw new Error('--policy requires a value')
      out.policy = p
    } else if (a === '--pq-capability') {
      out.pqCapability = true
    } else if (a === '--help' || a === '-h') {
      usage()
      process.exit(0)
    } else if (a.startsWith('-')) {
      throw new Error(`unknown flag: ${a}`)
    } else if (!out.target) {
      out.target = a
    } else {
      throw new Error(`unexpected argument: ${a}`)
    }
  }
  return out
}

function fail(code, msg) {
  console.error(msg)
  process.exit(code)
}

function loadRecord(path) {
  if (!existsSync(path)) return { error: `path not found: ${path}`, code: 20 }
  let raw
  try {
    raw = readFileSync(path, 'utf-8').trim()
  } catch (err) {
    return { error: `cannot read ${path}: ${err.message}`, code: 20 }
  }
  // Whole file first: the usage line says <record.json>, and anyone who saves an
  // API response readably (`curl … | jq . > record.json`) has a pretty-printed
  // object whose first line is just "{". Parsing only that line rejected valid
  // JSON with "invalid JSON" — the instruction failing for the natural form of
  // its own documented input. The single-line path stays for a store line
  // lifted straight out of the JSONL log.
  let rec
  try {
    rec = JSON.parse(raw)
  } catch {
    try {
      rec = JSON.parse(raw.split('\n')[0])
    } catch (err) {
      return { error: `invalid JSON: ${err.message}`, code: 20 }
    }
  }
  if (!rec || typeof rec !== 'object') return { error: 'record must be an object', code: 20 }
  if (rec.type !== 'submit' && rec.type !== 'upgrade' && rec.type !== 'stamp') {
    return { error: 'schema: type must be submit, stamp, or upgrade', code: 20 }
  }
  if (typeof rec.id !== 'string' || !rec.id) return { error: 'schema: missing id', code: 20 }
  if (typeof rec.digest !== 'string' || !/^sha256:[0-9a-fA-F]{64}$/.test(rec.digest)) {
    return { error: 'schema: digest must be sha256:<64 hex>', code: 20 }
  }
  if (typeof rec.hash !== 'string' || !/^[0-9a-f]{64}$/.test(rec.hash)) {
    return { error: 'schema: hash must be 64 hex chars (entry hash)', code: 20 }
  }
  if (!Number.isInteger(rec.seq) || rec.seq < 1) return { error: 'schema: seq must be an integer >= 1', code: 20 }
  if (typeof rec.prevHash !== 'string' || !rec.prevHash) {
    return { error: 'schema: missing prevHash', code: 20 }
  }
  const sig = rec.sig
  if (!sig || sig.alg !== 'Ed25519' || typeof sig.keyId !== 'string' || typeof sig.value !== 'string') {
    return { error: 'schema: sig must be { alg: Ed25519, keyId, value }', code: 20 }
  }
  return { rec }
}

function loadPubkey(path) {
  if (!path) return { error: 'no --pubkey given (refusing to skip signature checks)', code: 13 }
  if (!existsSync(path)) return { error: `public key not found: ${path}`, code: 13 }
  let pem
  try {
    pem = readFileSync(path, 'utf-8')
  } catch (err) {
    return { error: `cannot read public key ${path}: ${err.message}`, code: 13 }
  }
  let publicKey
  try {
    publicKey = createPublicKey(pem)
  } catch (err) {
    return { error: `invalid public PEM ${path}: ${err.message}`, code: 13 }
  }
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    return { error: `expected Ed25519 at ${path}, got ${publicKey.asymmetricKeyType}`, code: 13 }
  }
  const sidecar = `${path}.keyid`
  if (!existsSync(sidecar)) return { error: `missing keyId sidecar: ${sidecar}`, code: 13 }
  const keyId = readFileSync(sidecar, 'utf-8').trim()
  if (!keyId) return { error: `empty keyId sidecar: ${sidecar}`, code: 13 }
  return { publicKey, keyId }
}

function loadPqPubkey(path) {
  if (!path) return { publicKey: null, keyId: null }
  if (!existsSync(path)) return { error: `public key not found: ${path}`, code: 13 }
  let pem
  try {
    pem = readFileSync(path, 'utf-8')
  } catch (err) {
    return { error: `cannot read public key ${path}: ${err.message}`, code: 13 }
  }
  if (/BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY/.test(pem)) {
    return { error: `refusing a private PEM at ${path}`, code: 13 }
  }
  const capability = pqCapability()
  let publicKey
  try {
    publicKey = createPublicKey(pem)
  } catch (err) {
    if (capability === 'capable') {
      return { error: `invalid public PEM ${path}: ${err.message}`, code: 13 }
    }
    // Node 20 and 22 throw on a real ML-DSA SPKI. The key id is still the
    // hash of those bytes. A file that is not a public-key PEM stays a 13.
    const der = spkiDerFromPublicPem(pem)
    if (!der) return { error: `invalid public PEM ${path}: ${err.message}`, code: 13 }
    const keyId = pqKeyIdFromDer(der)
    const side = pqSidecarError(path, keyId)
    if (side) return side
    return { publicKey: null, keyId }
  }
  const type = publicKey.asymmetricKeyType
  if (type !== 'ml-dsa-87') {
    return { error: `expected ML-DSA-87 at ${path}, got ${type}`, code: 13 }
  }
  const keyId = derivePqKeyId(publicKey)
  const side = pqSidecarError(path, keyId)
  if (side) return side
  if (capability !== 'capable') return { publicKey: null, keyId }
  return { publicKey, keyId }
}

function judgeCountersign(rec, policy, edKey, pqKey, capability = pqCapability()) {
  const ed = { status: 'ok' }
  const refusals = []
  if (rec.sig.alg !== 'Ed25519') {
    ed.status = 'invalid'
    ed.detail = `expected Ed25519, got ${rec.sig.alg}`
    refusals.push('wrong-algorithm')
  } else if (rec.sig.keyId !== edKey.keyId) {
    ed.status = 'invalid'
    ed.detail = 'keyId is not the pinned Ed25519 key'
    refusals.push('ed25519-invalid')
  } else if (!verifyHash(edKey.publicKey, countersignDigest(rec), rec.sig.value)) {
    ed.status = 'invalid'
    refusals.push('ed25519-invalid')
  }
  const hasBody = typeof rec.pqKeyId === 'string' && rec.pqKeyId.length > 0
  const hasSig = isPlain(rec.pqSig)
  const hybrid = hasBody || hasSig
  if (hybrid && (typeof rec.edKeyId !== 'string' || rec.edKeyId.length === 0)) {
    ed.status = 'invalid'
    ed.detail = 'hybrid record requires edKeyId'
    if (!refusals.includes('ed25519-invalid')) refusals.push('ed25519-invalid')
  } else if (typeof rec.edKeyId === 'string' && rec.edKeyId !== rec.sig.keyId) {
    ed.status = 'invalid'
    ed.detail = 'edKeyId does not match sig.keyId'
    if (!refusals.includes('ed25519-invalid')) refusals.push('ed25519-invalid')
  }
  const expected = ROLES[rec.type]
  if (hybrid) {
    if (typeof rec.role !== 'string' || rec.role !== expected) refusals.push('wrong-role')
  } else if (rec.role !== undefined && rec.role !== expected) {
    refusals.push('wrong-role')
  }

  const pq = { status: 'missing' }
  if (hasSig && !hasBody) {
    pq.status = 'invalid'
    pq.detail = 'pqSig present without pqKeyId'
    refusals.push('pq-orphaned')
  } else if (hasBody && !hasSig) {
    pq.status = 'missing'
    refusals.push('pq-missing')
  } else if (hasSig) {
    const sig = rec.pqSig
    if (sig.alg !== 'ML-DSA-87' || typeof sig.keyId !== 'string' || typeof sig.value !== 'string') {
      pq.status = 'invalid'
      pq.detail = `expected ML-DSA-87, got ${sig.alg}`
      refusals.push('wrong-algorithm')
    } else if (sig.keyId !== rec.pqKeyId || (pqKey.keyId && sig.keyId !== pqKey.keyId)) {
      pq.status = 'invalid'
      refusals.push('pq-key-mismatch')
    } else if (capability !== 'capable') {
      pq.status = 'unsupported-runtime'
      if (policy !== 'legacy') refusals.push('pq-unsupported-runtime')
    } else if (!pqKey.publicKey) {
      pq.status = 'invalid'
      pq.detail = 'pq key not pinned'
      if (policy !== 'legacy') refusals.push('pq-invalid')
    } else if (pqKey.publicKey.asymmetricKeyType !== 'ml-dsa-87') {
      pq.status = 'invalid'
      pq.detail = `expected ML-DSA-87, got ${pqKey.publicKey.asymmetricKeyType}`
      refusals.push('wrong-algorithm')
    } else if (!verifyHashPq(pqKey.publicKey, countersignDigest(rec), sig.value)) {
      pq.status = 'invalid'
      refusals.push('pq-invalid')
    } else {
      pq.status = 'ok'
    }
  // keyId, not the parsed key object. An incapable runtime can still pin a
  // public PEM it cannot turn into an ML-DSA key. Pinning requires pqSig.
  } else if (policy === 'hybrid-required' || pqKey.keyId) {
    refusals.push('pq-missing')
  }
  return { ok: refusals.length === 0, ed, pq, refusal: refusals[0] }
}

function verifyHashPq(publicKey, hash, signatureB64) {
  let signature
  try {
    signature = decodeCanonicalBase64(signatureB64)
  } catch {
    return false
  }
  try {
    return cryptoVerify(null, Buffer.from(hash, 'utf8'), publicKey, signature)
  } catch {
    return false
  }
}

function loadInclusion(path) {
  if (!existsSync(path)) return { error: `inclusion file not found: ${path}`, code: 20 }
  try {
    return { proof: JSON.parse(readFileSync(path, 'utf-8')) }
  } catch (err) {
    return { error: `invalid inclusion JSON: ${err.message}`, code: 20 }
  }
}

async function fetchInclusion(url) {
  let res
  try {
    res = await fetch(url, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(8000),
    })
  } catch (err) {
    return { error: `log could not be checked: ${err.message}`, code: 15 }
  }
  if (!res.ok) {
    return { error: `log could not be checked: HTTP ${res.status}`, code: 15 }
  }
  let body
  try {
    body = await res.json()
  } catch (err) {
    return { error: `log could not be checked: ${err.message}`, code: 15 }
  }
  if (!body || typeof body !== 'object' || !body.inclusion) {
    return { error: 'inclusion proof missing from log response', code: 14 }
  }
  return { proof: body.inclusion }
}

export async function main() {
  let opts
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    usage(err.message)
    process.exit(20)
  }
  if (opts.pqCapability) {
    writeSync(1, `${pqCapability()}\n`)
    process.exit(0)
  }
  if (!POLICIES.has(opts.policy)) {
    usage(`unknown policy: ${opts.policy}`)
    process.exit(20)
  }
  if (!opts.target) {
    usage('missing record.json')
    process.exit(20)
  }

  const loaded = loadRecord(opts.target)
  if (loaded.error) fail(loaded.code, loaded.error)
  const rec = loaded.rec

  const key = loadPubkey(opts.pubkey)
  if (key.error) fail(key.code, key.error)
  const pq = loadPqPubkey(opts.pubkeyPq)
  if (pq.error) fail(pq.code, pq.error)
  const verdict = judgeCountersign(rec, opts.policy, key, pq)
  writeSync(1, `ed25519: ${verdict.ed.status}\n`)
  writeSync(1, `pq: ${verdict.pq.status}\n`)
  if (!verdict.ok) {
    const reason = verdict.refusal === 'wrong-role'
      ? 'wrong role'
      : verdict.ed.status !== 'ok'
        ? 'signature invalid'
        : `pq signature ${verdict.pq.status}`
    fail(13, reason)
  }

  let proof = null
  if (opts.inclusion) {
    const inc = loadInclusion(opts.inclusion)
    if (inc.error) fail(inc.code, inc.error)
    proof = inc.proof
  }
  if (opts.logUrl) {
    const fetched = await fetchInclusion(opts.logUrl)
    if (fetched.error) fail(fetched.code, fetched.error)
    proof = fetched.proof
  }
  if (proof) {
    if (!verifyInclusionProof(rec, proof)) {
      fail(14, 'inclusion proof does not place this record in the claimed log')
    }
  }

  writeSync(1, `ok  countersign ${rec.id} seq ${rec.seq} keyId ${rec.sig.keyId}\n`)
  process.exit(0)
}

export { judgeCountersign, countersignDigest }

// Importing this file must not exit. Executing it must not exit 0: it does not
// verify. realpath covers a symlink or a junction pointed at this file.
function invokedAsThisFile() {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

if (invokedAsThisFile()) {
  console.error('conarium-countersign-verify: run bin/conarium-countersign-verify.mjs. This file is the library.')
  process.exit(20)
}
