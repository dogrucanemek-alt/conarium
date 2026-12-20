/**
 * Ed25519 signing-key management for Conarium Receipts.
 *
 * keyId storage: sidecar file next to the key PEM.
 *   private:  /path/audit-ed25519.pem
 *   keyId:    /path/audit-ed25519.pem.keyid   (UTF-8, trimmed single line)
 *   public:   (any path; verify loads path + path+".keyid")
 *
 * Env:
 *   CONARIUM_AUDIT_SIGNING_KEY   — path to Ed25519 private PEM
 *   CONARIUM_AUDIT_KEY_ID        — optional override; else read sidecar
 *   CONARIUM_AUDIT_TRUST_PUBKEYS — comma/semicolon-separated public PEM paths
 *                                  (each needs a sibling `.keyid`); forms the
 *                                  multi-keyId trust store together with the
 *                                  current signing key's derived public key
 *   CONARIUM_ANCHOR_SIGNING_KEY  — same shape, for the countersign service
 *   CONARIUM_ANCHOR_KEY_ID       — optional override; else read sidecar
 *   CONARIUM_ANCHOR_PQ_SIGNING_KEY — ML-DSA-87 private PEM for a hybrid countersign
 *   CONARIUM_ANCHOR_PQ_KEY_ID    — optional; must equal the id derived from that public key
 *   CONARIUM_RECEIPT_SIGNING_KEY — path to Ed25519 private PEM for receipts
 *   CONARIUM_RECEIPT_KEY_ID      — optional override; else read sidecar
 *   CONARIUM_RECEIPT_TRUST_PUBKEYS — comma/semicolon-separated receipt public PEM paths
 */
import {
  generateKeyPairSync,
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'crypto'
import { readFileSync, existsSync, statSync, writeFileSync, chmodSync } from 'fs'
import { platform } from 'os'

export type KeyId = string

export interface SigningKey {
  keyId: KeyId
  privateKey: KeyObject
}

export interface VerifyKey {
  keyId: KeyId
  publicKey: KeyObject
}

export function generateKeyPair(keyId: KeyId): { privatePem: string; publicPem: string; keyId: KeyId } {
  if (!keyId || typeof keyId !== 'string') {
    throw new Error('generateKeyPair: keyId must be a non-empty string')
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  return {
    keyId,
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  }
}

/** Write PEMs + .keyid sidecar. Sets 0600 on POSIX for the private key. */
export function writeKeyPairFiles(
  dirBase: string,
  keyId: KeyId,
): { privatePath: string; publicPath: string; keyIdPath: string; publicKeyIdPath: string } {
  const pair = generateKeyPair(keyId)
  const privatePath = `${dirBase}.pem`
  const publicPath = `${dirBase}.pub.pem`
  const keyIdPath = `${privatePath}.keyid`
  const publicKeyIdPath = `${publicPath}.keyid`
  writeFileSync(privatePath, pair.privatePem, { encoding: 'utf-8', flag: 'wx', mode: 0o600 })
  writeFileSync(publicPath, pair.publicPem, { encoding: 'utf-8', flag: 'wx' })
  writeFileSync(keyIdPath, keyId + '\n', { encoding: 'utf-8', flag: 'wx' })
  writeFileSync(publicKeyIdPath, keyId + '\n', { encoding: 'utf-8', flag: 'wx' })
  if (platform() !== 'win32') {
    chmodSync(privatePath, 0o600)
  }
  return { privatePath, publicPath, keyIdPath, publicKeyIdPath }
}

/**
 * Ed25519 sidecars. A missing file and an empty file are both "no id":
 * the loader then requires an explicit key id. PQ loaders must not use
 * this. An empty PQ sidecar is a present file with no id, and is refused.
 */
function readKeyIdSidecar(pemPath: string): KeyId | null {
  const sidecar = `${pemPath}.keyid`
  if (!existsSync(sidecar)) return null
  const raw = readFileSync(sidecar, 'utf-8').trim()
  return raw.length > 0 ? raw : null
}

/** Absent file → null (derive the id). Empty or whitespace-only file → refuse. */
function readPqKeyIdSidecar(pemPath: string): string | null {
  const sidecar = `${pemPath}.keyid`
  if (!existsSync(sidecar)) return null
  const raw = readFileSync(sidecar, 'utf-8').trim()
  if (raw.length === 0) {
    throw new Error(`empty keyId sidecar: ${sidecar}`)
  }
  return raw
}

/** POSIX only. win32 modes are meaningless — never fail-closed there. */
export function assertPrivateKeyMode(
  path: string,
  mode: number,
  opts: { platform?: NodeJS.Platform; allowLoose?: boolean } = {},
): void {
  const plat = opts.platform ?? platform()
  if (plat === 'win32') return
  const bits = mode & 0o777
  if ((bits & 0o077) === 0) return
  const allow = opts.allowLoose ?? process.env.CONARIUM_ALLOW_LOOSE_KEY_PERMS === '1'
  const msg = `[conarium:keys] ${path} mode is ${bits.toString(8)} (expected 0600); private key may be readable by others`
  if (allow) {
    console.warn(msg)
    return
  }
  throw new Error(`${msg}. Set CONARIUM_ALLOW_LOOSE_KEY_PERMS=1 to continue.`)
}

function assertKeyFilePerms(path: string): void {
  if (platform() === 'win32') return
  try {
    assertPrivateKeyMode(path, statSync(path).mode)
  } catch (err) {
    if (err instanceof Error && /expected 0600/.test(err.message)) throw err
    // ignore — load will fail separately if unreadable
  }
}

export function loadSigningKeyFrom(
  path: string,
  opts: { keyId?: string; pathEnv?: string; keyIdEnv?: string } = {},
): SigningKey {
  const pathEnv = opts.pathEnv ?? 'CONARIUM_AUDIT_SIGNING_KEY'
  const keyIdEnv = opts.keyIdEnv ?? 'CONARIUM_AUDIT_KEY_ID'
  if (!existsSync(path)) {
    throw new Error(`loadSigningKey: ${pathEnv} file not found: ${path}`)
  }
  assertKeyFilePerms(path)
  let pem: string
  try {
    pem = readFileSync(path, 'utf-8')
  } catch (err) {
    throw new Error(`loadSigningKey: cannot read private key at ${path}: ${(err as Error).message}`)
  }
  let privateKey: KeyObject
  try {
    privateKey = createPrivateKey(pem)
  } catch (err) {
    throw new Error(`loadSigningKey: invalid Ed25519 private PEM at ${path}: ${(err as Error).message}`)
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`loadSigningKey: expected Ed25519 key, got ${privateKey.asymmetricKeyType ?? 'unknown'} at ${path}`)
  }
  const keyId = opts.keyId?.trim() || readKeyIdSidecar(path)
  if (!keyId) {
    throw new Error(`loadSigningKey: missing keyId — set ${keyIdEnv} or create ${path}.keyid`)
  }
  return { keyId, privateKey }
}

export function loadSigningKey(): SigningKey | null {
  const path = process.env.CONARIUM_AUDIT_SIGNING_KEY
  if (!path) return null
  return loadSigningKeyFrom(path, {
    keyId: process.env.CONARIUM_AUDIT_KEY_ID,
    pathEnv: 'CONARIUM_AUDIT_SIGNING_KEY',
    keyIdEnv: 'CONARIUM_AUDIT_KEY_ID',
  })
}

/** Anchor / countersign key. Unlike the audit loader, missing env is an error. */
export function loadAnchorSigningKey(): SigningKey {
  const path = process.env.CONARIUM_ANCHOR_SIGNING_KEY
  if (!path) {
    throw new Error('loadAnchorSigningKey: missing CONARIUM_ANCHOR_SIGNING_KEY')
  }
  return loadSigningKeyFrom(path, {
    keyId: process.env.CONARIUM_ANCHOR_KEY_ID,
    pathEnv: 'CONARIUM_ANCHOR_SIGNING_KEY',
    keyIdEnv: 'CONARIUM_ANCHOR_KEY_ID',
  })
}

const RECEIPT_KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/

export function assertReceiptKeyId(keyId: string): void {
  if (!RECEIPT_KEY_ID_RE.test(keyId)) {
    throw new Error(`loadReceiptSigningKey: malformed key id ${JSON.stringify(keyId)}`)
  }
}

export function publicKeySpkiDer(key: KeyObject): Buffer {
  const publicKey = key.type === 'public' ? key : createPublicKey(key)
  return publicKey.export({ type: 'spki', format: 'der' }) as Buffer
}

/** Receipt signing key. Missing env is not an error: receipts then use the audit key. */
export function loadReceiptSigningKey(): SigningKey | null {
  const path = process.env.CONARIUM_RECEIPT_SIGNING_KEY
  if (!path) return null
  const loaded = loadSigningKeyFrom(path, {
    keyId: process.env.CONARIUM_RECEIPT_KEY_ID,
    pathEnv: 'CONARIUM_RECEIPT_SIGNING_KEY',
    keyIdEnv: 'CONARIUM_RECEIPT_KEY_ID',
  })
  assertReceiptKeyId(loaded.keyId)
  return loaded
}

export function assertDistinctRoleKeys(auditKey: SigningKey | null, receiptKey: SigningKey | null): void {
  if (!auditKey || !receiptKey) return
  const auditDer = publicKeySpkiDer(auditKey.privateKey)
  const receiptDer = publicKeySpkiDer(receiptKey.privateKey)
  if (auditDer.equals(receiptDer)) {
    throw new Error(
      'CONARIUM_RECEIPT_SIGNING_KEY is the same key as CONARIUM_AUDIT_SIGNING_KEY (SPKI DER); receipt and audit keys must be distinct',
    )
  }
  if (auditKey.keyId === receiptKey.keyId) {
    throw new Error(
      `CONARIUM_RECEIPT_KEY_ID and the audit keyId are both "${auditKey.keyId}"; two different keys must not share a keyId`,
    )
  }
}

/**
 * Key that signs receipts: the receipt key when configured, otherwise the audit key.
 * A configured receipt key that collides with the audit key is refused.
 */
export function resolveReceiptSigningKey(auditKey: SigningKey | null): SigningKey | null {
  const receiptKey = loadReceiptSigningKey()
  if (!receiptKey) return auditKey
  assertDistinctRoleKeys(auditKey, receiptKey)
  return receiptKey
}

export function loadVerifyKeys(paths: string[]): VerifyKey[] {
  if (paths.length === 0) {
    throw new Error('loadVerifyKeys: at least one public-key path is required')
  }
  const out: VerifyKey[] = []
  for (const path of paths) {
    if (!existsSync(path)) {
      throw new Error(`loadVerifyKeys: public key file not found: ${path}`)
    }
    let pem: string
    try {
      pem = readFileSync(path, 'utf-8')
    } catch (err) {
      throw new Error(`loadVerifyKeys: cannot read public key at ${path}: ${(err as Error).message}`)
    }
    let publicKey: KeyObject
    try {
      publicKey = createPublicKey(pem)
    } catch (err) {
      throw new Error(`loadVerifyKeys: invalid public PEM at ${path}: ${(err as Error).message}`)
    }
    if (publicKey.asymmetricKeyType !== 'ed25519') {
      throw new Error(
        `loadVerifyKeys: expected Ed25519 key, got ${publicKey.asymmetricKeyType ?? 'unknown'} at ${path}`,
      )
    }
    const keyId = readKeyIdSidecar(path)
    if (!keyId) {
      throw new Error(`loadVerifyKeys: missing keyId sidecar ${path}.keyid`)
    }
    out.push({ keyId, publicKey })
  }
  return out
}

export function signHash(key: SigningKey, hash: string): string {
  const sig = cryptoSign(null, Buffer.from(hash, 'utf-8'), key.privateKey)
  return sig.toString('base64')
}

function decodeCanonicalBase64(s: string): Buffer | null {
  if (typeof s !== 'string' || s.length === 0 || s.length % 4 !== 0) return null
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null
  const buf = Buffer.from(s, 'base64')
  if (buf.toString('base64') !== s) return null
  return buf
}

export function verifyHash(key: VerifyKey, hash: string, signatureBase64: string): boolean {
  const sigBuf = decodeCanonicalBase64(signatureBase64)
  if (!sigBuf) return false
  try {
    return cryptoVerify(null, Buffer.from(hash, 'utf-8'), key.publicKey, sigBuf)
  } catch {
    return false
  }
}

/** Parse CONARIUM_AUDIT_TRUST_PUBKEYS (`,` or `;` separated). Empty → []. */
export function parseTrustPubkeyPaths(envValue: string | undefined = process.env.CONARIUM_AUDIT_TRUST_PUBKEYS): string[] {
  if (!envValue) return []
  return envValue
    .split(/[,;]/)
    .map(s => s.trim())
    .filter(s => s.length > 0)
}

/**
 * Trust store for validateChain / rotation:
 * current signing key (derived public) + CONARIUM_AUDIT_TRUST_PUBKEYS.
 * Map is keyed by keyId; later paths override earlier ones for the same id.
 */
export function loadTrustStore(signingKey: SigningKey | null = null): Map<KeyId, VerifyKey> {
  const map = new Map<KeyId, VerifyKey>()
  if (signingKey) {
    map.set(signingKey.keyId, {
      keyId: signingKey.keyId,
      publicKey: createPublicKey(signingKey.privateKey),
    })
  }
  const extraPaths = parseTrustPubkeyPaths()
  if (extraPaths.length > 0) {
    for (const vk of loadVerifyKeys(extraPaths)) {
      map.set(vk.keyId, vk)
    }
  }
  return map
}

/** Parse CONARIUM_RECEIPT_TRUST_PUBKEYS (`,` or `;` separated). Empty → []. */
export function parseReceiptTrustPubkeyPaths(
  envValue: string | undefined = process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS,
): string[] {
  if (!envValue) return []
  return envValue
    .split(/[,;]/)
    .map(s => s.trim())
    .filter(s => s.length > 0)
}

/**
 * Trust store for receipt signatures. The audit trust store is a different set:
 * a receipt key has no audit authority, and an audit key has no receipt authority
 * once a receipt key is configured.
 */
export function loadReceiptTrustStore(receiptKey: SigningKey | null = null): Map<KeyId, VerifyKey> {
  const map = new Map<KeyId, VerifyKey>()
  if (receiptKey) {
    map.set(receiptKey.keyId, {
      keyId: receiptKey.keyId,
      publicKey: createPublicKey(receiptKey.privateKey),
    })
  }
  const extraPaths = parseReceiptTrustPubkeyPaths()
  if (extraPaths.length > 0) {
    for (const vk of loadVerifyKeys(extraPaths)) {
      map.set(vk.keyId, vk)
    }
  }
  return map
}

/** ML-DSA-87 signature length (FIPS 204). */
export const ML_DSA_87_SIG_LEN = 4627

const PQ_PROBE_MESSAGE = Buffer.from('conarium-pq-probe-v1')

export type PqProbeFault = 'sign' | 'verify' | 'both'

type PqProbeResult = 'untried' | 'ok' | 'unsupported'

let pqProbeResult: PqProbeResult = 'untried'
let pqProbeFault: PqProbeFault | undefined

/**
 * Test injection. Read on the first probe attempt and then cached with it.
 * The probe does not read the environment. Call this before the first probe.
 */
export function setPqProbeFaultForTests(fault: PqProbeFault | undefined): void {
  pqProbeFault = fault
}

/** Drops the cached probe result and the injected fault. */
export function resetPqProbeForTests(): void {
  pqProbeResult = 'untried'
  pqProbeFault = undefined
}

function generateMlDsa87(): { publicKey: KeyObject; privateKey: KeyObject } {
  const generate = generateKeyPairSync as unknown as (
    type: 'ml-dsa-87',
  ) => { publicKey: KeyObject; privateKey: KeyObject }
  return generate('ml-dsa-87')
}

/**
 * Whether this process can sign and verify ML-DSA-87. The first call is cached,
 * including a failure. A fault injected before that call fails closed and does
 * not generate a key.
 */
export function pqRuntimeReady(): boolean {
  if (pqProbeResult === 'untried') {
    pqProbeResult = runPqProbe() ? 'ok' : 'unsupported'
  }
  return pqProbeResult === 'ok'
}

function runPqProbe(): boolean {
  const fault = pqProbeFault
  if (fault === 'sign' || fault === 'verify' || fault === 'both') return false
  try {
    const { publicKey, privateKey } = generateMlDsa87()
    if ((publicKey.asymmetricKeyType as string | undefined) !== 'ml-dsa-87') return false
    const signature = cryptoSign(null, PQ_PROBE_MESSAGE, privateKey)
    if (signature.length !== ML_DSA_87_SIG_LEN) return false
    return cryptoVerify(null, PQ_PROBE_MESSAGE, publicKey, signature)
  } catch {
    return false
  }
}

/**
 * Key id of an ML-DSA-87 public key: the first 8 bytes of SHA-256 over the
 * SPKI DER, lowercase hex. The same derivation Cedulon uses for `kid`,
 * written as hex so it fits the string key id on a JSON record. A key id
 * only selects a key. Trust is the pinned public key.
 */
export function derivePqKeyId(publicKey: KeyObject): string {
  const got = publicKey.asymmetricKeyType as string | undefined
  if (got !== 'ml-dsa-87') {
    throw new Error(`derivePqKeyId: expected ML-DSA-87, got ${got ?? 'unknown'}`)
  }
  const der = publicKey.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(der).digest().subarray(0, 8).toString('hex')
}

export function generatePqKeyPair(): { privatePem: string; publicPem: string; keyId: string } {
  const { privateKey, publicKey } = generateMlDsa87()
  const got = privateKey.asymmetricKeyType as string | undefined
  if (got !== 'ml-dsa-87') {
    throw new Error(`generatePqKeyPair: expected ML-DSA-87, got ${got ?? 'unknown'}`)
  }
  return {
    keyId: derivePqKeyId(publicKey),
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  }
}

/** Write an ML-DSA-87 PEM pair and sidecars. The sidecar is the derived id. */
export function writePqKeyPairFiles(dirBase: string): {
  privatePath: string
  publicPath: string
  keyIdPath: string
  publicKeyIdPath: string
  keyId: string
} {
  const pair = generatePqKeyPair()
  const privatePath = `${dirBase}.pem`
  const publicPath = `${dirBase}.pub.pem`
  const keyIdPath = `${privatePath}.keyid`
  const publicKeyIdPath = `${publicPath}.keyid`
  writeFileSync(privatePath, pair.privatePem, { encoding: 'utf-8', flag: 'wx', mode: 0o600 })
  writeFileSync(publicPath, pair.publicPem, { encoding: 'utf-8', flag: 'wx' })
  writeFileSync(keyIdPath, pair.keyId + '\n', { encoding: 'utf-8', flag: 'wx' })
  writeFileSync(publicKeyIdPath, pair.keyId + '\n', { encoding: 'utf-8', flag: 'wx' })
  if (platform() !== 'win32') {
    chmodSync(privatePath, 0o600)
  }
  return { privatePath, publicPath, keyIdPath, publicKeyIdPath, keyId: pair.keyId }
}

function assertMlDsa87(got: string | undefined, what: string, path: string): void {
  if (got !== 'ml-dsa-87') {
    throw new Error(`${what}: expected ML-DSA-87, got ${got ?? 'unknown'} at ${path}`)
  }
}

function pqKeyIdOrRefuse(derived: string, sidecar: string | null, explicit: string | undefined, what: string): string {
  if (sidecar !== null && sidecar !== derived) {
    throw new Error(`${what}: keyId sidecar does not match the ML-DSA-87 public key`)
  }
  const override = explicit?.trim()
  if (override && override !== derived) {
    throw new Error(`${what}: keyId does not match the ML-DSA-87 public key`)
  }
  return derived
}

export function loadPqSigningKeyFrom(
  path: string,
  opts: { keyId?: string; pathEnv?: string; keyIdEnv?: string } = {},
): SigningKey {
  const pathEnv = opts.pathEnv ?? 'CONARIUM_ANCHOR_PQ_SIGNING_KEY'
  if (!existsSync(path)) {
    throw new Error(`loadPqSigningKey: ${pathEnv} file not found: ${path}`)
  }
  assertKeyFilePerms(path)
  let pem: string
  try {
    pem = readFileSync(path, 'utf-8')
  } catch (err) {
    throw new Error(`loadPqSigningKey: cannot read private key at ${path}: ${(err as Error).message}`)
  }
  let privateKey: KeyObject
  try {
    privateKey = createPrivateKey(pem)
  } catch (err) {
    throw new Error(`loadPqSigningKey: invalid ML-DSA-87 private PEM at ${path}: ${(err as Error).message}`)
  }
  assertMlDsa87(privateKey.asymmetricKeyType as string | undefined, 'loadPqSigningKey', path)
  const derived = derivePqKeyId(createPublicKey(privateKey))
  const keyId = pqKeyIdOrRefuse(derived, readPqKeyIdSidecar(path), opts.keyId, 'loadPqSigningKey')
  return { keyId, privateKey }
}

/** ML-DSA-87 countersign key. Missing env is an error, same as the Ed25519 anchor loader. */
export function loadAnchorPqSigningKey(): SigningKey {
  const path = process.env.CONARIUM_ANCHOR_PQ_SIGNING_KEY
  if (!path) {
    throw new Error('loadAnchorPqSigningKey: missing CONARIUM_ANCHOR_PQ_SIGNING_KEY')
  }
  return loadPqSigningKeyFrom(path, {
    keyId: process.env.CONARIUM_ANCHOR_PQ_KEY_ID,
    pathEnv: 'CONARIUM_ANCHOR_PQ_SIGNING_KEY',
    keyIdEnv: 'CONARIUM_ANCHOR_PQ_KEY_ID',
  })
}

function pemLooksPrivate(text: string): boolean {
  return /BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY/.test(text)
}

export function loadPqVerifyKey(path: string): VerifyKey {
  if (!existsSync(path)) {
    throw new Error(`loadPqVerifyKey: public key file not found: ${path}`)
  }
  let pem: string
  try {
    pem = readFileSync(path, 'utf-8')
  } catch (err) {
    throw new Error(`loadPqVerifyKey: cannot read public key at ${path}: ${(err as Error).message}`)
  }
  if (pemLooksPrivate(pem)) {
    throw new Error(`loadPqVerifyKey: refusing a private PEM at ${path}`)
  }
  let publicKey: KeyObject
  try {
    publicKey = createPublicKey(pem)
  } catch (err) {
    throw new Error(`loadPqVerifyKey: invalid ML-DSA-87 public PEM at ${path}: ${(err as Error).message}`)
  }
  assertMlDsa87(publicKey.asymmetricKeyType as string | undefined, 'loadPqVerifyKey', path)
  const keyId = pqKeyIdOrRefuse(derivePqKeyId(publicKey), readPqKeyIdSidecar(path), undefined, 'loadPqVerifyKey')
  return { keyId, publicKey }
}

export function signHashPq(key: SigningKey, hash: string): string {
  assertMlDsa87(key.privateKey.asymmetricKeyType as string | undefined, 'signHashPq', key.keyId)
  if (!pqRuntimeReady()) {
    throw new Error('signHashPq: ML-DSA-87 unsupported-runtime')
  }
  return cryptoSign(null, Buffer.from(hash, 'utf-8'), key.privateKey).toString('base64')
}

export function verifyHashPq(key: VerifyKey, hash: string, signatureBase64: string): boolean {
  assertMlDsa87(key.publicKey.asymmetricKeyType as string | undefined, 'verifyHashPq', key.keyId)
  if (!pqRuntimeReady()) {
    throw new Error('verifyHashPq: ML-DSA-87 unsupported-runtime')
  }
  const sigBuf = decodeCanonicalBase64(signatureBase64)
  if (!sigBuf) return false
  try {
    return cryptoVerify(null, Buffer.from(hash, 'utf-8'), key.publicKey, sigBuf)
  } catch {
    return false
  }
}
