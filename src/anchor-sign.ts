/**
 * Countersign a stored anchor record.
 *
 * Canonical form is receipt.ts JCS (sorted keys, no whitespace). The signed
 * body is the record with `sig` and `pqSig` removed — the signatures are not
 * part of what they sign. Customer `hash`, seq/prevHash, and (on a hybrid
 * record) `edKeyId`, `pqKeyId`, and `role` stay in. Do not invent a second
 * canonicalize.
 *
 * Without a PQ key the signed object is the record plus `sig`, as before.
 * With one, both signatures are over that same body. The body names both key
 * ids and the record role, so neither signature can be moved onto another
 * role or another key. `pqSig` does not cover the Ed25519 signature bytes;
 * see docs/COUNTERSIGN.md.
 */
import { createHash } from 'crypto'
import { canonicalize } from './receipt.js'
import {
  pqRuntimeReady,
  signHash,
  signHashPq,
  verifyHash,
  verifyHashPq,
  type SigningKey,
  type VerifyKey,
} from './keys.js'

export interface CountersignSig {
  alg: 'Ed25519'
  keyId: string
  value: string
}

export interface PqCountersignSig {
  alg: 'ML-DSA-87'
  keyId: string
  value: string
}

export type CountersignRole = 'countersign-submit' | 'countersign-stamp' | 'countersign-upgrade'

/** Caller-selected. A record cannot name a policy, and cannot lower this one. */
export type CountersignPolicy = 'legacy' | 'hybrid-optional' | 'hybrid-required'

export type SignatureStatus = 'ok' | 'missing' | 'invalid' | 'unsupported-runtime'

export interface SignatureReport {
  status: SignatureStatus
  detail?: string
}

export interface CountersignVerification {
  ok: boolean
  policy: CountersignPolicy
  ed25519: SignatureReport
  pq: SignatureReport
  refusal?: string
}

const ROLE_BY_TYPE: Record<string, CountersignRole> = {
  submit: 'countersign-submit',
  stamp: 'countersign-stamp',
  upgrade: 'countersign-upgrade',
}

function isPlain(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export function countersignBody(record: Record<string, unknown>): Record<string, unknown> {
  const copy = { ...record }
  delete copy.sig
  delete copy.pqSig
  return copy
}

export function countersignDigest(record: Record<string, unknown>): string {
  const digest = createHash('sha256').update(canonicalize(countersignBody(record))).digest('hex')
  return `sha256:${digest}`
}

/**
 * Puts `edKeyId`, `pqKeyId`, and `role` on a copy of the record before either
 * signature, and before the anchor entry hash. Existing values must already
 * match; this does not reorder keys that are already present.
 */
export function bindHybridAnchorBody<T extends object>(
  record: T,
  ed: SigningKey,
  pq: SigningKey,
): T & { edKeyId: string; pqKeyId: string; role: CountersignRole } {
  const got = pq.privateKey.asymmetricKeyType as string | undefined
  if (got !== 'ml-dsa-87') {
    throw new Error(`signAnchorRecord: expected ML-DSA-87, got ${got ?? 'unknown'}`)
  }
  const body = record as T & Record<string, unknown>
  const role = typeof body.type === 'string' ? ROLE_BY_TYPE[body.type] : undefined
  if (!role) {
    throw new Error(
      `signAnchorRecord: hybrid record requires type submit, stamp, or upgrade, got ${String(body.type)}`,
    )
  }
  if (body.role !== undefined && body.role !== role) {
    throw new Error('signAnchorRecord: role does not match type')
  }
  if (body.edKeyId !== undefined && body.edKeyId !== ed.keyId) {
    throw new Error('signAnchorRecord: edKeyId does not match the Ed25519 signing key')
  }
  if (body.pqKeyId !== undefined && body.pqKeyId !== pq.keyId) {
    throw new Error('signAnchorRecord: pqKeyId does not match the ML-DSA-87 signing key')
  }
  const out: Record<string, unknown> = { ...body }
  if (out.edKeyId === undefined) out.edKeyId = ed.keyId
  if (out.pqKeyId === undefined) out.pqKeyId = pq.keyId
  if (out.role === undefined) out.role = role
  return out as T & { edKeyId: string; pqKeyId: string; role: CountersignRole }
}

export function signAnchorRecord<T extends object>(
  record: T,
  key: SigningKey,
  pqKey?: SigningKey,
): T & { sig: CountersignSig; pqSig?: PqCountersignSig } {
  const body = pqKey ? bindHybridAnchorBody(record, key, pqKey) : record
  const digest = countersignDigest(body as Record<string, unknown>)
  const signed = {
    ...body,
    sig: {
      alg: 'Ed25519' as const,
      keyId: key.keyId,
      value: signHash(key, digest),
    },
  }
  if (!pqKey) return signed
  return {
    ...signed,
    pqSig: {
      alg: 'ML-DSA-87' as const,
      keyId: pqKey.keyId,
      value: signHashPq(pqKey, digest),
    },
  }
}

export function verifyAnchorRecord(record: Record<string, unknown>, key: VerifyKey): boolean {
  const raw = record.sig
  if (!isPlain(raw)) return false
  const sig = raw as unknown as CountersignSig
  if (sig.alg !== 'Ed25519' || typeof sig.value !== 'string') return false
  if (sig.keyId !== key.keyId) return false
  if (typeof record.edKeyId === 'string' && record.edKeyId !== sig.keyId) return false
  return verifyHash(key, countersignDigest(record), sig.value)
}

interface Half {
  report: SignatureReport
  refusal?: string
  blocks: boolean
}

function readEd(record: Record<string, unknown>, key: VerifyKey): Half {
  const raw = record.sig
  if (!isPlain(raw)) return { report: { status: 'missing' }, refusal: 'ed25519-missing', blocks: true }
  const alg = raw.alg
  if (alg !== 'Ed25519') {
    const got = typeof alg === 'string' ? alg : 'unknown'
    return {
      report: { status: 'invalid', detail: `expected Ed25519, got ${got}` },
      refusal: 'wrong-algorithm',
      blocks: true,
    }
  }
  if (typeof raw.keyId !== 'string' || typeof raw.value !== 'string' || raw.keyId !== key.keyId) {
    return { report: { status: 'invalid' }, refusal: 'ed25519-invalid', blocks: true }
  }
  const bodyId = record.edKeyId
  if (isHybridRecord(record) && (typeof bodyId !== 'string' || bodyId.length === 0)) {
    return {
      report: { status: 'invalid', detail: 'hybrid record requires edKeyId' },
      refusal: 'ed25519-invalid',
      blocks: true,
    }
  }
  if (typeof bodyId === 'string' && bodyId !== raw.keyId) {
    return { report: { status: 'invalid' }, refusal: 'ed25519-invalid', blocks: true }
  }
  if (!verifyHash(key, countersignDigest(record), raw.value)) {
    return { report: { status: 'invalid' }, refusal: 'ed25519-invalid', blocks: true }
  }
  return { report: { status: 'ok' }, blocks: false }
}

function isHybridRecord(record: Record<string, unknown>): boolean {
  const namedPq = typeof record.pqKeyId === 'string' && record.pqKeyId.length > 0
  return namedPq || isPlain(record.pqSig)
}

function roleRefusal(record: Record<string, unknown>): string | undefined {
  const expected = typeof record.type === 'string' ? ROLE_BY_TYPE[record.type] : undefined
  if (!isHybridRecord(record) && record.role === undefined) return undefined
  if (typeof record.role !== 'string' || record.role !== expected) return 'wrong-role'
  return undefined
}

function readPq(
  record: Record<string, unknown>,
  policy: CountersignPolicy,
  pq: VerifyKey | undefined,
): Half {
  const named = typeof record.pqKeyId === 'string' && record.pqKeyId.length > 0
  const raw = isPlain(record.pqSig) ? record.pqSig : undefined
  if (raw && !named) {
    return { report: { status: 'invalid' }, refusal: 'pq-orphaned', blocks: true }
  }
  if (!raw) {
    const blocks = named || pq !== undefined || policy === 'hybrid-required'
    return { report: { status: 'missing' }, refusal: blocks ? 'pq-missing' : undefined, blocks }
  }
  const alg = raw.alg
  if (alg !== 'ML-DSA-87') {
    const got = typeof alg === 'string' ? alg : 'unknown'
    return {
      report: { status: 'invalid', detail: `expected ML-DSA-87, got ${got}` },
      refusal: 'wrong-algorithm',
      blocks: true,
    }
  }
  if (typeof raw.keyId !== 'string' || typeof raw.value !== 'string') {
    return { report: { status: 'invalid' }, refusal: 'pq-invalid', blocks: true }
  }
  if (raw.keyId !== record.pqKeyId || (pq !== undefined && pq.keyId !== record.pqKeyId)) {
    return { report: { status: 'invalid' }, refusal: 'pq-key-mismatch', blocks: true }
  }
  if (!pq) {
    const blocks = policy !== 'legacy'
    return {
      report: { status: 'invalid', detail: 'pq key not pinned' },
      refusal: blocks ? 'pq-invalid' : undefined,
      blocks,
    }
  }
  const got = pq.publicKey.asymmetricKeyType as string | undefined
  if (got !== 'ml-dsa-87') {
    return {
      report: { status: 'invalid', detail: `expected ML-DSA-87, got ${got ?? 'unknown'}` },
      refusal: 'wrong-algorithm',
      blocks: true,
    }
  }
  if (!pqRuntimeReady()) {
    const blocks = policy !== 'legacy'
    return {
      report: { status: 'unsupported-runtime' },
      refusal: blocks ? 'pq-unsupported-runtime' : undefined,
      blocks,
    }
  }
  let verified = false
  try {
    verified = verifyHashPq(pq, countersignDigest(record), raw.value)
  } catch {
    verified = false
  }
  if (!verified) return { report: { status: 'invalid' }, refusal: 'pq-invalid', blocks: true }
  return { report: { status: 'ok' }, blocks: false }
}

/**
 * Reports each signature on its own. A record with `pqKeyId` or `pqSig` must
 * carry `role` and `edKeyId`; `role` must match `type`; each signature's
 * `keyId` must match the body.
 *
 * A pinned PQ key requires a `pqSig` under every policy, including `legacy`.
 * When this runtime can verify ML-DSA-87, that signature must verify, including
 * under `legacy`. When it cannot, the PQ half is `unsupported-runtime`:
 * `legacy` reports it and does not refuse; `hybrid-optional` and
 * `hybrid-required` refuse. A body that names `pqKeyId` and has no `pqSig`
 * is refused under every policy.
 */
export function verifyCountersignRecord(
  record: Record<string, unknown>,
  policy: CountersignPolicy,
  keys: { ed25519: VerifyKey; pq?: VerifyKey },
): CountersignVerification {
  if (policy !== 'legacy' && policy !== 'hybrid-optional' && policy !== 'hybrid-required') {
    throw new Error(`verifyCountersignRecord: unknown policy ${String(policy)}`)
  }
  const ed = readEd(record, keys.ed25519)
  const pq = readPq(record, policy, keys.pq)
  const role = roleRefusal(record)
  const refusals: string[] = []
  if (ed.refusal && ed.blocks) refusals.push(ed.refusal)
  if (role) refusals.push(role)
  if (pq.refusal && pq.blocks) refusals.push(pq.refusal)
  const ok = refusals.length === 0
  return {
    ok,
    policy,
    ed25519: ed.report,
    pq: pq.report,
    ...(ok ? {} : { refusal: refusals[0] }),
  }
}

/** Same content check as nexus/deploy/hetzner-proof-route.mjs — never serve a private PEM. */
export function isServablePublicPem(text: string): boolean {
  if (!text.includes('BEGIN PUBLIC KEY')) return false
  return !/BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY/.test(text)
}
