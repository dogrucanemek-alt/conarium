/**
 * Round 10: every use of a named key file is judged, and no older key is
 * shown as the current receipt key.
 */
import { createPrivateKey } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { writeKeyPairFiles } from './keys.js'
import { buildReceipt, hashArgs, nextChainState, type ReceiptInput } from './receipt.js'
import { receiptToView, renderReceiptHtml } from './receipt-view.js'
import * as consoleReceipts from './console-receipts.js'

const fsMock = vi.hoisted(() => ({
  failPath: null as string | null,
  failsLeft: 0,
  failCode: 'EBUSY',
  extraFails: [] as Array<{ path: string; failsLeft: number; code: string }>,
  fired: 0,
}))

vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs')>()
  const throwFsFail = (path: string, code: string): never => {
    const err = new Error(`${code}: injected failure, open '${String(path)}'`) as NodeJS.ErrnoException
    err.code = code
    throw err
  }
  const readFileSyncMock: typeof actual.readFileSync = ((path, options) => {
    const key = resolve(String(path))
    if (fsMock.failPath && key === resolve(fsMock.failPath) && fsMock.failsLeft > 0) {
      fsMock.failsLeft -= 1
      fsMock.fired += 1
      throwFsFail(String(path), fsMock.failCode)
    }
    for (const extra of fsMock.extraFails) {
      if (key === resolve(extra.path) && extra.failsLeft > 0) {
        extra.failsLeft -= 1
        fsMock.fired += 1
        throwFsFail(String(path), extra.code)
      }
    }
    return actual.readFileSync(path, options as never)
  }) as typeof actual.readFileSync
  return { ...actual, readFileSync: readFileSyncMock }
})

const ENV_KEYS = [
  'CONARIUM_AUDIT_UNSIGNED',
  'CONARIUM_AUDIT_HMAC_KEY',
  'CONARIUM_AUDIT_SIGNING_KEY',
  'CONARIUM_AUDIT_KEY_ID',
  'CONARIUM_AUDIT_TRUST_PUBKEYS',
  'CONARIUM_RECEIPT_SIGNING_KEY',
  'CONARIUM_RECEIPT_KEY_ID',
  'CONARIUM_RECEIPT_TRUST_PUBKEYS',
] as const

const prevEnv: Partial<Record<(typeof ENV_KEYS)[number], string | undefined>> = {}

function printedPath(p: string): string {
  return p.replace(/\\/g, '/')
}

function namesPath(text: string, path: string): boolean {
  return text.includes(path) || text.includes(printedPath(path))
}

function resetFsMock(): void {
  fsMock.failPath = null
  fsMock.failsLeft = 0
  fsMock.failCode = 'EBUSY'
  fsMock.extraFails = []
  fsMock.fired = 0
}

function failReads(paths: string[]): void {
  resetFsMock()
  if (paths.length === 0) return
  fsMock.failPath = paths[0] ?? null
  fsMock.failsLeft = paths.length > 0 ? 1 : 0
  fsMock.extraFails = paths.slice(1).map((path) => ({ path, failsLeft: 1, code: 'EBUSY' }))
}

function oneConsoleResponse(sink: string): {
  publicKey: string | null
  publicKeyCaption: string
  verify: string
} {
  return consoleReceipts.consoleReceiptView(sink)
}

function pemBody(pem: string): string {
  return pem.trim().split('\n')[1] ?? pem.trim()
}

function sampleInput(): ReceiptInput {
  return {
    id: '01JBYTEEQUAL00000000000001',
    ts: '2026-12-19T00:00:00.000Z',
    period: { start: '2026-12-19T00:00:00.000Z', end: '2026-12-19T00:00:01.000Z' },
    actor: { id: 'conarium_test' },
    model: { provider: 'anthropic', name: 'claude-haiku-4-5', version: '20251001' },
    client: { name: 'cursor', version: '2.x' },
    request: { tool: 'query', target: 'demo-db', argsHash: hashArgs({ sql: 'select 1' }) },
    dataRefs: [{ source: 'zion', object: 'v_monthly', fieldsRequested: ['month', 'revenue'] }],
    policy: {
      id: 'conarium.config.c2',
      version: '3',
      decision: 'partial',
      rulesApplied: ['allowlist.table'],
    },
    flags: [],
    masking: {
      maskedCount: 0,
      byClass: { email: 0, phone: 0, tckn: 0, secret: 0 },
      rowsReturned: 1,
      rowCapApplied: false,
    },
    outcome: { status: 'complete', denied: false },
  }
}

function htmlFor(
  view: { publicKey: string | null; publicKeyCaption: string; verify: string },
  signing: { keyId: string; privateKey: import('node:crypto').KeyObject },
): string {
  const receipt = buildReceipt(sampleInput(), nextChainState(null), signing)
  return renderReceiptHtml(
    receiptToView(receipt, {
      publicKey: view.publicKey,
      publicKeyCaption: view.publicKeyCaption,
      verify: view.verify,
    }),
  )
}

function sidecarPath(pemPath: string): string {
  return `${pemPath}.keyid`
}

function writeSidecar(pemPath: string, keyId: string): void {
  writeFileSync(sidecarPath(pemPath), `${keyId}\n`)
}

describe('round 10 receipt key readiness and current-key selection', () => {
  beforeEach(() => {
    for (const k of ENV_KEYS) {
      prevEnv[k] = process.env[k]
      delete process.env[k]
    }
    resetFsMock()
  })

  afterEach(() => {
    resetFsMock()
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })

  it('a shared audit public file whose sidecar holds an older keyId is named with the right content and prints no command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-shared-stale-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    writeSidecar(auditPair.publicPath, 'cnr-audit-old')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = auditPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, sidecarPath(auditPair.publicPath))).toBe(true)
    expect(view.verify).toMatch(/cnr-audit-old/)
    expect(view.verify).toMatch(/cnr-audit/)
    expect(view.verify).toMatch(/FILE /)
    expect(view.verify).toContain('cnr-audit')
  })

  it('a shared audit public file whose sidecar is missing names the right keyId content and prints no command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-shared-miss-id-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    unlinkSync(sidecarPath(auditPair.publicPath))
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = auditPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, sidecarPath(auditPair.publicPath))).toBe(true)
    expect(view.verify).toMatch(/FILE /)
    expect(view.verify).toContain('cnr-audit')
  })

  it('the named-file merge gives the same readiness answer when the records are reversed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-merge-order-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    writeSidecar(auditPair.publicPath, 'cnr-audit-old')
    const auditPem = readFileSync(auditPair.publicPath, 'utf8')
    const receiptPem = readFileSync(receiptPair.publicPath, 'utf8')
    const receiptFirst = [
      {
        path: auditPair.publicPath,
        commandPath: auditPair.publicPath,
        pem: auditPem,
        keyId: 'cnr-audit-old',
        missingPubFile: false,
        mismatchPubFile: false,
        holdsPrivate: false,
        expectedKeyId: 'cnr-audit-old',
        pubFileExists: true,
      },
      {
        path: receiptPair.publicPath,
        commandPath: receiptPair.publicPath,
        pem: receiptPem,
        keyId: 'cnr-receipt',
        missingPubFile: false,
        mismatchPubFile: false,
        holdsPrivate: true,
        expectedKeyId: 'cnr-receipt',
        pubFileExists: true,
      },
      {
        path: auditPair.publicPath,
        commandPath: auditPair.publicPath,
        pem: auditPem,
        keyId: 'cnr-audit',
        missingPubFile: false,
        mismatchPubFile: false,
        holdsPrivate: true,
        expectedKeyId: 'cnr-audit',
        pubFileExists: true,
      },
    ]
    const auditFirst = [...receiptFirst].reverse()
    const first = consoleReceipts.readinessMessageForNamedKeyFiles(receiptFirst)
    const second = consoleReceipts.readinessMessageForNamedKeyFiles(auditFirst)
    expect(first).toBe(second)
    expect(first).toBeTruthy()
    expect(first).toMatch(/cnr-audit-old/)
    expect(first).toMatch(/cnr-audit/)
    expect(namesPath(first ?? '', sidecarPath(auditPair.publicPath))).toBe(true)
  })

  it('EBUSY on the audit signing file with no receipt role shows no older audit key as current', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-audit-busy-legacy-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const olderPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = olderPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const olderPem = readFileSync(olderPair.publicPath, 'utf8')
    const signing = {
      keyId: 'cnr-audit-old',
      privateKey: createPrivateKey(readFileSync(olderPair.privatePath)),
    }

    failReads([auditPair.privatePath])
    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.publicKey).toBeNull()
    expect(namesPath(view.publicKeyCaption, auditPair.privatePath)).toBe(true)
    expect(view.publicKeyCaption).toMatch(/EBUSY|cannot be read|could not be read/)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    const html = htmlFor(view, signing)
    expect(html).not.toContain('BEGIN PUBLIC KEY')
    expect(html).not.toContain(pemBody(olderPem))
    expect(html).not.toContain('Current receipt key')
    expect(namesPath(html, auditPair.privatePath)).toBe(true)
  })

  it('a permanently missing audit signing file with no receipt role shows no older audit key as current', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-audit-miss-legacy-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const olderPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    unlinkSync(auditPair.privatePath)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = olderPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const olderPem = readFileSync(olderPair.publicPath, 'utf8')
    const signing = {
      keyId: 'cnr-audit-old',
      privateKey: createPrivateKey(readFileSync(olderPair.privatePath)),
    }

    const view = oneConsoleResponse(sink)
    expect(view.publicKey).toBeNull()
    expect(namesPath(view.publicKeyCaption, auditPair.privatePath)).toBe(true)
    expect(view.publicKeyCaption).toMatch(/missing|could not be read/)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    const html = htmlFor(view, signing)
    expect(html).not.toContain('BEGIN PUBLIC KEY')
    expect(html).not.toContain(pemBody(olderPem))
    expect(html).not.toContain('Current receipt key')
    expect(namesPath(html, auditPair.privatePath)).toBe(true)
  })

  it('a receipt keyId clash keeps the signing-file problem that the path holds no private key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-clash-keeps-sign-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    const first = writeKeyPairFiles(join(dir, 'receipt-a'), 'shared-receipt')
    const second = writeKeyPairFiles(join(dir, 'receipt-b'), 'shared-receipt')
    writeFileSync(receiptPair.privatePath, readFileSync(receiptPair.publicPath))
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = `${first.publicPath},${second.publicPath}`
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(view.verify).toMatch(/share keyId "shared-receipt"/)
    expect(namesPath(view.verify, receiptPair.privatePath)).toBe(true)
    expect(view.verify).toMatch(/holds no private key/)
    const clashAt = view.verify.search(/share keyId "shared-receipt"/)
    const signingAt = Math.max(
      view.verify.indexOf(receiptPair.privatePath),
      view.verify.indexOf(printedPath(receiptPair.privatePath)),
    )
    expect(clashAt).toBeGreaterThanOrEqual(0)
    expect(signingAt).toBeGreaterThan(clashAt)
  })

  it('an unreadable audit signing file and a receipt signing file that holds a public PEM are both named', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-both-sign-bad-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    writeFileSync(receiptPair.privatePath, readFileSync(receiptPair.publicPath))
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    failReads([auditPair.privatePath])
    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.privatePath)).toBe(true)
    expect(namesPath(view.verify, receiptPair.privatePath)).toBe(true)
    expect(view.verify).toMatch(/holds no private key/)
    expect(view.verify).toMatch(/cannot be read \(EBUSY\)|could not be read|EBUSY/)
  })

  it('a missing audit private key file is described as a private key when its public file is present', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-miss-priv-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    unlinkSync(auditPair.privatePath)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.privatePath)).toBe(true)
    const clause =
      view.verify.split(';').find((part) => namesPath(part, auditPair.privatePath)) ?? view.verify
    expect(clause).toMatch(/Ed25519 private key/)
    expect(clause).not.toMatch(/Ed25519 public key/)
  })
})

type SignState = 'ready' | 'missing' | 'ebusy' | 'public' | 'keyid-missing' | 'keyid-other'
type SharedState = 'ready' | 'missing' | 'ebusy' | 'keyid-missing' | 'keyid-other'
type SharedWhere = 'audit' | 'receipt' | 'both'
type ReceiptSignState = SignState | 'unset'

const SIGN_STATES: SignState[] = ['ready', 'missing', 'ebusy', 'public', 'keyid-missing', 'keyid-other']
const SHARED_STATES: SharedState[] = ['ready', 'missing', 'ebusy', 'keyid-missing', 'keyid-other']
const SHARED_WHERES: SharedWhere[] = ['audit', 'receipt', 'both']
const RECEIPT_SIGN_STATES: ReceiptSignState[] = [...SIGN_STATES, 'unset']

interface KeySeed {
  privatePem: string
  publicPem: string
  keyId: string
}

function seedPair(dir: string, name: string, keyId: string): KeySeed {
  const pair = writeKeyPairFiles(join(dir, name), keyId)
  return {
    privatePem: readFileSync(pair.privatePath, 'utf8'),
    publicPem: readFileSync(pair.publicPath, 'utf8'),
    keyId,
  }
}

function writeReadySigning(privatePath: string, publicPath: string, seed: KeySeed): void {
  writeFileSync(privatePath, seed.privatePem)
  writeFileSync(`${privatePath}.keyid`, `${seed.keyId}\n`)
  writeFileSync(publicPath, seed.publicPem)
  writeFileSync(`${publicPath}.keyid`, `${seed.keyId}\n`)
}

function applySignState(
  privatePath: string,
  publicPath: string,
  seed: KeySeed,
  state: SignState,
  busy: string[],
): void {
  writeReadySigning(privatePath, publicPath, seed)
  if (state === 'missing') unlinkSync(privatePath)
  if (state === 'public') writeFileSync(privatePath, seed.publicPem)
  if (state === 'ebusy') busy.push(privatePath)
  if (state === 'keyid-missing') unlinkSync(`${privatePath}.keyid`)
  if (state === 'keyid-other') writeFileSync(`${privatePath}.keyid`, `${seed.keyId}-stale\n`)
}

function applySharedState(publicPath: string, seed: KeySeed, state: SharedState, busy: string[]): void {
  if (existsSync(publicPath)) unlinkSync(publicPath)
  if (existsSync(`${publicPath}.keyid`)) unlinkSync(`${publicPath}.keyid`)
  if (state !== 'missing') writeFileSync(publicPath, seed.publicPem)
  if (state !== 'keyid-missing') {
    writeFileSync(`${publicPath}.keyid`, `${state === 'keyid-other' ? `${seed.keyId}-stale` : seed.keyId}\n`)
  }
  if (state === 'ebusy') busy.push(publicPath)
}

function signingDerivable(state: SignState): boolean {
  return state === 'ready' || state === 'keyid-missing' || state === 'keyid-other'
}

function sharedReadable(state: SharedState): boolean {
  return state !== 'missing' && state !== 'ebusy'
}

function receiptRoleOf(receipt: ReceiptSignState, where: SharedWhere): boolean {
  return receipt !== 'unset' || where === 'receipt' || where === 'both'
}

function roleBlocked(
  receipt: ReceiptSignState,
  audit: SignState,
  shared: SharedState,
  where: SharedWhere,
): boolean {
  if (!receiptRoleOf(receipt, where)) return false
  if (!signingDerivable(audit)) return true
  if ((where === 'audit' || where === 'both') && !sharedReadable(shared)) return true
  return false
}

function expectedCurrentPem(
  audit: SignState,
  receipt: ReceiptSignState,
  shared: SharedState,
  where: SharedWhere,
  auditPem: string,
  receiptPem: string,
  sharedPem: string,
  sameSigningFile = false,
): string | null {
  if (sameSigningFile) {
    if (!signingDerivable(audit)) return null
    // A missing signing keyId stops the command before the distinct-key check,
    // so the derived public half stays on the panel.
    if (audit === 'keyid-missing') return auditPem
    return null
  }
  if (roleBlocked(receipt, audit, shared, where)) return null
  if (receipt !== 'unset') {
    return signingDerivable(receipt) ? receiptPem : null
  }
  if (where === 'receipt' || where === 'both') {
    if (where === 'both') return null
    return sharedReadable(shared) ? sharedPem : null
  }
  return signingDerivable(audit) ? auditPem : null
}

function commandAllowedByFiles(
  audit: SignState,
  receipt: ReceiptSignState,
  shared: SharedState,
  clash = false,
  sameSigningFile = false,
): boolean {
  if (clash || sameSigningFile) return false
  if (audit !== 'ready') return false
  if (receipt !== 'unset' && receipt !== 'ready') return false
  if (shared === 'missing' || shared === 'ebusy' || shared === 'keyid-missing') return false
  return true
}

function panelPubkey(html: string): string | null {
  const match = html.match(/<pre id="pubkey">([\s\S]*?)<\/pre>/)
  return match ? match[1] ?? null : null
}

function panelCaption(html: string): string | null {
  const withKey = html.match(
    /<p class="muted">([^<]*)<\/p>\s*<div class="row"><button type="button" data-copy-from="pubkey">/,
  )
  if (withKey) return withKey[1] ?? null
  const captionOnly = html.match(/<h2>Signature<\/h2>[\s\S]*?<p class="muted">([^<]*)<\/p>/)
  return captionOnly ? captionOnly[1] ?? null : null
}

const TABLE_PRODUCT =
  SIGN_STATES.length * RECEIPT_SIGN_STATES.length * SHARED_STATES.length * SHARED_WHERES.length

const CLASH_ROWS: Array<{
  audit: SignState
  receipt: ReceiptSignState
  shared: SharedState
  where: SharedWhere
}> = [
  { audit: 'ready', receipt: 'ready', shared: 'ready', where: 'audit' },
  { audit: 'ready', receipt: 'ready', shared: 'ready', where: 'receipt' },
  { audit: 'ready', receipt: 'ready', shared: 'ready', where: 'both' },
  { audit: 'ready', receipt: 'unset', shared: 'ready', where: 'audit' },
  { audit: 'missing', receipt: 'ready', shared: 'ready', where: 'receipt' },
  { audit: 'ready', receipt: 'ready', shared: 'keyid-missing', where: 'receipt' },
]

const SAME_SIGNING_ROWS: SignState[] = [...SIGN_STATES]

const TABLE_KEEP_COUNT = 642

function printedCaptionPath(path: string): string {
  return path
}

function expectedPanelCaption(
  audit: SignState,
  receipt: ReceiptSignState,
  shared: SharedState,
  where: SharedWhere,
  paths: {
    auditPriv: string
    receiptPriv: string
    sharedPub: string
  },
  sameSigningFile = false,
): string | null {
  if (roleBlocked(receipt, audit, shared, where)) {
    if (!signingDerivable(audit)) {
      if (audit === 'missing') {
        return `The receipt key's role could not be checked because ${printedCaptionPath(paths.auditPriv)} is missing.`
      }
      if (audit === 'public') {
        return `The receipt key's role could not be checked because ${printedCaptionPath(paths.auditPriv)} holds no private key.`
      }
      return `The receipt key's role could not be checked because ${printedCaptionPath(paths.auditPriv)} cannot be read (EBUSY).`
    }
    if (shared === 'missing') {
      return `The receipt key's role could not be checked because ${printedCaptionPath(paths.sharedPub)} is missing.`
    }
    return `The receipt key's role could not be checked because ${printedCaptionPath(paths.sharedPub)} cannot be read (EBUSY).`
  }
  if (receipt !== 'unset' && !sameSigningFile && !signingDerivable(receipt)) {
    if (receipt === 'missing') {
      return `The current receipt key could not be read because ${printedCaptionPath(paths.receiptPriv)} is missing.`
    }
    if (receipt === 'public') {
      return `The current receipt key could not be read because ${printedCaptionPath(paths.receiptPriv)} holds no private key.`
    }
    return `The current receipt key could not be read because ${printedCaptionPath(paths.receiptPriv)} cannot be read (EBUSY).`
  }
  if (receipt === 'unset' && where === 'receipt' && !sharedReadable(shared)) {
    if (shared === 'missing') {
      return `Current receipt key (the ${printedCaptionPath(paths.sharedPub)} file is missing)`
    }
    return `Current receipt key (${printedCaptionPath(paths.sharedPub)} cannot be read (EBUSY))`
  }
  return 'Current receipt key'
}

function captionMustNameFileAndWhy(
  audit: SignState,
  receipt: ReceiptSignState,
  shared: SharedState,
  where: SharedWhere,
  sameSigningFile: boolean,
): boolean {
  if (!signingDerivable(audit)) return true
  if (roleBlocked(receipt, audit, shared, where)) return true
  if (receipt !== 'unset' && !sameSigningFile && !signingDerivable(receipt)) return true
  if (receipt === 'unset' && where === 'receipt' && !sharedReadable(shared)) return true
  return false
}

function captionFileForNoPem(
  audit: SignState,
  receipt: ReceiptSignState,
  shared: SharedState,
  where: SharedWhere,
  paths: { auditPriv: string; receiptPriv: string; sharedPub: string },
  sameSigningFile: boolean,
): string | null {
  if (!signingDerivable(audit)) return paths.auditPriv
  if (roleBlocked(receipt, audit, shared, where)) return paths.sharedPub
  if (receipt !== 'unset' && !sameSigningFile && !signingDerivable(receipt)) return paths.receiptPriv
  if (receipt === 'unset' && where === 'receipt' && !sharedReadable(shared)) return paths.sharedPub
  return null
}

function stubSignedReceipt(seed: KeySeed) {
  return buildReceipt(sampleInput(), nextChainState(null), {
    keyId: seed.keyId,
    privateKey: createPrivateKey(seed.privatePem),
  })
}

describe('round 10 file-state table', () => {
  beforeEach(() => {
    for (const k of ENV_KEYS) {
      prevEnv[k] = process.env[k]
      delete process.env[k]
    }
    resetFsMock()
  })

  afterEach(() => {
    resetFsMock()
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })

  it(
    'every signing and shared-trust combination keeps a printed command honest and shows only the current receipt key',
    () => {
    const started = Date.now()
    const seedDir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-table-seed-'))
    const auditSeed = seedPair(seedDir, 'audit-ed25519', 'cnr-audit')
    const receiptSeed = seedPair(seedDir, 'receipt-ed25519', 'cnr-receipt')
    const sharedSeed = seedPair(seedDir, 'shared-ed25519', 'cnr-shared')
    const clashSeed = { ...sharedSeed, keyId: 'cnr-audit' }
    const stub = stubSignedReceipt(auditSeed)
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r10-table-'))
    const auditPriv = join(dir, 'audit-ed25519.pem')
    const auditPub = join(dir, 'audit-ed25519.pub.pem')
    const receiptPriv = join(dir, 'receipt-ed25519.pem')
    const receiptPub = join(dir, 'receipt-ed25519.pub.pem')
    const sharedPub = join(dir, 'shared.pub.pem')
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    let ran = 0
    const failures: string[] = []

    const judge = (
      label: string,
      audit: SignState,
      receipt: ReceiptSignState,
      shared: SharedState,
      where: SharedWhere,
      clash: boolean,
      sameSigningFile: boolean,
      expectedReceiptPem: string,
    ) => {
      const view = oneConsoleResponse(sink)
      const printed = /^npx conarium-verify/.test(view.verify)
      if (printed && !commandAllowedByFiles(audit, receipt, shared, clash, sameSigningFile)) {
        failures.push(`${label}: command printed while a named file was not ready`)
      }
      const expectedPem = expectedCurrentPem(
        audit,
        receipt,
        shared,
        where,
        auditSeed.publicPem,
        expectedReceiptPem,
        sharedSeed.publicPem,
        sameSigningFile,
      )
      const html = renderReceiptHtml(
        receiptToView(stub, {
          publicKey: view.publicKey,
          publicKeyCaption: view.publicKeyCaption,
          verify: view.verify,
        }),
      )
      const panelPem = panelPubkey(html)
      const caption = panelCaption(html)
      const captionPaths = { auditPriv, receiptPriv, sharedPub }
      if (expectedPem) {
        if ((view.publicKey ?? '').trim() !== expectedPem.trim()) {
          failures.push(`${label}: panel PEM is not the current key named by the selection rule`)
        }
        if (!panelPem) {
          failures.push(`${label}: panel omits id="pubkey"`)
        }
        const exactCaption = expectedPanelCaption(audit, receipt, shared, where, captionPaths, sameSigningFile)
        if (caption !== exactCaption) {
          failures.push(`${label}: panel caption is not the exact caption for this configuration`)
        }
        const body = expectedPem.trim().split('\n')[1] ?? expectedPem.trim()
        if (!(panelPem ?? '').includes(body) && (panelPem ?? '').trim() !== expectedPem.trim()) {
          failures.push(`${label}: panel pubkey does not show the current key`)
        }
      } else {
        if (view.publicKey) {
          failures.push(`${label}: panel shows a PEM when the selection rule names no current key`)
        }
        if (panelPem) {
          failures.push(`${label}: panel id="pubkey" is present when the selection rule names no current key`)
        }
        if (captionMustNameFileAndWhy(audit, receipt, shared, where, sameSigningFile)) {
          const namedFile = captionFileForNoPem(audit, receipt, shared, where, captionPaths, sameSigningFile)
          if (!caption) {
            failures.push(`${label}: panel omits the caption that should name the unread file`)
          } else {
            if (namedFile && !namesPath(caption, namedFile)) {
              failures.push(`${label}: caption does not name the file whose reading failed or whose role check was blocked`)
            }
            if (!/missing|cannot be read|could not be read|holds no private key/.test(caption)) {
              failures.push(`${label}: caption does not say why the file could not be used`)
            }
          }
        } else if (caption) {
          failures.push(`${label}: panel shows a caption when no PEM is expected and no reading failed`)
        }
      }
    }

    for (const audit of SIGN_STATES) {
      for (const receipt of RECEIPT_SIGN_STATES) {
        for (const shared of SHARED_STATES) {
          for (const where of SHARED_WHERES) {
            ran += 1
            const busy: string[] = []
            applySignState(auditPriv, auditPub, auditSeed, audit, busy)
            if (receipt !== 'unset') applySignState(receiptPriv, receiptPub, receiptSeed, receipt, busy)
            else {
              for (const leftover of [receiptPriv, `${receiptPriv}.keyid`, receiptPub, `${receiptPub}.keyid`]) {
                if (existsSync(leftover)) unlinkSync(leftover)
              }
            }
            applySharedState(sharedPub, sharedSeed, shared, busy)

            process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPriv
            if (receipt !== 'unset') process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPriv
            else delete process.env.CONARIUM_RECEIPT_SIGNING_KEY
            if (where === 'audit' || where === 'both') process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = sharedPub
            else delete process.env.CONARIUM_AUDIT_TRUST_PUBKEYS
            if (where === 'receipt' || where === 'both') process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = sharedPub
            else delete process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS
            delete process.env.CONARIUM_AUDIT_KEY_ID
            delete process.env.CONARIUM_RECEIPT_KEY_ID

            failReads(busy)
            judge(
              `audit=${audit} receipt=${receipt} shared=${shared} where=${where}`,
              audit,
              receipt,
              shared,
              where,
              false,
              false,
              receiptSeed.publicPem,
            )
          }
        }
      }
    }

    for (const row of CLASH_ROWS) {
      ran += 1
      const busy: string[] = []
      applySignState(auditPriv, auditPub, auditSeed, row.audit, busy)
      if (row.receipt !== 'unset') applySignState(receiptPriv, receiptPub, receiptSeed, row.receipt, busy)
      else {
        for (const leftover of [receiptPriv, `${receiptPriv}.keyid`, receiptPub, `${receiptPub}.keyid`]) {
          if (existsSync(leftover)) unlinkSync(leftover)
        }
      }
      applySharedState(sharedPub, clashSeed, row.shared, busy)

      process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPriv
      if (row.receipt !== 'unset') process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPriv
      else delete process.env.CONARIUM_RECEIPT_SIGNING_KEY
      if (row.where === 'audit' || row.where === 'both') process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = sharedPub
      else delete process.env.CONARIUM_AUDIT_TRUST_PUBKEYS
      if (row.where === 'receipt' || row.where === 'both') process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = sharedPub
      else delete process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS
      delete process.env.CONARIUM_AUDIT_KEY_ID
      delete process.env.CONARIUM_RECEIPT_KEY_ID

      failReads(busy)
      judge(
        `clash audit=${row.audit} receipt=${row.receipt} shared=${row.shared} where=${row.where}`,
        row.audit,
        row.receipt,
        row.shared,
        row.where,
        true,
        false,
        receiptSeed.publicPem,
      )
    }

    for (const audit of SAME_SIGNING_ROWS) {
      ran += 1
      const busy: string[] = []
      applySignState(auditPriv, auditPub, auditSeed, audit, busy)
      applySharedState(sharedPub, sharedSeed, 'ready', busy)
      process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPriv
      process.env.CONARIUM_RECEIPT_SIGNING_KEY = auditPriv
      delete process.env.CONARIUM_AUDIT_TRUST_PUBKEYS
      delete process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS
      delete process.env.CONARIUM_AUDIT_KEY_ID
      delete process.env.CONARIUM_RECEIPT_KEY_ID
      failReads(busy)
      judge(
        `same-signing audit=${audit}`,
        audit,
        audit,
        'ready',
        'audit',
        false,
        true,
        auditSeed.publicPem,
      )
    }

    const elapsed = Date.now() - started
    expect(TABLE_PRODUCT).toBe(630)
    expect(ran).toBe(642)
    expect(TABLE_KEEP_COUNT).toBe(642)
    expect(failures, failures.slice(0, 12).join('\n')).toEqual([])
    console.log(`round 10 table: ${ran} combinations, ${elapsed} ms`)
    },
    200_000,
  )
})
