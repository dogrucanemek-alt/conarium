/**
 * One console response reads each key file once. A later read of the same
 * path must not change the role checks, the panel, or the printed command.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { loadSigningKeyFrom, writeKeyPairFiles } from './keys.js'
import { buildReceipt, hashArgs, nextChainState, type ReceiptInput } from './receipt.js'
import { receiptToView, renderReceiptHtml } from './receipt-view.js'
import * as consoleReceipts from './console-receipts.js'

const fsMock = vi.hoisted(() => ({
  failPath: null as string | null,
  failsLeft: 0,
  failCode: 'EBUSY',
  extraFails: [] as Array<{ path: string; failsLeft: number; code: string }>,
  fired: 0,
  reads: new Map<string, number>(),
  exists: new Map<string, number>(),
  afterFirstRead: null as ((path: string) => void) | null,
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
    fsMock.reads.set(key, (fsMock.reads.get(key) ?? 0) + 1)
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
    const result = actual.readFileSync(path, options as never)
    fsMock.afterFirstRead?.(String(path))
    return result
  }) as typeof actual.readFileSync
  const existsSyncMock: typeof actual.existsSync = ((path) => {
    const key = resolve(String(path))
    fsMock.exists.set(key, (fsMock.exists.get(key) ?? 0) + 1)
    return actual.existsSync(path)
  }) as typeof actual.existsSync
  return { ...actual, readFileSync: readFileSyncMock, existsSync: existsSyncMock }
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

function physicalId(path: string): string {
  try {
    return realpathSync.native(path)
  } catch {
    return resolve(path)
  }
}

function countPhysical(map: Map<string, number>, path: string): number {
  const target = physicalId(path)
  let n = 0
  for (const [seen, count] of map) {
    if (physicalId(seen) === target) n += count
  }
  return n
}

function readsOf(path: string): number {
  return countPhysical(fsMock.reads, path)
}

function existsOf(path: string): number {
  return countPhysical(fsMock.exists, path)
}

function resetFsMock(): void {
  fsMock.failPath = null
  fsMock.failsLeft = 0
  fsMock.failCode = 'EBUSY'
  fsMock.extraFails = []
  fsMock.fired = 0
  fsMock.reads = new Map()
  fsMock.exists = new Map()
  fsMock.afterFirstRead = null
}

function oneConsoleResponse(sink: string): {
  publicKey: string | null
  publicKeyCaption: string
  verify: string
} {
  return consoleReceipts.consoleReceiptView(sink)
}

function commandPrintsPubkey(cmd: string, path: string): boolean {
  const printed = printedPath(path)
  return (
    cmd.includes(`--pubkey ${path}`) ||
    cmd.includes(`--pubkey ${printed}`) ||
    cmd.includes(`--pubkey "${path}"`) ||
    cmd.includes(`--pubkey "${printed}"`)
  )
}

function namesPath(text: string, path: string): boolean {
  return text.includes(path) || text.includes(printedPath(path))
}

function fileSystemIgnoresCase(dir: string): boolean {
  const probe = join(dir, 'CnrCaseProbe')
  writeFileSync(probe, 'x')
  return existsSync(join(dir, 'cnrcaseprobe'))
}

function swapAsciiCase(path: string): string {
  return path.replace(/[A-Za-z]/g, (ch) => (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase()))
}

function windowsShortPath(path: string): string | null {
  if (process.platform !== 'win32') return null
  const result = spawnSync('cmd.exe', ['/d', '/c', 'for %I in ("' + path + '") do @echo %~sI'], {
    encoding: 'utf8',
  })
  const short = (result.stdout || '').trim().replace(/^"+|"+$/g, '')
  if (!short || result.status !== 0) return null
  return short
}

function distinctShortAndLong(path: string): { shortPath: string; longPath: string } | null {
  const longPath = realpathSync.native(path)
  if (path.toLowerCase() !== longPath.toLowerCase() && physicalId(path) === physicalId(longPath)) {
    return { shortPath: path, longPath }
  }
  const shortPath = windowsShortPath(longPath)
  if (
    shortPath &&
    shortPath.toLowerCase() !== longPath.toLowerCase() &&
    physicalId(shortPath) === physicalId(longPath)
  ) {
    return { shortPath, longPath }
  }
  return null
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

describe('one reading of each key file per console response', () => {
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

  it('a shared audit key whose one reading fails is not printed as --pubkey, and the path is read once', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-shared-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = auditPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(readsOf(auditPair.publicPath)).toBe(1)
    expect(readsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(existsOf(auditPair.publicPath)).toBe(1)
    expect(existsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(commandPrintsPubkey(view.verify, auditPair.publicPath)).toBe(false)
    expect(namesPath(view.verify, auditPair.publicPath)).toBe(true)
    expect(view.verify).toMatch(/cannot be read \(EBUSY\)/)
    expect(view.verify).toMatch(/readable|trust list/i)
    expect(view.verify).toMatch(/older receipts|still need/i)
    expect(view.publicKey).toBeNull()
  })

  it('two files holding the same key: a failed audit-side reading prints no command and never --pubkey of that key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-fail-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const aliasPub = join(dir, 'audit-as-receipt.pub.pem')
    writeFileSync(aliasPub, readFileSync(auditPair.publicPath))
    writeFileSync(`${aliasPub}.keyid`, 'cnr-audit-as-receipt\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = aliasPub
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(readsOf(auditPair.publicPath)).toBe(1)
    expect(readsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(readsOf(aliasPub)).toBe(1)
    expect(readsOf(`${aliasPub}.keyid`)).toBe(1)
    expect(existsOf(auditPair.publicPath)).toBe(1)
    expect(existsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(existsOf(aliasPub)).toBe(1)
    expect(existsOf(`${aliasPub}.keyid`)).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(commandPrintsPubkey(view.verify, auditPair.publicPath)).toBe(false)
    expect(commandPrintsPubkey(view.verify, aliasPub)).toBe(false)
    expect(namesPath(view.verify, auditPair.publicPath)).toBe(true)
  })

  it('two files holding the same key: a failed receipt-side reading prints no command and never --pubkey of that key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-receipt-fail-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const aliasPub = join(dir, 'audit-as-receipt.pub.pem')
    writeFileSync(aliasPub, readFileSync(auditPair.publicPath))
    writeFileSync(`${aliasPub}.keyid`, 'cnr-audit-as-receipt\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = aliasPub
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = aliasPub
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(readsOf(auditPair.publicPath)).toBe(1)
    expect(readsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(readsOf(aliasPub)).toBe(1)
    expect(readsOf(`${aliasPub}.keyid`)).toBe(1)
    expect(existsOf(auditPair.publicPath)).toBe(1)
    expect(existsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(existsOf(aliasPub)).toBe(1)
    expect(existsOf(`${aliasPub}.keyid`)).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(commandPrintsPubkey(view.verify, auditPair.publicPath)).toBe(false)
    expect(commandPrintsPubkey(view.verify, aliasPub)).toBe(false)
    expect(namesPath(view.verify, aliasPub)).toBe(true)
  })

  it('a file that changes after its reading is used only from that reading: panel PEM and command path stay on the first key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-swap-'))
    const firstPair = writeKeyPairFiles(join(dir, 'receipt-a'), 'cnr-receipt-a')
    const secondPair = writeKeyPairFiles(join(dir, 'receipt-b'), 'cnr-receipt-b')
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = firstPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const firstPem = readFileSync(firstPair.publicPath, 'utf8')
    const secondPem = readFileSync(secondPair.publicPath, 'utf8')
    expect(firstPem.trim()).not.toBe(secondPem.trim())

    resetFsMock()
    let swapped = false
    fsMock.afterFirstRead = (path) => {
      if (swapped) return
      if (resolve(path) !== resolve(firstPair.publicPath)) return
      swapped = true
      writeFileSync(firstPair.publicPath, secondPem)
      writeFileSync(`${firstPair.publicPath}.keyid`, 'cnr-receipt-b\n')
    }

    const view = oneConsoleResponse(sink)
    expect(swapped).toBe(true)
    expect(readsOf(firstPair.publicPath)).toBe(1)
    expect(existsOf(firstPair.publicPath)).toBe(1)
    expect(view.publicKey?.trim()).toBe(firstPem.trim())
    expect(view.publicKey?.trim()).not.toBe(secondPem.trim())
    expect(view.verify).toMatch(/^npx conarium-verify /)
    expect(commandPrintsPubkey(view.verify, firstPair.publicPath)).toBe(true)
    expect(readFileSync(firstPair.publicPath, 'utf8').trim()).toBe(secondPem.trim())

    resetFsMock()
    const next = oneConsoleResponse(sink)
    expect(next.publicKey?.trim()).toBe(secondPem.trim())
    expect(commandPrintsPubkey(next.verify, firstPair.publicPath)).toBe(true)
  })

  it('the same public key file listed in two letter cases is read once and checked for existence once', (ctx) => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-case-'))
    ctx.skip(
      !fileSystemIgnoresCase(dir),
      'this file system does not ignore letter case, so two spellings are two files',
    )
    const auditPair = writeKeyPairFiles(join(dir, 'AuditKey'), 'cnr-audit')
    const otherCase = swapAsciiCase(auditPair.publicPath)
    expect(otherCase).not.toBe(auditPair.publicPath)
    expect(physicalId(otherCase)).toBe(physicalId(auditPair.publicPath))
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = otherCase
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(readsOf(auditPair.publicPath)).toBe(1)
    expect(readsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(existsOf(auditPair.publicPath)).toBe(1)
    expect(existsOf(`${auditPair.publicPath}.keyid`)).toBe(1)
    expect(view.verify).not.toMatch(/cannot be read/)
  })

  it('the same public key file listed by an 8.3 short path and its long path is read once and checked for existence once', (ctx) => {
    ctx.skip(process.platform !== 'win32', '8.3 short names are a Windows path spelling')
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-short-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const pair = distinctShortAndLong(auditPair.publicPath)
    ctx.skip(!pair, 'this machine reports no distinct 8.3 short name for the public key file')
    if (!pair) return
    const { shortPath: shortPub, longPath: longPub } = pair
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = longPub
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = shortPub
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(readsOf(longPub)).toBe(1)
    expect(readsOf(`${longPub}.keyid`)).toBe(1)
    expect(existsOf(longPub)).toBe(1)
    expect(existsOf(`${longPub}.keyid`)).toBe(1)
    expect(view.verify).not.toMatch(/cannot be read/)
  })

  it('an unreadable keyId sidecar of a receipt entry left out as the audit key is named as that sidecar, with EBUSY', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-keyid-busy-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const aliasPub = join(dir, 'audit-as-receipt.pub.pem')
    writeFileSync(aliasPub, readFileSync(auditPair.publicPath))
    writeFileSync(`${aliasPub}.keyid`, 'cnr-audit-as-receipt\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = aliasPub
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const sidecar = `${aliasPub}.keyid`

    resetFsMock()
    fsMock.failPath = sidecar
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, sidecar)).toBe(true)
    expect(view.verify).toMatch(/keyId sidecar/)
    expect(view.verify).toMatch(/EBUSY/)
    expect(view.verify).not.toMatch(/audit-as-receipt\.pub\.pem\.keyid cannot be read or is not an Ed25519 public key/)
    const sidecarClause = view.verify.split(';').find((part) => namesPath(part, sidecar) || part.includes('keyid'))
    expect(sidecarClause ?? view.verify).not.toMatch(/Ed25519 public key/)
  })

  it('a readable file that is not an Ed25519 public key is named as that, not as unreadable', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-not-ed-'))
    const junk = join(dir, 'not-ed25519.pub.pem')
    writeFileSync(junk, '-----BEGIN PUBLIC KEY-----\nnot-a-key\n-----END PUBLIC KEY-----\n')
    writeFileSync(`${junk}.keyid`, 'cnr-junk\n')
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = junk
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, junk)).toBe(true)
    expect(view.verify).toMatch(/is not an Ed25519 public key/)
    expect(view.verify).not.toMatch(/cannot be read/)
  })

  it('the unreadable-file message ends the reason list with a full stop before the way-out sentence', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-stop-named-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = auditPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.verify).toMatch(/cannot be read \(EBUSY\)\.\s+Make the file readable/)
    expect(view.verify).toMatch(/keeping every key that older receipts still need\./)
  })

  it('the leftover unreadable-file message ends the reason list with a full stop before the way-out sentence', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-stop-left-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const aliasPub = join(dir, 'audit-as-receipt.pub.pem')
    writeFileSync(aliasPub, readFileSync(auditPair.publicPath))
    writeFileSync(`${aliasPub}.keyid`, 'cnr-audit-as-receipt\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = aliasPub
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = `${aliasPub}.keyid`
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.verify).toMatch(/cannot be read \(EBUSY\)\.\s+Make the file readable/)
    expect(view.verify).toMatch(/keeping every key that older receipts still need\./)
  })

  it('when the audit public key cannot be read, the panel shows no current receipt key and names that audit file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-role-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const aliasPub = join(dir, 'audit-as-receipt.pub.pem')
    writeFileSync(aliasPub, readFileSync(auditPair.publicPath))
    writeFileSync(`${aliasPub}.keyid`, 'cnr-audit-as-receipt\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = aliasPub
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const aliasPem = readFileSync(aliasPub, 'utf8')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.publicKey).toBeNull()
    expect(view.publicKeyCaption).toMatch(/role could not be checked/)
    expect(namesPath(view.publicKeyCaption, auditPair.publicPath)).toBe(true)
    expect(view.publicKeyCaption).not.toBe('Current receipt key')
    expect(view.verify).not.toMatch(/^npx conarium-verify/)

    const signing = loadSigningKeyFrom(auditPair.privatePath, { keyId: 'cnr-audit' })
    const receipt = buildReceipt(sampleInput(), nextChainState(null), signing)
    const html = renderReceiptHtml(
      receiptToView(receipt, {
        publicKey: view.publicKey,
        publicKeyCaption: view.publicKeyCaption,
        verify: view.verify,
      }),
    )
    expect(html).not.toContain(aliasPem.trim().split('\n')[1] ?? aliasPem.trim())
    expect(html).not.toContain('BEGIN PUBLIC KEY')
    expect(html).toMatch(/role could not be checked/)
    expect(namesPath(html, auditPair.publicPath)).toBe(true)
    expect(html).not.toMatch(/npx conarium-verify/)
    expect(html).not.toContain('id="pubkey"')
  })

  it('an unreadable audit keyId sidecar alone does not hide a distinct current receipt key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-keyid-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const receiptPem = readFileSync(receiptPair.publicPath, 'utf8')

    resetFsMock()
    fsMock.failPath = `${auditPair.publicPath}.keyid`
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.publicKey?.trim()).toBe(receiptPem.trim())
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(view.publicKeyCaption).not.toMatch(/role could not be checked/)
  })

  it('a keyId clash is named first, then each file that is not ready', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-clash-miss-'))
    const first = writeKeyPairFiles(join(dir, 'receipt-a'), 'cnr-same')
    const second = writeKeyPairFiles(join(dir, 'receipt-b'), 'cnr-same')
    const missing = join(dir, 'missing-receipt.pub.pem')
    writeFileSync(`${missing}.keyid`, 'cnr-missing\n')
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = `${first.publicPath},${second.publicPath},${missing}`
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(view.verify).toMatch(/share keyId "cnr-same"/)
    expect(namesPath(view.verify, missing)).toBe(true)
    const clashAt = view.verify.search(/share keyId "cnr-same"/)
    const missingAt = Math.max(view.verify.indexOf(missing), view.verify.indexOf(printedPath(missing)))
    expect(clashAt).toBeGreaterThanOrEqual(0)
    expect(missingAt).toBeGreaterThan(clashAt)
    expect(view.verify).not.toMatch(
      /^The verify command is not printed until these key files are ready:/,
    )
  })

  it('a blocked role check still names the receipt key files that are not ready', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-role-receipt-miss-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    unlinkSync(`${receiptPair.publicPath}.keyid`)
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const receiptPem = readFileSync(receiptPair.publicPath, 'utf8')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.publicPath)).toBe(true)
    expect(view.verify).toMatch(/cannot be read \(EBUSY\)/)
    expect(namesPath(view.verify, `${receiptPair.publicPath}.keyid`)).toBe(true)
    expect(view.verify).toMatch(/is missing or empty/)
    expect(view.publicKey).toBeNull()
    expect(view.publicKey ?? '').not.toContain('BEGIN PUBLIC KEY')
    expect(receiptPem).toContain('BEGIN PUBLIC KEY')
  })

  it('an audit keyId clash is named when a missing PEM sits before two different keys', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-clash-miss-first-'))
    const first = writeKeyPairFiles(join(dir, 'audit-a'), 'cnr-same')
    const second = writeKeyPairFiles(join(dir, 'audit-b'), 'cnr-same')
    const missing = join(dir, 'missing-audit.pub.pem')
    writeFileSync(`${missing}.keyid`, 'cnr-same\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${missing},${first.publicPath},${second.publicPath}`
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(view.verify).toMatch(/share keyId "cnr-same"/)
    expect(namesPath(view.verify, missing)).toBe(true)
    const clashAt = view.verify.search(/share keyId "cnr-same"/)
    const missingAt = Math.max(view.verify.indexOf(missing), view.verify.indexOf(printedPath(missing)))
    expect(clashAt).toBeGreaterThanOrEqual(0)
    expect(missingAt).toBeGreaterThan(clashAt)
  })

  it('an audit keyId clash is named when a missing PEM sits between two different keys', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-clash-miss-mid-'))
    const first = writeKeyPairFiles(join(dir, 'audit-a'), 'cnr-same')
    const second = writeKeyPairFiles(join(dir, 'audit-b'), 'cnr-same')
    const missing = join(dir, 'missing-audit.pub.pem')
    writeFileSync(`${missing}.keyid`, 'cnr-same\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${first.publicPath},${missing},${second.publicPath}`
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(view.verify).toMatch(/share keyId "cnr-same"/)
    expect(namesPath(view.verify, missing)).toBe(true)
    const clashAt = view.verify.search(/share keyId "cnr-same"/)
    const missingAt = Math.max(view.verify.indexOf(missing), view.verify.indexOf(printedPath(missing)))
    expect(clashAt).toBeGreaterThanOrEqual(0)
    expect(missingAt).toBeGreaterThan(clashAt)
  })

  it('a reading that fails with ENOENT after a successful existence check is reported as missing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-enoent-'))
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = receiptPair.publicPath
    fsMock.failsLeft = 1
    fsMock.failCode = 'ENOENT'

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(readsOf(receiptPair.publicPath)).toBe(1)
    expect(existsOf(receiptPair.publicPath)).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, receiptPair.publicPath)).toBe(true)
    expect(view.verify).toMatch(/is missing/)
    expect(view.verify).not.toMatch(/cannot be read \(ENOENT\)/)
    expect(view.verify).not.toMatch(
      new RegExp(`${printedPath(receiptPair.publicPath).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} is not an Ed25519 public key`),
    )
  })

  it('a reading that fails with ENOTDIR after a successful existence check is reported as missing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-enotdir-'))
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = receiptPair.publicPath
    fsMock.failsLeft = 1
    fsMock.failCode = 'ENOTDIR'

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(readsOf(receiptPair.publicPath)).toBe(1)
    expect(existsOf(receiptPair.publicPath)).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, receiptPair.publicPath)).toBe(true)
    expect(view.verify).toMatch(/is missing/)
    expect(view.verify).not.toMatch(/cannot be read \(ENOTDIR\)/)
    expect(view.verify).not.toMatch(
      new RegExp(`${printedPath(receiptPair.publicPath).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} is not an Ed25519 public key`),
    )
  })

  it('an unreadable audit .pub.pem does not hide a distinct receipt key when the audit SPKI came from the private key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-pub-busy-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const receiptPem = readFileSync(receiptPair.publicPath, 'utf8')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.publicKey?.trim()).toBe(receiptPem.trim())
    expect(view.publicKeyCaption).not.toMatch(/role could not be checked/)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.publicPath)).toBe(true)
    expect(view.verify).toMatch(/cannot be read \(EBUSY\)/)
  })

  it('an unreadable second audit trust-list entry still blocks the role check when the audit .pub.pem is also unreadable', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-pub-and-trust-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const priorPair = writeKeyPairFiles(join(dir, 'audit-prior'), 'cnr-audit-prior')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = priorPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1
    fsMock.extraFails = [{ path: priorPair.publicPath, failsLeft: 1, code: 'EBUSY' }]

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(2)
    expect(view.publicKey).toBeNull()
    expect(view.publicKeyCaption).toMatch(/role could not be checked/)
    expect(namesPath(view.publicKeyCaption, priorPair.publicPath)).toBe(true)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
  })

  it('an audit .pub.pem that holds another key names the mismatch and prints no command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-mismatch-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const otherPair = writeKeyPairFiles(join(dir, 'audit-other'), 'cnr-audit-other')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    writeFileSync(auditPair.publicPath, readFileSync(otherPair.publicPath))
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.publicPath)).toBe(true)
    expect(view.verify).toMatch(/does not match the signing key/)
  })

  it('when the audit signing file vanishes on reading with ENOENT, the panel shows no receipt key and names that file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-sign-enoent-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const olderPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = olderPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = olderPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.privatePath
    fsMock.failsLeft = 1
    fsMock.failCode = 'ENOENT'

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(existsOf(auditPair.privatePath)).toBe(1)
    expect(view.publicKey).toBeNull()
    expect(view.publicKeyCaption).toMatch(/role could not be checked/)
    expect(namesPath(view.publicKeyCaption, auditPair.privatePath)).toBe(true)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
  })

  it('when the audit signing file vanishes on reading with ENOTDIR, the panel shows no receipt key and names that file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-sign-enotdir-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const olderPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = olderPair.publicPath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = olderPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.privatePath
    fsMock.failsLeft = 1
    fsMock.failCode = 'ENOTDIR'

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(existsOf(auditPair.privatePath)).toBe(1)
    expect(view.publicKey).toBeNull()
    expect(view.publicKeyCaption).toMatch(/role could not be checked/)
    expect(namesPath(view.publicKeyCaption, auditPair.privatePath)).toBe(true)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
  })

  it('a permanently missing audit trust-list entry hides the receipt key, names the entry, and says to restore it or remove it from the trust list', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-trust-missing-'))
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    const missing = join(dir, 'missing-audit.pub.pem')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = missing
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.publicKey).toBeNull()
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, missing)).toBe(true)
    expect(view.verify).toMatch(/[Rr]estore/)
    expect(view.verify).toMatch(/trust list/)
  })

  it('an unreadable audit signing file still names a trust-list keyId clash, a missing PEM, and a missing keyId', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-sign-busy-clash-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const first = writeKeyPairFiles(join(dir, 'audit-a'), 'cnr-same')
    const second = writeKeyPairFiles(join(dir, 'audit-b'), 'cnr-same')
    const missing = join(dir, 'missing-audit.pub.pem')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${first.publicPath},${second.publicPath},${missing}`
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.privatePath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.privatePath)).toBe(true)
    expect(view.verify).toMatch(/share keyId "cnr-same"/)
    expect(namesPath(view.verify, missing)).toBe(true)
    expect(namesPath(view.verify, `${missing}.keyid`)).toBe(true)
    const clashAt = view.verify.search(/share keyId "cnr-same"/)
    const missingAt = Math.max(view.verify.indexOf(missing), view.verify.indexOf(printedPath(missing)))
    expect(clashAt).toBeGreaterThanOrEqual(0)
    expect(missingAt).toBeGreaterThan(clashAt)
  })

  it('the same audit .pub.pem named in two letter cases gives the same panel and caption as one spelling when that file is unreadable', (ctx) => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-pub-case-'))
    ctx.skip(
      !fileSystemIgnoresCase(dir),
      'this file system tells letter case apart, so two spellings are two files',
    )
    const auditPair = writeKeyPairFiles(join(dir, 'AuditKey'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    const otherCase = swapAsciiCase(auditPair.publicPath)
    expect(otherCase).not.toBe(auditPair.publicPath)
    expect(physicalId(otherCase)).toBe(physicalId(auditPair.publicPath))
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')
    const receiptPem = readFileSync(receiptPair.publicPath, 'utf8')

    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1
    const oneSpelling = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)

    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = otherCase
    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1
    const twoSpellings = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)

    expect(oneSpelling.publicKey?.trim()).toBe(receiptPem.trim())
    expect(twoSpellings.publicKey).toBe(oneSpelling.publicKey)
    expect(twoSpellings.publicKeyCaption).toBe(oneSpelling.publicKeyCaption)
    expect(oneSpelling.publicKeyCaption).not.toMatch(/role could not be checked/)
    expect(twoSpellings.verify).not.toMatch(/^npx conarium-verify/)
  })

  it('a public PEM at the audit signing path blocks the role check and says the signing file holds no private key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-sign-public-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    writeFileSync(auditPair.privatePath, readFileSync(auditPair.publicPath))
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = receiptPair.publicPath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    fsMock.failPath = auditPair.publicPath
    fsMock.failsLeft = 1

    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(view.publicKey).toBeNull()
    expect(view.publicKeyCaption).toMatch(/role could not be checked/)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(view.verify).toMatch(/holds no private key/)
    expect(namesPath(view.verify, auditPair.privatePath)).toBe(true)
  })

  it('two audit trust-list files with the same public key and no keyId both have their missing sidecars named', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-audit-repeat-keyid-'))
    const first = writeKeyPairFiles(join(dir, 'audit-a'), 'cnr-audit-a')
    const secondPub = join(dir, 'audit-b.pub.pem')
    writeFileSync(secondPub, readFileSync(first.publicPath))
    unlinkSync(`${first.publicPath}.keyid`)
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${first.publicPath},${secondPub}`
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, `${first.publicPath}.keyid`)).toBe(true)
    expect(namesPath(view.verify, `${secondPub}.keyid`)).toBe(true)
  })

  it('two receipt trust-list files with the same public key and no keyId both have their missing sidecars named', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-once-receipt-repeat-keyid-'))
    const first = writeKeyPairFiles(join(dir, 'receipt-a'), 'cnr-receipt-a')
    const secondPub = join(dir, 'receipt-b.pub.pem')
    writeFileSync(secondPub, readFileSync(first.publicPath))
    unlinkSync(`${first.publicPath}.keyid`)
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = `${first.publicPath},${secondPub}`
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    resetFsMock()
    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, `${first.publicPath}.keyid`)).toBe(true)
    expect(namesPath(view.verify, `${secondPub}.keyid`)).toBe(true)
  })
})
