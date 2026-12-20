/**
 * Round 11: every expected key of one physical file is kept, every file
 * that was read is checked, and no older key is dropped from the priors.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto'
import {
  linkSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { writeKeyPairFiles } from './keys.js'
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

function sidecarPath(pemPath: string): string {
  return `${pemPath}.keyid`
}

function writeSidecar(pemPath: string, keyId: string): void {
  writeFileSync(sidecarPath(pemPath), `${keyId}\n`)
}

function physicalId(path: string): string {
  try {
    const st = statSync(path)
    if (st.ino) return `ino:${st.dev}:${st.ino}`
  } catch {
    // Missing files keep the resolved path as their identity.
  }
  try {
    return `path:${realpathSync.native(path)}`
  } catch {
    return `path:${resolve(path)}`
  }
}

function fileBlocks(message: string): Array<{ path: string; content: string }> {
  const blocks: Array<{ path: string; content: string }> = []
  const re = /^FILE (.+)\n([\s\S]*?)\nEND FILE$/gm
  let match: RegExpExecArray | null
  while ((match = re.exec(message))) {
    blocks.push({ path: match[1] ?? '', content: (match[2] ?? '').trim() })
  }
  return blocks
}

function conflictingFileContents(message: string): string[] {
  const byId = new Map<string, Set<string>>()
  for (const block of fileBlocks(message)) {
    const id = physicalId(block.path)
    const seen = byId.get(id) ?? new Set<string>()
    seen.add(block.content)
    byId.set(id, seen)
  }
  return [...byId.entries()].filter(([, contents]) => contents.size > 1).map(([id]) => id)
}

function writeBarePrivate(path: string, pem: string, keyId: string): void {
  writeFileSync(path, pem)
  writeFileSync(`${path}.keyid`, `${keyId}\n`)
}

function exportPrivatePem(): string {
  const pair = generateKeyPairSync('ed25519')
  return pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
}

function exportPublicPem(privatePem: string): string {
  return createPublicKey(createPrivateKey(privatePem)).export({ type: 'spki', format: 'pem' }).toString()
}

function samePhysicalSidecar(target: string, linkPath: string): boolean {
  try {
    unlinkSync(linkPath)
  } catch {
    // The link path may not exist yet.
  }
  try {
    symlinkSync(target, linkPath, 'file')
    return physicalId(target) === physicalId(linkPath)
  } catch {
    try {
      linkSync(target, linkPath)
      return physicalId(target) === physicalId(linkPath)
    } catch {
      return false
    }
  }
}

type NamedKey = {
  path: string | null
  commandPath: string
  pem: string
  keyId: string | null
  missingPubFile: boolean
  mismatchPubFile: boolean
  holdsPrivate: boolean
  expectedKeyId: string | null
  pubFileExists: boolean
  signingRole?: 'audit' | 'receipt' | null
}

function signingRecord(
  commandPath: string,
  pem: string,
  keyId: string,
  role: 'audit' | 'receipt',
): NamedKey {
  return {
    path: commandPath,
    commandPath,
    pem,
    keyId,
    missingPubFile: false,
    mismatchPubFile: false,
    holdsPrivate: true,
    expectedKeyId: keyId,
    pubFileExists: true,
    signingRole: role,
  }
}

describe('round 11 receipt key file identity and priors', () => {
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

  it('two signing keys that expect one public file give the same answer in both merge orders and propose no conflicting content', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r11-shared-pub-'))
    const auditPrivPem = exportPrivatePem()
    const receiptPrivPem = exportPrivatePem()
    const auditPubPem = exportPublicPem(auditPrivPem)
    const receiptPubPem = exportPublicPem(receiptPrivPem)
    const auditPriv = join(dir, 'a')
    const receiptPriv = join(dir, 'a.pem')
    const sharedPub = join(dir, 'a.pub.pem')
    writeBarePrivate(auditPriv, auditPrivPem, 'cnr-audit')
    writeBarePrivate(receiptPriv, receiptPrivPem, 'cnr-receipt')
    writeFileSync(sharedPub, auditPubPem)
    writeSidecar(sharedPub, 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPriv
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPriv
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, sharedPub)).toBe(true)
    expect(view.verify).toMatch(/audit/)
    expect(view.verify).toMatch(/receipt/)
    expect(conflictingFileContents(view.verify)).toEqual([])
    expect(view.verify).not.toMatch(/^FILE /m)

    const receiptFirst = [
      signingRecord(sharedPub, receiptPubPem, 'cnr-receipt', 'receipt'),
      signingRecord(sharedPub, auditPubPem, 'cnr-audit', 'audit'),
    ]
    const auditFirst = [...receiptFirst].reverse()
    const first = consoleReceipts.readinessMessageForNamedKeyFiles(receiptFirst)
    const second = consoleReceipts.readinessMessageForNamedKeyFiles(auditFirst)
    expect(first).toBe(second)
    expect(first).toBeTruthy()
    expect(namesPath(first ?? '', sharedPub)).toBe(true)
    expect(first).toMatch(/audit/)
    expect(first).toMatch(/receipt/)
    expect(conflictingFileContents(first ?? '')).toEqual([])
    expect(first).not.toMatch(/^FILE /m)
  })

  it('two signing keys that expect one public file whose sidecar matches neither keyId still propose no conflicting content', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r11-shared-neither-'))
    const auditPrivPem = exportPrivatePem()
    const receiptPrivPem = exportPrivatePem()
    const auditPubPem = exportPublicPem(auditPrivPem)
    const receiptPubPem = exportPublicPem(receiptPrivPem)
    const auditPriv = join(dir, 'a')
    const receiptPriv = join(dir, 'a.pem')
    const sharedPub = join(dir, 'a.pub.pem')
    writeBarePrivate(auditPriv, auditPrivPem, 'cnr-audit')
    writeBarePrivate(receiptPriv, receiptPrivPem, 'cnr-receipt')
    writeFileSync(sharedPub, auditPubPem)
    writeSidecar(sharedPub, 'cnr-neither')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPriv
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPriv
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, sharedPub)).toBe(true)
    expect(view.verify).toMatch(/audit/)
    expect(view.verify).toMatch(/receipt/)
    expect(conflictingFileContents(view.verify)).toEqual([])
    expect(view.verify).not.toMatch(/^FILE /m)

    const receiptFirst = [
      signingRecord(sharedPub, receiptPubPem, 'cnr-receipt', 'receipt'),
      signingRecord(sharedPub, auditPubPem, 'cnr-audit', 'audit'),
    ]
    const first = consoleReceipts.readinessMessageForNamedKeyFiles(receiptFirst)
    const second = consoleReceipts.readinessMessageForNamedKeyFiles([...receiptFirst].reverse())
    expect(first).toBe(second)
    expect(first).toBeTruthy()
    expect(namesPath(first ?? '', sharedPub)).toBe(true)
    expect(first).toMatch(/audit/)
    expect(first).toMatch(/receipt/)
    expect(conflictingFileContents(first ?? '')).toEqual([])
    expect(first).not.toMatch(/^FILE /m)
  })

  it('two public files whose sidecars are one physical file never get two contents for that sidecar', (ctx) => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r11-shared-sidecar-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    writeSidecar(auditPair.publicPath, 'cnr-neither')
    const linked = samePhysicalSidecar(sidecarPath(auditPair.publicPath), sidecarPath(receiptPair.publicPath))
    ctx.skip(!linked, 'this file system cannot make two sidecar paths reach one physical file')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(conflictingFileContents(view.verify)).toEqual([])
    const sidecarBlocks = fileBlocks(view.verify).filter(
      (block) =>
        namesPath(block.path, sidecarPath(auditPair.publicPath)) ||
        namesPath(block.path, sidecarPath(receiptPair.publicPath)),
    )
    const sidecarContents = new Set(sidecarBlocks.map((block) => block.content))
    expect(sidecarContents.size).toBeLessThanOrEqual(1)

    const auditPem = readFileSync(auditPair.publicPath, 'utf8')
    const receiptPem = readFileSync(receiptPair.publicPath, 'utf8')
    const receiptFirst = [
      signingRecord(receiptPair.publicPath, receiptPem, 'cnr-receipt', 'receipt'),
      signingRecord(auditPair.publicPath, auditPem, 'cnr-audit', 'audit'),
    ]
    const first = consoleReceipts.readinessMessageForNamedKeyFiles(receiptFirst)
    const second = consoleReceipts.readinessMessageForNamedKeyFiles([...receiptFirst].reverse())
    expect(first).toBe(second)
    expect(conflictingFileContents(first ?? '')).toEqual([])
  })

  it('a missing audit private key still names an invalid expected public PEM and its empty sidecar', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r11-unread-checked-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    unlinkSync(auditPair.privatePath)
    writeFileSync(auditPair.publicPath, 'this is not a PEM\n')
    writeFileSync(sidecarPath(auditPair.publicPath), '')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    const view = oneConsoleResponse(sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.privatePath)).toBe(true)
    expect(namesPath(view.verify, auditPair.publicPath)).toBe(true)
    expect(namesPath(view.verify, sidecarPath(auditPair.publicPath))).toBe(true)
    const privClause =
      view.verify.split(';').find((part) => namesPath(part, auditPair.privatePath) && !namesPath(part, auditPair.publicPath)) ??
      view.verify
    expect(privClause).toMatch(/missing|Ed25519 private key|could not be read/)
    const pubClause =
      view.verify.split(';').find((part) => namesPath(part, auditPair.publicPath) && !namesPath(part, sidecarPath(auditPair.publicPath))) ??
      ''
    expect(pubClause).toMatch(/not an Ed25519 public key/)
    const sidClause = view.verify.split(';').find((part) => namesPath(part, sidecarPath(auditPair.publicPath))) ?? ''
    expect(sidClause).toMatch(/missing or empty/)
  })

  it('EBUSY on the audit signing file with two older keys keeps both older keys in priors', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r11-priors-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const olderA = writeKeyPairFiles(join(dir, 'audit-old-a'), 'cnr-audit-old-a')
    const olderB = writeKeyPairFiles(join(dir, 'audit-old-b'), 'cnr-audit-old-b')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${olderA.publicPath},${olderB.publicPath}`
    const firstPem = readFileSync(olderA.publicPath, 'utf8')
    const secondPem = readFileSync(olderB.publicPath, 'utf8')

    failReads([auditPair.privatePath])
    const selected = consoleReceipts.selectConsoleReceiptKeys()
    expect(fsMock.fired).toBe(1)
    expect(selected.current).toBeNull()
    expect(selected.priors).toHaveLength(2)
    expect(selected.priors[0]?.pem.trim()).toBe(firstPem.trim())
    expect(selected.priors[1]?.pem.trim()).toBe(secondPem.trim())
  })
})
