/**
 * Round 12: a sidecar that two signers bind gets no write advice, and every
 * failed reading stays in the message.
 */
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
  okReads: [] as string[],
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
    const text = actual.readFileSync(path, options as never)
    fsMock.okReads.push(key)
    return text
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
  fsMock.okReads = []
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

function samePhysicalFile(target: string, linkPath: string): boolean {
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

function sidecarWriteAdvice(message: string, sidecarA: string, sidecarB: string): boolean {
  if (/\bwrite\s+\S+/.test(message)) return true
  return fileBlocks(message).some(
    (block) => namesPath(block.path, sidecarA) || namesPath(block.path, sidecarB),
  )
}

function namesBothRoles(message: string): boolean {
  return /\baudit\b/.test(message) && /\breceipt\b/.test(message)
}

function namesSharedSidecar(message: string, sidecarA: string, sidecarB: string): boolean {
  return namesPath(message, sidecarA) || namesPath(message, sidecarB)
}

describe('round 12 shared sidecar advice and kept read errors', () => {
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

  const sidecarHoldings: Array<{ name: string; value: string | null }> = [
    { name: 'idA', value: 'cnr-audit' },
    { name: 'idB', value: 'cnr-receipt' },
    { name: 'another value', value: 'cnr-neither' },
    { name: 'nothing', value: null },
  ]

  for (const holding of sidecarHoldings) {
    it(`two signers that bind one physical sidecar holding ${holding.name} name both roles and propose no write`, (ctx) => {
      const dir = mkdtempSync(join(tmpdir(), `cnr-rk-r12-shared-sidecar-${holding.name.replace(/\s+/g, '-')}-`))
      const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
      const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
      writeSidecar(auditPair.publicPath, holding.value ?? 'cnr-audit')
      const linked = samePhysicalFile(sidecarPath(auditPair.publicPath), sidecarPath(receiptPair.publicPath))
      ctx.skip(!linked, 'this file system cannot make two sidecar paths reach one physical file')
      if (holding.value == null) {
        writeFileSync(sidecarPath(auditPair.publicPath), '')
      } else {
        writeSidecar(auditPair.publicPath, holding.value)
      }
      process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
      process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
      const sink = join(dir, 'receipts.jsonl')
      writeFileSync(sink, '')

      const view = oneConsoleResponse(sink)
      expect(view.verify).not.toMatch(/^npx conarium-verify/)
      expect(namesSharedSidecar(view.verify, sidecarPath(auditPair.publicPath), sidecarPath(receiptPair.publicPath))).toBe(
        true,
      )
      expect(namesBothRoles(view.verify)).toBe(true)
      expect(sidecarWriteAdvice(view.verify, sidecarPath(auditPair.publicPath), sidecarPath(receiptPair.publicPath))).toBe(
        false,
      )

      const auditPem = readFileSync(auditPair.publicPath, 'utf8')
      const receiptPem = readFileSync(receiptPair.publicPath, 'utf8')
      const receiptFirst = [
        signingRecord(receiptPair.publicPath, receiptPem, 'cnr-receipt', 'receipt'),
        signingRecord(auditPair.publicPath, auditPem, 'cnr-audit', 'audit'),
      ]
      const first = consoleReceipts.readinessMessageForNamedKeyFiles(receiptFirst)
      const second = consoleReceipts.readinessMessageForNamedKeyFiles([...receiptFirst].reverse())
      expect(first).toBe(second)
      expect(first).toBeTruthy()
      expect(
        namesSharedSidecar(first ?? '', sidecarPath(auditPair.publicPath), sidecarPath(receiptPair.publicPath)),
      ).toBe(true)
      expect(namesBothRoles(first ?? '')).toBe(true)
      expect(
        sidecarWriteAdvice(first ?? '', sidecarPath(auditPair.publicPath), sidecarPath(receiptPair.publicPath)),
      ).toBe(false)
    })
  }

  it('EBUSY on the audit public path stays named when a hard-linked receipt trust path reads and the receipt sidecar is older', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r12-hardlink-ebusy-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    const auditLink = join(dir, 'audit-via-receipt.pub.pem')
    try {
      unlinkSync(auditLink)
    } catch {
      // The link path may not exist yet.
    }
    linkSync(auditPair.publicPath, auditLink)
    expect(physicalId(auditPair.publicPath)).toBe(physicalId(auditLink))
    writeSidecar(auditLink, 'cnr-audit')
    writeSidecar(receiptPair.publicPath, 'cnr-receipt-old')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = auditLink
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, '')

    failReads([auditPair.publicPath])
    const view = oneConsoleResponse(sink)
    expect(fsMock.fired).toBe(1)
    expect(fsMock.okReads).toContain(resolve(auditLink))
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, auditPair.publicPath)).toBe(true)
    expect(view.verify).toMatch(/EBUSY/)
    expect(namesPath(view.verify, sidecarPath(receiptPair.publicPath))).toBe(true)
    expect(view.verify).toMatch(/cnr-receipt-old/)
  })
})
