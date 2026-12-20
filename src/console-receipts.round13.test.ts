/**
 * Round 13: a second path to a signer's public PEM gets that signer's keyId.
 */
import { linkSync, mkdtempSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { writeKeyPairFiles } from './keys.js'
import * as consoleReceipts from './console-receipts.js'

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

function sidecarPath(pemPath: string): string {
  return `${pemPath}.keyid`
}

function writeSidecar(pemPath: string, keyId: string): void {
  writeFileSync(sidecarPath(pemPath), `${keyId}\n`)
}

function physicalId(path: string): string {
  const st = statSync(path)
  return `ino:${st.dev}:${st.ino}`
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

function oneConsoleResponse(sink: string): {
  publicKey: string | null
  publicKeyCaption: string
  verify: string
} {
  return consoleReceipts.consoleReceiptView(sink)
}

type SecondPathSetup = {
  dir: string
  sink: string
  auditPair: ReturnType<typeof writeKeyPairFiles>
  receiptPair: ReturnType<typeof writeKeyPairFiles>
  priorPub: string
}

function setupSecondPathToReceiptPem(): SecondPathSetup {
  const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-r13-second-path-'))
  const auditPair = writeKeyPairFiles(join(dir, 'a'), 'idA')
  const receiptPair = writeKeyPairFiles(join(dir, 'r'), 'idR')
  const priorPub = join(dir, 'prior.pub.pem')
  linkSync(receiptPair.publicPath, priorPub)
  expect(physicalId(receiptPair.publicPath)).toBe(physicalId(priorPub))
  writeFileSync(sidecarPath(priorPub), 'idR\n')
  expect(physicalId(sidecarPath(receiptPair.publicPath))).not.toBe(physicalId(sidecarPath(priorPub)))
  process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
  process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
  process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = priorPub
  const sink = join(dir, 'receipts.jsonl')
  writeFileSync(sink, '')
  return { dir, sink, auditPair, receiptPair, priorPub }
}

function sidecarSuggestionForm(message: string, sidecar: string, held: string | null, writeId: string): void {
  expect(namesPath(message, sidecar)).toBe(true)
  expect(message).toContain(writeId)
  if (held) {
    expect(message).toContain(`names ${held}; write ${writeId}`)
  } else {
    expect(message).toMatch(/missing or empty/)
  }
  const blocks = fileBlocks(message)
  expect(blocks.some((block) => namesPath(block.path, sidecar) && block.content === writeId)).toBe(true)
}

describe('round 13 second path to a signer public PEM', () => {
  beforeEach(() => {
    for (const k of ENV_KEYS) {
      prevEnv[k] = process.env[k]
      delete process.env[k]
    }
  })

  afterEach(() => {
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })

  it('a second hard-linked path whose sidecar holds idR prints the verify command', () => {
    const setup = setupSecondPathToReceiptPem()
    writeSidecar(setup.priorPub, 'idR')
    const view = oneConsoleResponse(setup.sink)
    expect(view.verify).toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, setup.receiptPair.publicPath)).toBe(true)
    expect(namesPath(view.verify, setup.auditPair.publicPath)).toBe(true)
    expect(view.verify).toContain('--pubkey')
    expect(view.verify).toContain('--legacy-pubkey')
    expect(namesPath(view.verify, setup.priorPub)).toBe(false)
  })

  it('a second hard-linked path whose sidecar holds an older keyId prints no command and suggests idR in the same form as the signer sidecar', () => {
    const ownDir = mkdtempSync(join(tmpdir(), 'cnr-rk-r13-own-sidecar-older-'))
    const ownAudit = writeKeyPairFiles(join(ownDir, 'a'), 'idA')
    const ownReceipt = writeKeyPairFiles(join(ownDir, 'r'), 'idR')
    writeSidecar(ownReceipt.publicPath, 'older')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = ownAudit.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = ownReceipt.privatePath
    const ownSink = join(ownDir, 'receipts.jsonl')
    writeFileSync(ownSink, '')
    const ownView = oneConsoleResponse(ownSink)
    expect(ownView.verify).not.toMatch(/^npx conarium-verify/)
    sidecarSuggestionForm(ownView.verify, sidecarPath(ownReceipt.publicPath), 'older', 'idR')

    for (const k of ENV_KEYS) delete process.env[k]
    const setup = setupSecondPathToReceiptPem()
    writeSidecar(setup.priorPub, 'older')
    const view = oneConsoleResponse(setup.sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, sidecarPath(setup.priorPub))).toBe(true)
    expect(view.verify).toContain('idR')
    sidecarSuggestionForm(view.verify, sidecarPath(setup.priorPub), 'older', 'idR')
    expect(view.verify.includes('names older; write idR')).toBe(
      ownView.verify.includes('names older; write idR'),
    )
  })

  it('a second hard-linked path whose sidecar is empty prints no command and suggests writing idR into that sidecar', () => {
    const ownDir = mkdtempSync(join(tmpdir(), 'cnr-rk-r13-own-sidecar-empty-'))
    const ownAudit = writeKeyPairFiles(join(ownDir, 'a'), 'idA')
    const ownReceipt = writeKeyPairFiles(join(ownDir, 'r'), 'idR')
    writeFileSync(sidecarPath(ownReceipt.publicPath), '')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = ownAudit.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = ownReceipt.privatePath
    const ownSink = join(ownDir, 'receipts.jsonl')
    writeFileSync(ownSink, '')
    const ownView = oneConsoleResponse(ownSink)
    expect(ownView.verify).not.toMatch(/^npx conarium-verify/)
    sidecarSuggestionForm(ownView.verify, sidecarPath(ownReceipt.publicPath), null, 'idR')

    for (const k of ENV_KEYS) delete process.env[k]
    const setup = setupSecondPathToReceiptPem()
    writeFileSync(sidecarPath(setup.priorPub), '')
    const view = oneConsoleResponse(setup.sink)
    expect(view.verify).not.toMatch(/^npx conarium-verify/)
    expect(namesPath(view.verify, sidecarPath(setup.priorPub))).toBe(true)
    sidecarSuggestionForm(view.verify, sidecarPath(setup.priorPub), null, 'idR')
    expect(fileBlocks(view.verify).some((block) => namesPath(block.path, sidecarPath(setup.priorPub)))).toBe(
      fileBlocks(ownView.verify).some((block) => namesPath(block.path, sidecarPath(ownReceipt.publicPath))),
    )
  })
})
