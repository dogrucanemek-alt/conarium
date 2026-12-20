import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { dirname, join } from 'path'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { loadSigningKey, writeKeyPairFiles } from './keys.js'
import { buildReceipt, hashArgs, nextChainState, type ReceiptInput } from './receipt.js'
import { buildCoverageDeclaration } from './coverage.js'

const HERE = dirname(fileURLToPath(import.meta.url))
const COVERAGE = join(HERE, '..', 'bin', 'conarium-coverage.mjs')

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

let saved: Record<string, string | undefined> = {}

beforeEach(() => {
  saved = {}
  for (const name of ENV_KEYS) {
    saved[name] = process.env[name]
    delete process.env[name]
  }
})

afterEach(() => {
  for (const name of ENV_KEYS) {
    if (saved[name] === undefined) delete process.env[name]
    else process.env[name] = saved[name]
  }
})

function input(id: string): ReceiptInput {
  return {
    id,
    ts: '2026-12-19T00:00:00.000Z',
    period: { start: '2026-12-19T00:00:00.000Z', end: '2026-12-19T00:00:01.000Z' },
    actor: { id: 'conarium_test' },
    model: { provider: 'anthropic', name: 'claude-haiku-4-5', version: '20251001' },
    client: { name: 'cursor', version: '2.x' },
    request: { tool: 'query', target: 'demo-db', argsHash: hashArgs({ sql: 'select 1' }) },
    dataRefs: [{ source: 'zion', object: 'v_monthly', fieldsRequested: ['month'] }],
    policy: { id: 'conarium.config.c2', version: '3', decision: 'allow', rulesApplied: ['allowlist.table'] },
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

function runCoverage(args: string[]) {
  const res = spawnSync(process.execPath, [COVERAGE, ...args], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return { code: res.status ?? 1, out: `${res.stdout ?? ''}\n${res.stderr ?? ''}` }
}

/** A key pair written the way conarium-init writes the audit pair, loaded as a signing key. */
function signingPair(dir: string, name: string) {
  const pair = writeKeyPairFiles(join(dir, `${name}-ed25519`), `cnr-${name}`)
  process.env.CONARIUM_AUDIT_SIGNING_KEY = pair.privatePath
  return { pair, key: loadSigningKey()! }
}

describe('conarium-coverage without --receipt-pubkey checks receipts against --pubkey', () => {
  it('a declaration and receipts signed with one key verify with only --pubkey and --receipts', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-cov-older-'))
    const { pair, key } = signingPair(dir, 'audit')
    const first = buildReceipt(input('01OLDERCOV0000000000000001'), nextChainState(null), key)
    const second = buildReceipt(input('01OLDERCOV0000000000000002'), nextChainState(first), key)
    const receiptsPath = join(dir, 'receipts.jsonl')
    writeFileSync(receiptsPath, JSON.stringify(first) + '\n' + JSON.stringify(second) + '\n')
    const declaration = buildCoverageDeclaration([first, second], ['v_monthly'], key, {
      id: 'cov-older-invocation',
      ts: '2026-12-19T00:00:02.000Z',
    })
    const declarationPath = join(dir, 'declaration.json')
    writeFileSync(declarationPath, JSON.stringify(declaration) + '\n')

    const res = runCoverage([declarationPath, '--pubkey', pair.publicPath, '--receipts', receiptsPath])
    expect(res.code, res.out).toBe(0)
  })

  it('a receipt signed with a key that is not in --pubkey is still refused', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-cov-older-'))
    const other = signingPair(dir, 'other')
    const receipt = buildReceipt(input('01OLDERCOV0000000000000003'), nextChainState(null), other.key)
    const { pair, key } = signingPair(dir, 'audit')
    const receiptsPath = join(dir, 'receipts.jsonl')
    writeFileSync(receiptsPath, JSON.stringify(receipt) + '\n')
    const declaration = buildCoverageDeclaration([receipt], ['v_monthly'], key, {
      id: 'cov-older-invocation-other-key',
      ts: '2026-12-19T00:00:02.000Z',
    })
    const declarationPath = join(dir, 'declaration.json')
    writeFileSync(declarationPath, JSON.stringify(declaration) + '\n')

    const res = runCoverage([declarationPath, '--pubkey', pair.publicPath, '--receipts', receiptsPath])
    expect(res.code, res.out).toBe(13)
  })
})
