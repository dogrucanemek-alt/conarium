import { createPrivateKey, createPublicKey } from 'crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, unlinkSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { delimiter, dirname, join } from 'path'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { Audit } from './audit.js'
import {
  loadReceiptSigningKey,
  loadReceiptTrustStore,
  loadSigningKey,
  loadSigningKeyFrom,
  loadTrustStore,
  loadVerifyKeys,
  resolveReceiptSigningKey,
  verifyHash,
  writeKeyPairFiles,
} from './keys.js'
import {
  buildReceipt,
  hashArgs,
  nextChainState,
  RECEIPT_GENESIS_HASH,
  verifyReceiptSignaturesWithTransition,
  type Receipt,
  type ReceiptInput,
} from './receipt.js'
import { buildCoverageDeclaration, verifyReceiptSignatures } from './coverage.js'
import {
  panelPublicKeyCaption,
  publicPemForPanel,
  verifyCommandFor,
} from './console-receipts.js'
import { receiptToView, renderReceiptHtml } from './receipt-view.js'

const HERE = dirname(fileURLToPath(import.meta.url))
const VERIFY = join(HERE, '..', 'bin', 'conarium-verify.mjs')
const COVERAGE = join(HERE, '..', 'bin', 'conarium-coverage.mjs')
const DOCTOR = join(HERE, '..', 'bin', 'conarium-doctor.mjs')
const BYTE_FIXTURE_DIR = join(HERE, '..', 'test', 'fixtures', 'receipt-bytes')
const BYTE_FIXTURE_PUB = join(BYTE_FIXTURE_DIR, 'audit-ed25519.pub.pem')
const BYTE_FIXTURE_RECEIPT = join(BYTE_FIXTURE_DIR, 'base-47948e3-receipt.json')
const BYTE_FIXTURE_SEED = Buffer.from('cnr-bytes-47948e3-fixture-seed!!')

function fixtureSigningKey(): { privatePem: string; publicPem: string } {
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), BYTE_FIXTURE_SEED])
  const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })
  return {
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicPem: createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString(),
  }
}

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

function sampleInput(overrides: Partial<ReceiptInput> = {}): ReceiptInput {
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
      rulesApplied: ['allowlist.table', 'mask.pii'],
    },
    flags: [],
    masking: {
      maskedCount: 0,
      byClass: { email: 0, phone: 0, tckn: 0, secret: 0 },
      rowsReturned: 1,
      rowCapApplied: false,
    },
    outcome: { status: 'complete', denied: false },
    ...overrides,
  }
}

function runNode(bin: string, args: string[], env: NodeJS.ProcessEnv = process.env) {
  const res = spawnSync(process.execPath, [bin, ...args], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  return { code: res.status ?? 1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' }
}

function printedPath(p: string): string {
  return p.replace(/\\/g, '/')
}

function samePath(a: string | null | undefined, b: string): boolean {
  return Boolean(a) && printedPath(a!) === printedPath(b)
}

function commandNamesPath(cmd: string, flag: string, p: string): boolean {
  const printed = printedPath(p)
  return (
    cmd.includes(`${flag} ${p}`) ||
    cmd.includes(`${flag} ${printed}`) ||
    cmd.includes(`${flag} "${p}"`) ||
    cmd.includes(`${flag} "${printed}"`)
  )
}

function tokenizePrintedCommand(cmd: string): string[] {
  const tokens: string[] = []
  let cur = ''
  let quoted = false
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]
    if (ch === '"') {
      quoted = !quoted
      continue
    }
    if (!quoted && /\s/.test(ch)) {
      if (cur) tokens.push(cur)
      cur = ''
      continue
    }
    cur += ch
  }
  if (cur) tokens.push(cur)
  return tokens
}

function flagsFromPrintedCommand(cmd: string): { file: string | null; pubkeys: string[]; legacy: string[] } {
  const tokens = tokenizePrintedCommand(cmd)
  const pubkeys: string[] = []
  const legacy: string[] = []
  let file: string | null = null
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t === 'conarium-verify') {
      file = tokens[i + 1] ?? null
      continue
    }
    if (t === '--pubkey') pubkeys.push(tokens[++i] ?? '')
    else if (t === '--legacy-pubkey') legacy.push(tokens[++i] ?? '')
  }
  return { file, pubkeys, legacy }
}

function writeUtf8BomFile(path: string, content: string): void {
  writeFileSync(path, `\uFEFF${content}`)
}

function writeNpxShim(shimDir: string): void {
  mkdirSync(shimDir, { recursive: true })
  const shimJs = join(shimDir, 'npx-shim.mjs')
  writeFileSync(
    shimJs,
    `import { spawnSync } from 'node:child_process'
const args = process.argv.slice(2)
const i = args.findIndex((a) => a === 'conarium-verify')
if (i < 0) {
  console.error('test npx shim: expected conarium-verify; refusing to call the registry')
  process.exit(99)
}
const r = spawnSync(process.execPath, [${JSON.stringify(VERIFY)}, ...args.slice(i + 1)], { stdio: 'inherit' })
process.exit(r.status ?? 1)
`,
  )
  writeFileSync(join(shimDir, 'npx.cmd'), `@echo off\r\n"${process.execPath}" "${shimJs}" %*\r\n`)
  writeUtf8BomFile(
    join(shimDir, 'npx.ps1'),
    `$all = @($args)
$idx = [array]::IndexOf($all, 'conarium-verify')
if ($idx -lt 0) { Write-Error 'test npx shim: expected conarium-verify'; exit 99 }
$rest = @()
if ($idx + 1 -lt $all.Length) { $rest = $all[($idx + 1)..($all.Length - 1)] }
& '${process.execPath.replace(/'/g, "''")}' '${VERIFY.replace(/'/g, "''")}' @rest
exit $LASTEXITCODE
`,
  )
  const posix = join(shimDir, 'npx')
  writeFileSync(
    posix,
    `#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = "conarium-verify" ]; then
    shift
    exec ${JSON.stringify(printedPath(process.execPath))} ${JSON.stringify(printedPath(VERIFY))} "$@"
  fi
  shift
done
echo "test npx shim: expected conarium-verify" >&2
exit 99
`,
  )
  try {
    chmodSync(posix, 0o755)
  } catch {
    /* Windows may ignore mode bits */
  }
}

function envWithShim(shimDir: string): NodeJS.ProcessEnv {
  const env = { ...process.env }
  const current = env.PATH || env.Path || ''
  const next = `${shimDir}${delimiter}${current}`
  env.PATH = next
  env.Path = next
  return env
}

function findPosixSh(): string | null {
  if (process.platform !== 'win32') return existsSync('/bin/sh') ? '/bin/sh' : null
  const candidates = [
    'C:\\Program Files\\Git\\bin\\sh.exe',
    'C:\\Program Files\\Git\\usr\\bin\\sh.exe',
  ]
  return candidates.find((p) => existsSync(p)) ?? null
}

function runPrintedLine(
  cmd: string,
  opts: { cwd: string; shimDir: string; shell: 'default' | 'powershell' | 'sh' },
): { code: number; stdout: string; stderr: string } {
  if (opts.shell === 'powershell') {
    const ps1 = join(opts.shimDir, `printed-${Date.now()}.ps1`)
    writeUtf8BomFile(ps1, `${cmd}\r\nexit $LASTEXITCODE\r\n`)
    const res = spawnSync(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ps1],
      { encoding: 'utf-8', cwd: opts.cwd, env: envWithShim(opts.shimDir) },
    )
    return { code: res.status ?? 1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' }
  }
  if (opts.shell === 'sh') {
    const sh = findPosixSh()
    if (!sh) return { code: 1, stdout: '', stderr: 'no POSIX sh on this machine' }
    const res = spawnSync(sh, ['-c', cmd], {
      encoding: 'utf-8',
      cwd: opts.cwd,
      env: envWithShim(opts.shimDir),
    })
    return { code: res.status ?? 1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' }
  }
  const res = spawnSync(cmd, {
    encoding: 'utf-8',
    cwd: opts.cwd,
    env: envWithShim(opts.shimDir),
    shell: true,
  })
  return { code: res.status ?? 1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' }
}

function runPrintedVerify(cmd: string, cwd = process.cwd()) {
  const shimDir = mkdtempSync(join(tmpdir(), 'cnr-npx-shim-'))
  writeNpxShim(shimDir)
  return runPrintedLine(cmd, { cwd, shimDir, shell: 'default' })
}

function filesFromFixMessage(message: string): Array<{ path: string; content: string }> {
  const out: Array<{ path: string; content: string }> = []
  const re = /^FILE (.+)\r?\n([\s\S]*?)^END FILE$/gm
  let m: RegExpExecArray | null
  while ((m = re.exec(message))) {
    out.push({ path: m[1].trim(), content: m[2].replace(/\r\n/g, '\n') })
  }
  return out
}

function writeFilesFromFixMessage(message: string): void {
  const files = filesFromFixMessage(message)
  expect(files.length).toBeGreaterThan(0)
  for (const file of files) {
    writeFileSync(file.path, file.content.endsWith('\n') ? file.content : `${file.content}\n`)
  }
}

describe('receipt signing key separate from the audit key', () => {
  const prevEnv: Record<string, string | undefined> = {}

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

  it('loads CONARIUM_RECEIPT_SIGNING_KEY the same way as the audit key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-load-'))
    const pair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = pair.privatePath
    const key = loadReceiptSigningKey()
    expect(key?.keyId).toBe('cnr-receipt')
  })

  it('with both keys configured, an audit entry verifies under the audit key only and a receipt under the receipt key only', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-both-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath

    const sink = join(dir, 'audit.jsonl')
    const receiptSink = join(dir, 'receipts.jsonl')
    const audit = new Audit({ sink, receiptSink, consumer: 'split' })
    const entry = audit.log({ tool: 'query', denied: false })
    audit.close()

    expect(entry.sig?.keyId).toBe('cnr-audit')
    const auditVerify = loadVerifyKeys([auditPair.publicPath])[0]
    const receiptVerify = loadVerifyKeys([receiptPair.publicPath])[0]
    expect(verifyHash(auditVerify, entry.hash, entry.sig!.value)).toBe(true)
    expect(verifyHash(receiptVerify, entry.hash, entry.sig!.value)).toBe(false)

    const receipt = JSON.parse(readFileSync(receiptSink, 'utf-8').trim()) as Receipt
    expect(receipt.sig?.keyId).toBe('cnr-receipt')
    expect(verifyHash(receiptVerify, receipt.chain.hash, receipt.sig!.value)).toBe(true)
    expect(verifyHash(auditVerify, receipt.chain.hash, receipt.sig!.value)).toBe(false)
  })

  it('with no receipt key, receipt bytes equal the 47948e3 fixture for a pinned id, ts, chain and key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-bytes-'))
    const derived = fixtureSigningKey()
    expect(derived.publicPem).toBe(readFileSync(BYTE_FIXTURE_PUB, 'utf8'))
    const privatePath = join(dir, 'audit-ed25519.pem')
    writeFileSync(privatePath, derived.privatePem, { mode: 0o600 })
    writeFileSync(`${privatePath}.keyid`, 'cnr-bytes\n')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = privatePath
    const auditKey = loadSigningKey()
    const selected = resolveReceiptSigningKey(auditKey)
    expect(selected?.keyId).toBe('cnr-bytes')
    expect(selected?.privateKey).toBe(auditKey?.privateKey)

    const built = buildReceipt(sampleInput(), { seq: 1, prevHash: RECEIPT_GENESIS_HASH }, selected)
    expect(JSON.stringify(built) + '\n').toBe(readFileSync(BYTE_FIXTURE_RECEIPT, 'utf8'))
    expect(built.id).toBe('01JBYTEEQUAL00000000000001')
    expect(built.ts).toBe('2026-12-19T00:00:00.000Z')
    expect(built.chain.seq).toBe(1)
    expect(built.sig?.keyId).toBe('cnr-bytes')
  })

  it('doctor warns by name when the receipt key is not configured', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-doc-'))
    const pair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    writeFileSync(
      join(dir, 'conarium.config.json'),
      JSON.stringify({
        connectors: [],
        policy: { allowTables: ['public.t'] },
        audit: { sink: join(dir, 'audit.jsonl'), receiptSink: join(dir, 'receipts.jsonl') },
      }),
    )
    const result = runNode(DOCTOR, ['--config', join(dir, 'conarium.config.json'), '--no-net'], {
      ...process.env,
      CONARIUM_AUDIT_SIGNING_KEY: pair.privatePath,
      CONARIUM_AUDIT_TRUST_PUBKEYS: pair.publicPath,
      CONARIUM_RECEIPT_SIGNING_KEY: '',
      CONARIUM_MCP_TOKEN: '',
    })
    expect(result.code).toBe(0)
    expect(`${result.stdout}\n${result.stderr}`).toMatch(/CONARIUM_RECEIPT_SIGNING_KEY/)
    expect(`${result.stdout}\n${result.stderr}`).toMatch(/warn/i)
  })

  it('refuses to start when the receipt key is the same key as the audit key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-same-'))
    const pair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = pair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = pair.privatePath
    expect(() => new Audit({ sink: join(dir, 'audit.jsonl'), consumer: 'same' })).toThrow(
      /CONARIUM_RECEIPT_SIGNING_KEY.*same key|same key.*CONARIUM_AUDIT_SIGNING_KEY/i,
    )
  })

  it('refuses to start when two different keys carry the same keyId', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-id-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'shared-id')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'shared-id')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    expect(() => new Audit({ sink: join(dir, 'audit.jsonl'), consumer: 'ids' })).toThrow(/keyId/)
  })

  it('HMAC audit plus a receipt key signs receipts with the receipt key and does not treat the receipt key as audit signing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-hmac-'))
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_HMAC_KEY = 'hmac-secret-for-audit'
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath

    const sink = join(dir, 'audit.jsonl')
    const receiptSink = join(dir, 'receipts.jsonl')
    const audit = new Audit({ sink, receiptSink, consumer: 'hmac' })
    const entry = audit.log({ tool: 'query', denied: false })
    audit.close()

    expect(entry.signature).toBeTruthy()
    expect(entry.sig).toBeUndefined()
    const receipt = JSON.parse(readFileSync(receiptSink, 'utf-8').trim()) as Receipt
    expect(receipt.sig?.keyId).toBe('cnr-receipt')
  })

  it('a receipt key alone does not satisfy the audit signing requirement', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-req-'))
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    expect(() => new Audit({ sink: join(dir, 'audit.jsonl'), consumer: 'receipt-only' })).toThrow(
      /CONARIUM_AUDIT_SIGNING_KEY|unsigned/,
    )
  })

  it('the receipt key is absent from the audit trust store', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-trust-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const auditKey = loadSigningKey()
    const receiptKey = loadReceiptSigningKey()
    const auditTrust = loadTrustStore(auditKey)
    const receiptTrust = loadReceiptTrustStore(receiptKey)
    expect(auditTrust.has('cnr-audit')).toBe(true)
    expect(auditTrust.has('cnr-receipt')).toBe(false)
    expect(receiptTrust.has('cnr-receipt')).toBe(true)
    expect(receiptTrust.has('cnr-audit')).toBe(false)
  })

  it('a coverage statement signed under the receipt key is refused, and a receipt signed under a coverage-only key is refused', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-cov-'))
    const coveragePair = writeKeyPairFiles(join(dir, 'coverage-ed25519'), 'cnr-coverage')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = coveragePair.privatePath
    const coverageKey = loadSigningKey()!
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!

    const receipt = buildReceipt(sampleInput({ id: '01COVRECEIPT0000000000001' }), nextChainState(null), receiptKey)
    const receiptPath = join(dir, 'receipts.jsonl')
    writeFileSync(receiptPath, JSON.stringify(receipt) + '\n')

    const receiptSignedDecl = buildCoverageDeclaration([receipt], ['v_monthly'], receiptKey, {
      id: 'cov-receipt-key',
      ts: '2026-12-19T00:00:00.000Z',
    })
    const declPath = join(dir, 'decl.json')
    writeFileSync(declPath, JSON.stringify(receiptSignedDecl) + '\n')
    const refusedDecl = runNode(COVERAGE, [
      declPath,
      '--pubkey',
      coveragePair.publicPath,
      '--receipt-pubkey',
      receiptPair.publicPath,
      '--receipts',
      receiptPath,
    ])
    expect(refusedDecl.code).toBe(13)

    const coverageSignedReceipt = buildReceipt(
      sampleInput({ id: '01COVONLY0000000000000001' }),
      nextChainState(null),
      coverageKey,
    )
    writeFileSync(receiptPath, JSON.stringify(coverageSignedReceipt) + '\n')
    const coverageDecl = buildCoverageDeclaration([coverageSignedReceipt], ['v_monthly'], coverageKey, {
      id: 'cov-coverage-key',
      ts: '2026-12-19T00:00:00.000Z',
    })
    writeFileSync(declPath, JSON.stringify(coverageDecl) + '\n')
    const refusedReceipt = runNode(COVERAGE, [
      declPath,
      '--pubkey',
      coveragePair.publicPath,
      '--receipt-pubkey',
      receiptPair.publicPath,
      '--receipts',
      receiptPath,
    ])
    expect(refusedReceipt.code).toBe(13)
    expect(`${refusedReceipt.stdout}\n${refusedReceipt.stderr}`).toMatch(/coverage-only|receipt key|unknown keyId|signature/i)

    const keys = loadVerifyKeys([receiptPair.publicPath])
    const coverageOnly = verifyReceiptSignatures([coverageSignedReceipt], keys)
    expect(coverageOnly.ok).toBe(false)
  })

  it('a receipt from before the change, signed with the audit key, still verifies', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-old-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const auditKey = loadSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), auditKey)
    const path = join(dir, 'receipts.jsonl')
    writeFileSync(path, JSON.stringify(receipt) + '\n')
    const result = runNode(VERIFY, [path, '--pubkey', auditPair.publicPath])
    expect(result.code).toBe(0)
  })

  it('a mixed chain of old audit-key receipts then receipt-key receipts verifies', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-mix-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const auditKey = loadSigningKey()!
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!

    const oldReceipt = buildReceipt(sampleInput({ id: '01OLDRECEIPT0000000000001' }), nextChainState(null), auditKey)
    const newReceipt = buildReceipt(
      sampleInput({ id: '01NEWRECEIPT0000000000001' }),
      nextChainState(oldReceipt),
      receiptKey,
    )
    const path = join(dir, 'receipts.jsonl')
    writeFileSync(path, JSON.stringify(oldReceipt) + '\n' + JSON.stringify(newReceipt) + '\n')
    const result = runNode(VERIFY, [
      path,
      '--pubkey',
      receiptPair.publicPath,
      '--legacy-pubkey',
      auditPair.publicPath,
    ])
    expect(result.code).toBe(0)

    const keys = {
      receipt: loadVerifyKeys([receiptPair.publicPath]),
      legacy: loadVerifyKeys([auditPair.publicPath]),
    }
    expect(verifyReceiptSignaturesWithTransition([oldReceipt, newReceipt], keys.receipt, keys.legacy).ok).toBe(true)
  })

  it('an audit-key receipt after the transition boundary is refused by name', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-bound-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const auditKey = loadSigningKey()!
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!

    const first = buildReceipt(sampleInput({ id: '01NEWRECEIPT0000000000001' }), nextChainState(null), receiptKey)
    const after = buildReceipt(sampleInput({ id: '01AFTERBOUND0000000000001' }), nextChainState(first), auditKey)
    const path = join(dir, 'receipts.jsonl')
    writeFileSync(path, JSON.stringify(first) + '\n' + JSON.stringify(after) + '\n')
    const result = runNode(VERIFY, [
      path,
      '--pubkey',
      receiptPair.publicPath,
      '--legacy-pubkey',
      auditPair.publicPath,
    ])
    expect(result.code).toBe(13)
    expect(`${result.stdout}\n${result.stderr}`).toMatch(/after the receipt-key transition|audit-key receipt after/i)

    const checked = verifyReceiptSignaturesWithTransition(
      [first, after],
      loadVerifyKeys([receiptPair.publicPath]),
      loadVerifyKeys([auditPair.publicPath]),
    )
    expect(checked.ok).toBe(false)
    if (!checked.ok) expect(checked.reason).toMatch(/transition/i)
  })

  it('a receipt under the wrong key is refused by name', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-wrong-'))
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    const otherPair = writeKeyPairFiles(join(dir, 'other-ed25519'), 'cnr-other')
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = otherPair.privatePath
    const otherKey = loadReceiptSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), otherKey)
    const path = join(dir, 'receipts.jsonl')
    writeFileSync(path, JSON.stringify(receipt) + '\n')
    const result = runNode(VERIFY, [path, '--pubkey', receiptPair.publicPath])
    expect(result.code).toBe(13)
    expect(`${result.stdout}\n${result.stderr}`).toMatch(/unknown keyId cnr-other/)
  })

  it('a missing configured receipt key file is refused by name', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-miss-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = join(dir, 'missing-receipt.pem')
    expect(() => new Audit({ sink: join(dir, 'audit.jsonl'), consumer: 'miss' })).toThrow(
      /CONARIUM_RECEIPT_SIGNING_KEY.*not found|file not found/,
    )
  })

  it('the console verify command names the receipt key and the legacy audit key for a mixed chain', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-console-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(commandNamesPath(cmd, '--pubkey', receiptPair.publicPath)).toBe(true)
    expect(commandNamesPath(cmd, '--legacy-pubkey', auditPair.publicPath)).toBe(true)
  })

  it('the console shows the same public key its verify command uses when no receipt key is configured', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-console-audit-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const shown = pem?.trim()
    const usedPath = flagsFromPrintedCommand(cmd).pubkeys[0]
    expect(shown).toBeTruthy()
    expect(usedPath).toBeTruthy()
    expect(readFileSync(usedPath!, 'utf8').trim()).toBe(shown)
    expect(cmd).not.toContain('--legacy-pubkey')
    expect(shown).toBe(readFileSync(auditPair.publicPath, 'utf8').trim())
  })

  it('the console shows the same public key its verify command uses when a receipt key is configured', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-console-receipt-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = auditPair.publicPath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const shown = pem?.trim()
    const usedPath = flagsFromPrintedCommand(cmd).pubkeys[0]
    expect(shown).toBeTruthy()
    expect(usedPath).toBeTruthy()
    expect(readFileSync(usedPath!, 'utf8').trim()).toBe(shown)
    expect(shown).toBe(readFileSync(receiptPair.publicPath, 'utf8').trim())
    expect(commandNamesPath(cmd, '--pubkey', receiptPair.publicPath)).toBe(true)
    expect(commandNamesPath(cmd, '--legacy-pubkey', auditPair.publicPath)).toBe(true)
  })

  it('a trust list with an older receipt key first does not put that key ahead of the signing key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-trust-first-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const olderPair = writeKeyPairFiles(join(dir, 'receipt-old'), 'cnr-receipt-old')
    const currentPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = currentPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = olderPair.publicPath
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const { pubkeys } = flagsFromPrintedCommand(cmd)
    expect(pem?.trim()).toBe(readFileSync(currentPair.publicPath, 'utf8').trim())
    expect(samePath(pubkeys[0], currentPair.publicPath)).toBe(true)
    expect(pubkeys.some((p) => samePath(p, olderPair.publicPath))).toBe(true)
    expect(pubkeys.findIndex((p) => samePath(p, olderPair.publicPath))).toBeGreaterThan(0)
    expect(commandNamesPath(cmd, '--legacy-pubkey', auditPair.publicPath)).toBe(true)
    expect(readFileSync(pubkeys[0], 'utf8').trim()).toBe(pem?.trim())
  })

  it('a chain of an audit-key receipt, then an older receipt key, then a newer receipt key verifies with the printed command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-rot-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const olderPair = writeKeyPairFiles(join(dir, 'receipt-old'), 'cnr-receipt-old')
    const newerPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const auditKey = loadSigningKey()!
    const olderKey = loadSigningKeyFrom(olderPair.privatePath, {
      pathEnv: 'CONARIUM_RECEIPT_SIGNING_KEY',
      keyIdEnv: 'CONARIUM_RECEIPT_KEY_ID',
    })
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = newerPair.privatePath
    const newerKey = loadReceiptSigningKey()!

    const first = buildReceipt(sampleInput({ id: '01AUDITRECEIPT000000000001' }), nextChainState(null), auditKey)
    const second = buildReceipt(sampleInput({ id: '01OLDRECEIPTKEY00000000001' }), nextChainState(first), olderKey)
    const third = buildReceipt(sampleInput({ id: '01NEWRECEIPTKEY00000000001' }), nextChainState(second), newerKey)
    const path = join(dir, 'receipts.jsonl')
    writeFileSync(path, JSON.stringify(first) + '\n' + JSON.stringify(second) + '\n' + JSON.stringify(third) + '\n')

    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = olderPair.publicPath
    const cmd = verifyCommandFor(path, { count: 3, lastHash: third.chain.hash })
    expect(cmd).toMatch(/^npx conarium-verify /)
    expect(cmd).toContain('--expect-count 3')
    expect(cmd).toContain(`--expect-last-hash ${third.chain.hash}`)
    const printed = runPrintedVerify(cmd)
    expect(printed.code).toBe(0)

    const onlyNewer = runNode(VERIFY, [
      path,
      '--pubkey',
      newerPair.publicPath,
      '--legacy-pubkey',
      auditPair.publicPath,
    ])
    expect(onlyNewer.code).not.toBe(0)
  })

  it('a trust list of two receipt keys and no signing key prints both keys in the command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-two-trust-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const firstPair = writeKeyPairFiles(join(dir, 'receipt-a'), 'cnr-receipt-a')
    const secondPair = writeKeyPairFiles(join(dir, 'receipt-b'), 'cnr-receipt-b')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = `${firstPair.publicPath},${secondPair.publicPath}`
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const { pubkeys } = flagsFromPrintedCommand(cmd)
    expect(pem?.trim()).toBe(readFileSync(firstPair.publicPath, 'utf8').trim())
    expect(samePath(pubkeys[0], firstPair.publicPath)).toBe(true)
    expect(pubkeys.some((p) => samePath(p, secondPair.publicPath))).toBe(true)
    expect(commandNamesPath(cmd, '--legacy-pubkey', auditPair.publicPath)).toBe(true)
  })

  it('when the signing key has no .pub.pem beside it, the console prints no command, names the files to write, and the panel still shows the computed key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-nopub-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    unlinkSync(receiptPair.publicPath)
    unlinkSync(`${receiptPair.publicPath}.keyid`)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const expectedPub = receiptPair.privatePath.replace(/\.pem$/i, '.pub.pem')
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const caption = panelPublicKeyCaption()
    expect(pem).toBeTruthy()
    expect(pem).toMatch(/BEGIN PUBLIC KEY/)
    expect(pem).not.toMatch(/PRIVATE/)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd.includes(expectedPub) || cmd.includes(printedPath(expectedPub))).toBe(true)
    expect(cmd.includes(`${expectedPub}.keyid`) || cmd.includes(`${printedPath(expectedPub)}.keyid`)).toBe(true)
    expect(cmd).not.toContain('<key.pub.pem>')
    expect(caption).toMatch(/missing/i)
    expect(caption).toContain(expectedPub)
    const receiptKey = loadReceiptSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), receiptKey)
    const html = renderReceiptHtml(
      receiptToView(receipt, { publicKey: pem, publicKeyCaption: caption, verify: cmd }),
    )
    expect(html).toContain(expectedPub)
    expect(html).toMatch(/missing/i)
    expect(html).toContain(pem!.trim().split('\n')[1] ?? pem!.trim())
    writeFilesFromFixMessage(cmd)
    writeFileSync(join(dir, 'receipts.jsonl'), JSON.stringify(receipt) + '\n')
    const ready = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(ready).toMatch(/^npx conarium-verify /)
    expect(runPrintedVerify(ready).code).toBe(0)
  })

  it('the panel labels the shown key as the current receipt key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-label-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), receiptKey)
    const html = renderReceiptHtml(
      receiptToView(receipt, {
        publicKey: publicPemForPanel(),
        publicKeyCaption: panelPublicKeyCaption(),
        verify: verifyCommandFor(join(dir, 'receipts.jsonl')),
      }),
    )
    expect(html).toContain('Current receipt key')
    expect(html).not.toMatch(/>Public key</)
  })

  it('when a separate receipt key exists, the audit key is not printed as a receipt --pubkey', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-overlap-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = `${auditPair.publicPath},${receiptPair.publicPath}`
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const { pubkeys, legacy } = flagsFromPrintedCommand(cmd)
    expect(pubkeys.some((p) => samePath(p, receiptPair.publicPath))).toBe(true)
    expect(pubkeys.some((p) => samePath(p, auditPair.publicPath))).toBe(false)
    expect(legacy.some((p) => samePath(p, auditPair.publicPath))).toBe(true)
    expect(publicPemForPanel()?.trim()).toBe(readFileSync(receiptPair.publicPath, 'utf8').trim())
  })

  it('with no signing key, the audit key in the trust list is not picked as the current receipt key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-skip-audit-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = `${auditPair.publicPath},${receiptPair.publicPath}`
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const { pubkeys } = flagsFromPrintedCommand(cmd)
    expect(pem?.trim()).toBe(readFileSync(receiptPair.publicPath, 'utf8').trim())
    expect(samePath(pubkeys[0], receiptPair.publicPath)).toBe(true)
    expect(pubkeys.some((p) => samePath(p, auditPair.publicPath))).toBe(false)
    expect(commandNamesPath(cmd, '--legacy-pubkey', auditPair.publicPath)).toBe(true)
  })

  it('two receipt keys with the same keyId and different SPKI are reported instead of both printed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-clash-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const firstPair = writeKeyPairFiles(join(dir, 'receipt-a'), 'shared-receipt')
    const secondPair = writeKeyPairFiles(join(dir, 'receipt-b'), 'shared-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = `${firstPair.publicPath},${secondPair.publicPath}`
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/keyId/)
    expect(cmd).toMatch(/shared-receipt/)
    expect(commandNamesPath(cmd, '--pubkey', firstPair.publicPath)).toBe(false)
    expect(commandNamesPath(cmd, '--pubkey', secondPair.publicPath)).toBe(false)
  })

  it('when the trust list holds only the audit key and there is no signing key, the console prints no verify command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-only-audit-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = auditPair.publicPath
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).not.toMatch(/--pubkey \S/)
    expect(cmd).toMatch(/no current receipt|--pubkey|exit 13/i)
    expect(cmd).toMatch(/the trust list holds only the audit key/)
    expect(publicPemForPanel()).toBeNull()
  })

  it('a receipt trust list whose only entry is a directory, with no audit key, names the directory and does not say only the audit key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-receipt-trust-dir-'))
    const keyDir = join(dir, 'not-a-key')
    mkdirSync(keyDir)
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = keyDir
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd.includes(keyDir) || cmd.includes(printedPath(keyDir))).toBe(true)
    expect(cmd).toMatch(/cannot be read \(EISDIR\)/)
    expect(cmd).not.toMatch(/only the audit key/)
    expect(publicPemForPanel()).toBeNull()
  })

  it('a malformed receipt key id is refused by name', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-badid-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    writeFileSync(`${receiptPair.privatePath}.keyid`, 'bad id\n')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    process.env.CONARIUM_RECEIPT_KEY_ID = 'bad id'
    expect(() => new Audit({ sink: join(dir, 'audit.jsonl'), consumer: 'badid' })).toThrow(/malformed key id/i)
  })

  it('a trust list with an older audit key first does not put that key ahead of the audit signing key when no receipt key is configured', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-trust-first-'))
    const olderPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    const currentPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = currentPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = olderPair.publicPath
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const { pubkeys, legacy } = flagsFromPrintedCommand(cmd)
    expect(pem?.trim()).toBe(readFileSync(currentPair.publicPath, 'utf8').trim())
    expect(samePath(pubkeys[0], currentPair.publicPath)).toBe(true)
    expect(pubkeys.some((p) => samePath(p, olderPair.publicPath))).toBe(true)
    expect(pubkeys.findIndex((p) => samePath(p, olderPair.publicPath))).toBeGreaterThan(0)
    expect(legacy).toEqual([])
    expect(readFileSync(pubkeys[0], 'utf8').trim()).toBe(pem?.trim())
  })

  it('a trust list with an older audit key first does not put that key ahead of the audit signing key when a separate receipt key is configured', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-trust-receipt-'))
    const olderPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    const currentPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = currentPair.privatePath
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = olderPair.publicPath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const { pubkeys, legacy } = flagsFromPrintedCommand(cmd)
    expect(pem?.trim()).toBe(readFileSync(receiptPair.publicPath, 'utf8').trim())
    expect(samePath(pubkeys[0], receiptPair.publicPath)).toBe(true)
    expect(samePath(legacy[0], currentPair.publicPath)).toBe(true)
    expect(legacy.some((p) => samePath(p, olderPair.publicPath))).toBe(true)
    expect(legacy.findIndex((p) => samePath(p, olderPair.publicPath))).toBeGreaterThan(0)
    expect(legacy.some((p) => samePath(p, receiptPair.publicPath))).toBe(false)
  })

  it('a chain of an older audit-key receipt, then a newer audit-key receipt, then a receipt-key receipt verifies with the printed command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-rot-'))
    const olderPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    const newerPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')

    process.env.CONARIUM_AUDIT_SIGNING_KEY = olderPair.privatePath
    const olderKey = loadSigningKey()!
    const first = buildReceipt(sampleInput({ id: '01OLDAUDITRECEIPT000000001' }), nextChainState(null), olderKey)

    process.env.CONARIUM_AUDIT_SIGNING_KEY = newerPair.privatePath
    const newerKey = loadSigningKey()!
    const second = buildReceipt(sampleInput({ id: '01NEWAUDITRECEIPT000000001' }), nextChainState(first), newerKey)

    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!
    const third = buildReceipt(sampleInput({ id: '01RECEIPTKEYAFTERAUDIT0001' }), nextChainState(second), receiptKey)

    const path = join(dir, 'receipts.jsonl')
    writeFileSync(path, JSON.stringify(first) + '\n' + JSON.stringify(second) + '\n' + JSON.stringify(third) + '\n')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = olderPair.publicPath
    const cmd = verifyCommandFor(path, { count: 3, lastHash: third.chain.hash })
    expect(cmd).toMatch(/^npx conarium-verify /)
    const printed = runPrintedVerify(cmd)
    expect(printed.code).toBe(0)

    const onlyCurrentAudit = runNode(VERIFY, [
      path,
      '--pubkey',
      receiptPair.publicPath,
      '--legacy-pubkey',
      newerPair.publicPath,
    ])
    expect(onlyCurrentAudit.code).not.toBe(0)
  })

  it('two audit keys with the same keyId and different SPKI are reported instead of both printed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-clash-'))
    const firstPair = writeKeyPairFiles(join(dir, 'audit-a'), 'shared-audit')
    const secondPair = writeKeyPairFiles(join(dir, 'audit-b'), 'shared-audit')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${firstPair.publicPath},${secondPair.publicPath}`
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/keyId/)
    expect(cmd).toMatch(/shared-audit/)
    expect(commandNamesPath(cmd, '--pubkey', firstPair.publicPath)).toBe(false)
    expect(commandNamesPath(cmd, '--pubkey', secondPair.publicPath)).toBe(false)
  })

  it('an audit key and a receipt key with the same keyId and different SPKI are reported instead of printed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-cross-clash-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'shared-role')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'shared-role')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/keyId/)
    expect(cmd).toMatch(/shared-role/)
    expect(commandNamesPath(cmd, '--pubkey', receiptPair.publicPath)).toBe(false)
    expect(commandNamesPath(cmd, '--legacy-pubkey', auditPair.publicPath)).toBe(false)
  })

  it('when the audit signing key has no .pub.pem beside it, the console prints no command and the panel still shows the computed key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-nopub-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    unlinkSync(auditPair.publicPath)
    unlinkSync(`${auditPair.publicPath}.keyid`)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const expectedPub = auditPair.privatePath.replace(/\.pem$/i, '.pub.pem')
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(pem).toMatch(/BEGIN PUBLIC KEY/)
    expect(pem).not.toMatch(/PRIVATE/)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd.includes(expectedPub) || cmd.includes(printedPath(expectedPub))).toBe(true)
    expect(panelPublicKeyCaption()).toMatch(/missing/i)
    const auditKey = loadSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), auditKey)
    writeFilesFromFixMessage(cmd)
    writeFileSync(join(dir, 'receipts.jsonl'), JSON.stringify(receipt) + '\n')
    const ready = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(ready).toMatch(/^npx conarium-verify /)
    expect(runPrintedVerify(ready).code).toBe(0)
  })

  it('a stale receipt .pub.pem left after rotation is not treated as the current key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-stale-receipt-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const oldPair = writeKeyPairFiles(join(dir, 'receipt-old'), 'cnr-receipt-old')
    const newPair = writeKeyPairFiles(join(dir, 'receipt-new'), 'cnr-receipt')
    const stalePub = join(dir, 'receipt-ed25519.pub.pem')
    const privatePath = join(dir, 'receipt-ed25519.pem')
    writeFileSync(privatePath, readFileSync(newPair.privatePath), { mode: 0o600 })
    writeFileSync(`${privatePath}.keyid`, 'cnr-receipt\n')
    writeFileSync(stalePub, readFileSync(oldPair.publicPath))
    writeFileSync(`${stalePub}.keyid`, 'cnr-receipt\n')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = privatePath
    const computed = createPublicKey(readFileSync(privatePath)).export({ type: 'spki', format: 'pem' }).toString()
    expect(publicPemForPanel()?.trim()).toBe(computed.trim())
    expect(publicPemForPanel()?.trim()).not.toBe(readFileSync(stalePub, 'utf8').trim())
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/does not match the signing key/)
    expect(panelPublicKeyCaption()).toMatch(/does not match the signing key/)
    const receiptKey = loadReceiptSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), receiptKey)
    writeFilesFromFixMessage(cmd)
    writeFileSync(join(dir, 'receipts.jsonl'), JSON.stringify(receipt) + '\n')
    const ready = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(ready).toMatch(/^npx conarium-verify /)
    expect(runPrintedVerify(ready).code).toBe(0)
  })

  it('a stale audit .pub.pem left after rotation is not treated as the current key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-stale-audit-'))
    const oldPair = writeKeyPairFiles(join(dir, 'audit-old'), 'cnr-audit-old')
    const newPair = writeKeyPairFiles(join(dir, 'audit-new'), 'cnr-audit')
    const stalePub = join(dir, 'audit-ed25519.pub.pem')
    const privatePath = join(dir, 'audit-ed25519.pem')
    writeFileSync(privatePath, readFileSync(newPair.privatePath), { mode: 0o600 })
    writeFileSync(`${privatePath}.keyid`, 'cnr-audit\n')
    writeFileSync(stalePub, readFileSync(oldPair.publicPath))
    writeFileSync(`${stalePub}.keyid`, 'cnr-audit\n')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = privatePath
    const computed = createPublicKey(readFileSync(privatePath)).export({ type: 'spki', format: 'pem' }).toString()
    expect(publicPemForPanel()?.trim()).toBe(computed.trim())
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/does not match the signing key/)
    expect(panelPublicKeyCaption()).toMatch(/does not match the signing key/)
    const auditKey = loadSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), auditKey)
    writeFilesFromFixMessage(cmd)
    writeFileSync(join(dir, 'receipts.jsonl'), JSON.stringify(receipt) + '\n')
    const ready = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(runPrintedVerify(ready).code).toBe(0)
  })

  it('a missing, empty, or wrong receipt .pub.pem.keyid keeps the command unprinted until the sidecar is written as named', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-receipt-keyid-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), receiptKey)
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, JSON.stringify(receipt) + '\n')
    const sidecar = `${receiptPair.publicPath}.keyid`

    unlinkSync(sidecar)
    let cmd = verifyCommandFor(sink)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd.includes(sidecar) || cmd.includes(printedPath(sidecar))).toBe(true)
    writeFilesFromFixMessage(cmd)
    expect(runPrintedVerify(verifyCommandFor(sink)).code).toBe(0)

    writeFileSync(sidecar, '\n')
    cmd = verifyCommandFor(sink)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    writeFilesFromFixMessage(cmd)
    expect(runPrintedVerify(verifyCommandFor(sink)).code).toBe(0)

    writeFileSync(sidecar, 'cnr-other\n')
    cmd = verifyCommandFor(sink)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/cnr-receipt/)
    writeFilesFromFixMessage(cmd)
    expect(runPrintedVerify(verifyCommandFor(sink)).code).toBe(0)
  })

  it('a missing, empty, or wrong audit .pub.pem.keyid keeps the command unprinted until the sidecar is written as named', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-keyid-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const auditKey = loadSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), auditKey)
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, JSON.stringify(receipt) + '\n')
    const sidecar = `${auditPair.publicPath}.keyid`

    unlinkSync(sidecar)
    let cmd = verifyCommandFor(sink)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd.includes(sidecar) || cmd.includes(printedPath(sidecar))).toBe(true)
    writeFilesFromFixMessage(cmd)
    expect(runPrintedVerify(verifyCommandFor(sink)).code).toBe(0)

    writeFileSync(sidecar, '')
    cmd = verifyCommandFor(sink)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    writeFilesFromFixMessage(cmd)
    expect(runPrintedVerify(verifyCommandFor(sink)).code).toBe(0)

    writeFileSync(sidecar, 'cnr-other\n')
    cmd = verifyCommandFor(sink)
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/cnr-audit/)
    writeFilesFromFixMessage(cmd)
    expect(runPrintedVerify(verifyCommandFor(sink)).code).toBe(0)
  })

  it('the printed command, unchanged, verifies the chain under the platform shell and fails on a tampered copy', { timeout: 20_000 }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr rk tamper '))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const auditKey = loadSigningKey()!
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!
    const first = buildReceipt(sampleInput({ id: '01SHELLAUDIT0000000000001' }), nextChainState(null), auditKey)
    const second = buildReceipt(sampleInput({ id: '01SHELLRECEIPT000000000001' }), nextChainState(first), receiptKey)
    const sink = join(dir, 'receipts.jsonl')
    const original = JSON.stringify(first) + '\n' + JSON.stringify(second) + '\n'
    writeFileSync(sink, original)
    const cmd = verifyCommandFor(sink, { count: 2, lastHash: second.chain.hash })
    expect(cmd).toMatch(/^npx conarium-verify /)
    expect(cmd).toMatch(/"/)
    expect(cmd).toContain('--expect-count 2')
    expect(cmd).toContain(`--expect-last-hash ${second.chain.hash}`)
    expect(commandNamesPath(cmd, '--pubkey', receiptPair.publicPath)).toBe(true)
    expect(commandNamesPath(cmd, '--legacy-pubkey', auditPair.publicPath)).toBe(true)
    const parsed = flagsFromPrintedCommand(cmd)
    expect(parsed.file).toBeTruthy()
    expect(parsed.file === 'receipts.jsonl').toBe(false)

    const shimDir = mkdtempSync(join(tmpdir(), 'cnr-npx-shim-'))
    writeNpxShim(shimDir)
    const cwd = process.cwd()
    const shells: Array<'default' | 'powershell' | 'sh'> = ['default']
    if (process.platform === 'win32') shells.push('powershell')
    if (findPosixSh()) shells.push('sh')

    const tampered = original.replace(second.chain.hash, second.chain.hash.replace(/[0-9a-f]$/, (c) => (c === '0' ? '1' : '0')))
    try {
      for (const shell of shells) {
        writeFileSync(sink, original)
        const ok = runPrintedLine(cmd, { cwd, shimDir, shell })
        expect(ok.code).toBe(0)
        writeFileSync(sink, tampered)
        const bad = runPrintedLine(cmd, { cwd, shimDir, shell })
        expect(bad.code).toBe(10)
        expect(`${bad.stdout}\n${bad.stderr}`).toMatch(/hash mismatch/)
      }
    } finally {
      writeFileSync(sink, original)
    }
  })

  it('a path with a space is quoted and the printed command still verifies under each shell', { timeout: 20_000 }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr rk ı space '))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const receiptKey = loadReceiptSigningKey()!
    const receipt = buildReceipt(sampleInput(), nextChainState(null), receiptKey)
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, JSON.stringify(receipt) + '\n')
    const cmd = verifyCommandFor(sink)
    expect(cmd).toMatch(/^npx conarium-verify /)
    expect(cmd).toMatch(/"/)
    const shimDir = mkdtempSync(join(tmpdir(), 'cnr-npx-shim-'))
    writeNpxShim(shimDir)
    const cwd = process.cwd()
    expect(runPrintedLine(cmd, { cwd, shimDir, shell: 'default' }).code).toBe(0)
    if (process.platform === 'win32') {
      expect(runPrintedLine(cmd, { cwd, shimDir, shell: 'powershell' }).code).toBe(0)
    }
    if (findPosixSh()) {
      expect(runPrintedLine(cmd, { cwd, shimDir, shell: 'sh' }).code).toBe(0)
    }
  })

  it('a path holding a typographic double quote gets no command and names the path to rename', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-quote-'))
    const odd = join(dir, 'pre“post')
    mkdirSync(odd)
    const auditPair = writeKeyPairFiles(join(odd, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const cmd = verifyCommandFor(join(odd, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/rename/i)
    expect(cmd.includes(odd) || cmd.includes(printedPath(odd))).toBe(true)
  })

  it('a relative sink name that starts with a dash is printed with ./ in front', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-dash-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    const prev = process.cwd()
    process.chdir(dir)
    try {
      const cmd = verifyCommandFor('-receipts.jsonl')
      expect(cmd).toMatch(/^npx conarium-verify \.\/-receipts\.jsonl /)
    } finally {
      process.chdir(prev)
    }
  })

  it('the same public key filed under two keyIds stays as two flags and verifies with the printed command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-two-ids-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const pair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt-a')
    const aliasPub = join(dir, 'receipt-alias.pub.pem')
    writeFileSync(aliasPub, readFileSync(pair.publicPath))
    writeFileSync(`${aliasPub}.keyid`, 'cnr-receipt-b\n')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = pair.privatePath
    const keyA = loadReceiptSigningKey()!
    const keyB = { ...keyA, keyId: 'cnr-receipt-b' }
    const first = buildReceipt(sampleInput({ id: '01KEYIDA00000000000000001' }), nextChainState(null), keyA)
    const second = buildReceipt(sampleInput({ id: '01KEYIDB00000000000000001' }), nextChainState(first), keyB)
    const sink = join(dir, 'receipts.jsonl')
    writeFileSync(sink, JSON.stringify(first) + '\n' + JSON.stringify(second) + '\n')
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = aliasPub
    const cmd = verifyCommandFor(sink)
    const { pubkeys } = flagsFromPrintedCommand(cmd)
    expect(pubkeys.some((p) => samePath(p, pair.publicPath))).toBe(true)
    expect(pubkeys.some((p) => samePath(p, aliasPub))).toBe(true)
    expect(runPrintedVerify(cmd).code).toBe(0)
  })

  it('a receipt signing key with no keyId prints no command even when the public .keyid is filled', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-receipt-nokeyid-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    unlinkSync(`${receiptPair.privatePath}.keyid`)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    expect(existsSync(`${receiptPair.publicPath}.keyid`)).toBe(true)
    expect(readFileSync(`${receiptPair.publicPath}.keyid`, 'utf8').trim()).toBe('cnr-receipt')
    expect(() => loadReceiptSigningKey()).toThrow(/missing keyId/)
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/no keyId|missing keyId/i)
    expect(cmd).toContain('CONARIUM_RECEIPT_KEY_ID')
    expect(
      cmd.includes(`${receiptPair.privatePath}.keyid`) ||
        cmd.includes(`${printedPath(receiptPair.privatePath)}.keyid`),
    ).toBe(true)
  })

  it('an audit signing key with no keyId prints no command even when the public .keyid is filled', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-nokeyid-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    unlinkSync(`${auditPair.privatePath}.keyid`)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    expect(existsSync(`${auditPair.publicPath}.keyid`)).toBe(true)
    expect(readFileSync(`${auditPair.publicPath}.keyid`, 'utf8').trim()).toBe('cnr-audit')
    expect(() => loadSigningKey()).toThrow(/missing keyId/)
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).toMatch(/no keyId|missing keyId/i)
    expect(cmd).toContain('CONARIUM_AUDIT_KEY_ID')
    expect(
      cmd.includes(`${auditPair.privatePath}.keyid`) ||
        cmd.includes(`${printedPath(auditPair.privatePath)}.keyid`),
    ).toBe(true)
  })

  it('with no receipt or audit key configured, the console prints no verify command', () => {
    const cmd = verifyCommandFor(join(tmpdir(), 'receipts.jsonl'))
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd).not.toContain('<key.pub.pem>')
    expect(cmd).toMatch(/no signing key/i)
    expect(cmd).toContain('CONARIUM_RECEIPT_SIGNING_KEY')
    expect(cmd).toContain('CONARIUM_AUDIT_SIGNING_KEY')
  })

  it('without an audit signing key, the first readable audit trust-list key is current and a missing first file keeps the command unprinted', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-audit-first-readable-'))
    const firstPair = writeKeyPairFiles(join(dir, 'audit-missing'), 'cnr-audit-missing')
    const secondPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    unlinkSync(firstPair.publicPath)
    unlinkSync(`${firstPair.publicPath}.keyid`)
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${firstPair.publicPath},${secondPair.publicPath}`
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(pem?.trim()).toBe(readFileSync(secondPair.publicPath, 'utf8').trim())
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd.includes(firstPair.publicPath) || cmd.includes(printedPath(firstPair.publicPath))).toBe(true)
  })

  it('a directory in the audit trust list is treated as not ready and does not throw', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-trust-dir-'))
    const keyDir = join(dir, 'not-a-key')
    mkdirSync(keyDir)
    const secondPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    process.env.CONARIUM_AUDIT_TRUST_PUBKEYS = `${keyDir},${secondPair.publicPath}`
    expect(() => publicPemForPanel()).not.toThrow()
    expect(() => verifyCommandFor(join(dir, 'receipts.jsonl'))).not.toThrow()
    const pem = publicPemForPanel()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(pem?.trim()).toBe(readFileSync(secondPair.publicPath, 'utf8').trim())
    expect(cmd).not.toMatch(/^npx conarium-verify/)
    expect(cmd.includes(keyDir) || cmd.includes(printedPath(keyDir))).toBe(true)
  })

  it('a receipt trust-list key whose public key equals an audit key is left out even when the keyIds differ', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-role-spki-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    const aliasPub = join(dir, 'audit-as-receipt.pub.pem')
    writeFileSync(aliasPub, readFileSync(auditPair.publicPath))
    writeFileSync(`${aliasPub}.keyid`, 'cnr-audit-as-receipt\n')
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    process.env.CONARIUM_RECEIPT_TRUST_PUBKEYS = aliasPub
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    const { pubkeys, legacy } = flagsFromPrintedCommand(cmd)
    expect(cmd).toMatch(/^npx conarium-verify /)
    expect(pubkeys.some((p) => samePath(p, receiptPair.publicPath))).toBe(true)
    expect(pubkeys.some((p) => samePath(p, aliasPub))).toBe(false)
    expect(legacy.some((p) => samePath(p, auditPair.publicPath))).toBe(true)
    expect(legacy.some((p) => samePath(p, aliasPub))).toBe(false)
  })

  it('a missing receipt .pub.pem caption says the file is missing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-caption-missing-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    unlinkSync(receiptPair.publicPath)
    unlinkSync(`${receiptPair.publicPath}.keyid`)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const expectedPub = receiptPair.privatePath.replace(/\.pem$/i, '.pub.pem')
    const caption = panelPublicKeyCaption()
    expect(existsSync(expectedPub)).toBe(false)
    expect(caption).toMatch(/missing/i)
    expect(caption).toContain(expectedPub)
    expect(caption).not.toMatch(/cannot be read or is not an Ed25519 public key/)
  })

  it('a directory at the receipt .pub.pem path caption says the file cannot be read or is not an Ed25519 public key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cnr-rk-caption-dir-'))
    const auditPair = writeKeyPairFiles(join(dir, 'audit-ed25519'), 'cnr-audit')
    const receiptPair = writeKeyPairFiles(join(dir, 'receipt-ed25519'), 'cnr-receipt')
    unlinkSync(receiptPair.publicPath)
    mkdirSync(receiptPair.publicPath)
    process.env.CONARIUM_AUDIT_SIGNING_KEY = auditPair.privatePath
    process.env.CONARIUM_RECEIPT_SIGNING_KEY = receiptPair.privatePath
    const caption = panelPublicKeyCaption()
    const cmd = verifyCommandFor(join(dir, 'receipts.jsonl'))
    expect(existsSync(receiptPair.publicPath)).toBe(true)
    expect(caption).toMatch(/cannot be read \(EISDIR\)/)
    expect(caption).not.toMatch(/missing/i)
    expect(caption.includes(receiptPair.publicPath) || caption.includes(printedPath(receiptPair.publicPath))).toBe(true)
    expect(cmd).toMatch(/cannot be read \(EISDIR\)/)
    expect(cmd.includes(receiptPair.publicPath) || cmd.includes(printedPath(receiptPair.publicPath))).toBe(true)
  })
})
