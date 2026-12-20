/**
 * Load the operator's receipt sink for the console. No invented receipts.
 */
import { createPrivateKey, createPublicKey } from 'node:crypto'
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import {
  type Receipt,
  type ReceiptChainCheck,
  verifyReceiptChain,
} from './receipt.js'
import { parseReceiptTrustPubkeyPaths, parseTrustPubkeyPaths } from './keys.js'

export const EMPTY_RECEIPTS_MESSAGE =
  'no receipts yet. If the gateway is running with `audit.receiptSink`, each access writes a line.'

export const NO_SINK_MESSAGE =
  'no receipts yet. `conarium.config.json` has no `audit.receiptSink`; an audit log is not a receipt.'

export interface ReceiptListItem {
  id: string
  ts: string
  actor: string
  tool: string
  decision: string
  maskedCount: number
  seq: number
}

export interface LoadedReceipts {
  sink: string | null
  receipts: Receipt[]
  chain: ReceiptChainCheck
  emptyMessage: string | null
}

export function resolveReceiptSink(configFile: string): string | null {
  try {
    if (!existsSync(configFile)) return null
    const raw = JSON.parse(readFileSync(configFile, 'utf8')) as {
      audit?: { receiptSink?: unknown }
    }
    const sink = raw?.audit?.receiptSink
    if (typeof sink !== 'string' || !sink.trim()) return null
    return isAbsolute(sink) ? sink : resolve(dirname(configFile), sink)
  } catch {
    return null
  }
}

export function readReceiptJsonl(file: string): { receipts: Receipt[]; parseBreak?: number } {
  if (!existsSync(file)) return { receipts: [] }
  const lines = readFileSync(file, 'utf8').split(/\r?\n/)
  const receipts: Receipt[] = []
  let seen = 0
  for (const raw of lines) {
    const line = raw.trim()
    if (!line) continue
    seen += 1
    try {
      receipts.push(JSON.parse(line) as Receipt)
    } catch {
      return { receipts, parseBreak: seen }
    }
  }
  return { receipts }
}

export function loadReceiptsForConsole(configFile: string): LoadedReceipts {
  const sink = resolveReceiptSink(configFile)
  if (!sink) {
    return {
      sink: null,
      receipts: [],
      chain: { ok: true, entries: 0 },
      emptyMessage: NO_SINK_MESSAGE,
    }
  }
  if (!existsSync(sink)) {
    return {
      sink,
      receipts: [],
      chain: { ok: true, entries: 0 },
      emptyMessage: EMPTY_RECEIPTS_MESSAGE,
    }
  }
  const { receipts, parseBreak } = readReceiptJsonl(sink)
  if (parseBreak != null) {
    return {
      sink,
      receipts,
      chain: { ok: false, brokenAt: parseBreak, reason: 'unreadable', entries: receipts.length },
      emptyMessage: receipts.length === 0 ? EMPTY_RECEIPTS_MESSAGE : null,
    }
  }
  const chain = verifyReceiptChain(receipts)
  return {
    sink,
    receipts,
    chain,
    emptyMessage: receipts.length === 0 ? EMPTY_RECEIPTS_MESSAGE : null,
  }
}

export function toListItems(receipts: Receipt[]): ReceiptListItem[] {
  return receipts
    .map((r) => ({
      id: String(r.id || ''),
      ts: String(r.ts || ''),
      actor: r.actor?.id || 'unknown',
      tool: r.request?.tool || '',
      decision: r.policy?.decision || '',
      maskedCount: Number(r.masking?.maskedCount || 0),
      seq: Number(r.chain?.seq || 0),
    }))
    .reverse()
}

export function findReceipt(receipts: Receipt[], id: string): Receipt | null {
  return receipts.find((r) => r.id === id) ?? null
}

interface ConsolePublicKey {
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

type CachedRead =
  | { kind: 'missing' }
  | { kind: 'unreadable'; reason: string }
  | { kind: 'ok'; text: string }

function isMissingCode(code: string | undefined): boolean {
  return code === 'ENOENT' || code === 'ENOTDIR'
}

function errnoCode(err: unknown): string {
  return (err as NodeJS.ErrnoException).code || 'unreadable'
}

class KeyFileCache {
  private readonly existsCache = new Map<string, boolean>()
  private readonly readCache = new Map<string, CachedRead>()
  private readonly resolveCache = new Map<string, string>()
  private readonly listedByKey = new Map<string, string>()

  cacheKey(path: string): string {
    return this.slot(path)
  }

  listedPath(path: string): string {
    const key = this.slot(path)
    return this.listedByKey.get(key) ?? path
  }

  private slot(path: string): string {
    const hit = this.resolveCache.get(path)
    if (hit) return hit
    const resolved = this.resolveKey(path)
    this.resolveCache.set(path, resolved.key)
    if (!this.listedByKey.has(resolved.key)) this.listedByKey.set(resolved.key, path)
    if (resolved.error) {
      this.readCache.set(resolved.key, { kind: 'unreadable', reason: resolved.error })
      this.existsCache.set(resolved.key, true)
    }
    return resolved.key
  }

  private resolveKey(path: string): { key: string; error?: string } {
    try {
      return { key: realpathSync.native(path) }
    } catch (err) {
      const code = errnoCode(err)
      if (!isMissingCode(code)) return { key: resolve(path), error: code }
      return this.missingKey(path)
    }
  }

  private missingKey(path: string): { key: string; error?: string } {
    const abs = resolve(path)
    let parent = dirname(abs)
    const rest = [basename(abs)]
    for (;;) {
      try {
        return { key: join(realpathSync.native(parent), ...rest) }
      } catch (err) {
        const code = errnoCode(err)
        if (!isMissingCode(code)) return { key: join(parent, ...rest), error: code }
        const next = dirname(parent)
        if (next === parent) return { key: abs }
        rest.unshift(basename(parent))
        parent = next
      }
    }
  }

  exists(path: string): boolean {
    const key = this.slot(path)
    const cachedRead = this.readCache.get(key)
    if (cachedRead?.kind === 'unreadable') return true
    if (cachedRead?.kind === 'missing') return false
    const hit = this.existsCache.get(key)
    if (hit !== undefined) return hit
    try {
      const value = existsSync(path)
      this.existsCache.set(key, value)
      return value
    } catch (err) {
      const unreadable = { kind: 'unreadable' as const, reason: errnoCode(err) }
      this.readCache.set(key, unreadable)
      this.existsCache.set(key, true)
      return true
    }
  }

  read(path: string): CachedRead {
    const key = this.slot(path)
    const hit = this.readCache.get(key)
    if (hit) return hit
    if (!this.exists(path)) {
      const missing = { kind: 'missing' as const }
      this.readCache.set(key, missing)
      return missing
    }
    try {
      const text = readFileSync(path, 'utf8')
      const ok = { kind: 'ok' as const, text }
      this.readCache.set(key, ok)
      this.existsCache.set(key, true)
      return ok
    } catch (err) {
      const code = errnoCode(err)
      if (isMissingCode(code)) {
        const missing = { kind: 'missing' as const }
        this.readCache.set(key, missing)
        this.existsCache.set(key, false)
        return missing
      }
      const unreadable = { kind: 'unreadable' as const, reason: code }
      this.readCache.set(key, unreadable)
      return unreadable
    }
  }

  text(path: string): string | null {
    const hit = this.read(path)
    return hit.kind === 'ok' ? hit.text : null
  }

  wasUnreadable(path: string): boolean {
    return this.readCache.get(this.slot(path))?.kind === 'unreadable'
  }

  unreadableReason(path: string): string | null {
    const hit = this.readCache.get(this.slot(path))
    return hit?.kind === 'unreadable' ? hit.reason : null
  }

  unreadableEntries(): Array<{ key: string; path: string; reason: string }> {
    const out: Array<{ key: string; path: string; reason: string }> = []
    for (const [key, hit] of this.readCache) {
      if (hit.kind === 'unreadable') {
        out.push({ key, path: this.listedByKey.get(key) ?? key, reason: hit.reason })
      }
    }
    return out
  }

  unreadablePaths(): string[] {
    return this.unreadableEntries().map((entry) => entry.path)
  }

  wasMissing(path: string): boolean {
    return this.readCache.get(this.slot(path))?.kind === 'missing'
  }

  missingEntries(): Array<{ key: string; path: string }> {
    const out: Array<{ key: string; path: string }> = []
    for (const [key, hit] of this.readCache) {
      if (hit.kind === 'missing') {
        out.push({ key, path: this.listedByKey.get(key) ?? key })
      }
    }
    return out
  }
}

interface RoleBlock {
  path: string
  reason: string
  missing: boolean
}

interface ConsoleReceiptSelection {
  current: ConsolePublicKey | null
  checkedCurrent: ConsolePublicKey | null
  priors: ConsolePublicKey[]
  legacyKeys: ConsolePublicKey[]
  configured: ConsolePublicKey[]
  error: string | null
  files: KeyFileCache
  roleBlock: RoleBlock | null
  unreadCurrent: RoleBlock | null
}

function readKeyIdSidecar(files: KeyFileCache, pemPath: string | null | undefined): string | null {
  if (!pemPath) return null
  const raw = files.text(`${pemPath}.keyid`)
  if (raw == null) return null
  const trimmed = raw.trim()
  return trimmed.length > 0 ? trimmed : null
}

function spkiDerFromPem(pem: string): Buffer | null {
  try {
    const key = createPublicKey(pem)
    if (key.asymmetricKeyType !== 'ed25519') return null
    return key.export({ type: 'spki', format: 'der' }) as Buffer
  } catch {
    return null
  }
}

function sameSpki(pem: string, ders: Buffer[]): boolean {
  const der = spkiDerFromPem(pem)
  return der != null && ders.some((d) => d.equals(der))
}

function readPublicMaterial(files: KeyFileCache, path: string): { path: string; pem: string } | null {
  if (!path) return null
  const pem = files.text(path)
  if (pem == null) return null
  if (/BEGIN PRIVATE KEY|BEGIN.*PRIVATE/.test(pem)) return null
  if (!/BEGIN PUBLIC KEY/.test(pem)) return null
  if (!spkiDerFromPem(pem)) return null
  return { path, pem }
}

function derivedPublicPath(privatePath: string | undefined): string[] {
  if (!privatePath) return []
  return [privatePath.replace(/\.pem$/i, '.pub.pem'), `${privatePath}.pub.pem`].filter((c) => c !== privatePath)
}

function expectedPublicPath(privatePath: string): string {
  return derivedPublicPath(privatePath)[0] ?? `${privatePath}.pub.pem`
}

function holdsEd25519PrivateKey(raw: string): boolean {
  try {
    const key = createPrivateKey(raw)
    return key.asymmetricKeyType === 'ed25519'
  } catch {
    return false
  }
}

function publicPemFromPrivateFile(files: KeyFileCache, privatePath: string): string | null {
  try {
    const raw = files.text(privatePath)
    if (raw == null) return null
    if (!holdsEd25519PrivateKey(raw)) return null
    const key = createPrivateKey(raw)
    const pem = createPublicKey(key).export({ type: 'spki', format: 'pem' }).toString()
    if (/BEGIN PRIVATE KEY|BEGIN.*PRIVATE/.test(pem)) return null
    return pem
  } catch {
    return null
  }
}

function signingFileProblem(files: KeyFileCache, signingPath: string, role: 'audit' | 'receipt'): string {
  const printed = toPrintedPath(signingPath)
  const hit = files.read(signingPath)
  if (hit.kind === 'ok' && !holdsEd25519PrivateKey(hit.text)) {
    return `the signing file ${printed} holds no private key; the verify command is not printed`
  }
  if (role === 'audit') {
    return 'no current audit public key: CONARIUM_AUDIT_SIGNING_KEY is set but its public half could not be read; the verify command is not printed'
  }
  return 'no current receipt public key: CONARIUM_RECEIPT_SIGNING_KEY is set but its public half could not be read; conarium-verify would get no --pubkey and exit 13'
}

function readExpectedPublicFiles(files: KeyFileCache, privatePath: string): void {
  const commandPath = expectedPublicPath(privatePath)
  files.read(commandPath)
  files.read(`${commandPath}.keyid`)
}

function materialFromPrivate(
  files: KeyFileCache,
  privatePath: string | undefined,
  keyIdHint: string | null | undefined,
  signingRole: 'audit' | 'receipt',
): ConsolePublicKey | null {
  if (!privatePath) return null
  const pem = publicPemFromPrivateFile(files, privatePath)
  if (!pem) return null
  const commandPath = expectedPublicPath(privatePath)
  const expectedKeyId = keyIdHint?.trim() || readKeyIdSidecar(files, privatePath)
  const fileHit = readPublicMaterial(files, commandPath)
  const fileDer = fileHit ? spkiDerFromPem(fileHit.pem) : null
  const computedDer = spkiDerFromPem(pem)
  const mismatch = Boolean(fileHit && (!fileDer || !computedDer || !fileDer.equals(computedDer)))
  return {
    path: fileHit && !mismatch ? commandPath : null,
    commandPath,
    pem,
    keyId: expectedKeyId,
    missingPubFile: !fileHit,
    mismatchPubFile: mismatch,
    holdsPrivate: true,
    expectedKeyId,
    pubFileExists: files.exists(commandPath),
    signingRole,
  }
}

function missingSignerKeyIdMessage(privatePath: string, keyIdEnv: string): string {
  return `the signing key has no keyId: set ${keyIdEnv} or create ${privatePath}.keyid; the verify command is not printed`
}

function firstReadableKey(keys: ConsolePublicKey[]): ConsolePublicKey | null {
  return keys.find((key) => Boolean(key.pem)) ?? keys[0] ?? null
}

function joinProblems(problems: string[]): string | null {
  if (problems.length === 0) return null
  return problems.map((problem) => endSentence(problem)).join(' ')
}

function unreadSigningFile(files: KeyFileCache, signingPath: string): RoleBlock {
  const listed = files.listedPath(signingPath)
  const hit = files.read(signingPath)
  if (hit.kind === 'missing') return { path: listed, reason: 'missing', missing: true }
  if (hit.kind === 'unreadable') return { path: listed, reason: hit.reason, missing: false }
  if (hit.kind === 'ok' && !holdsEd25519PrivateKey(hit.text)) {
    return { path: listed, reason: 'no-private-key', missing: false }
  }
  return {
    path: listed,
    reason: files.unreadableReason(signingPath) ?? 'missing',
    missing: files.wasMissing(signingPath),
  }
}

function currentAuditKey(
  files: KeyFileCache,
  auditListed: { keys: ConsolePublicKey[]; configured: ConsolePublicKey[] },
): { current: ConsolePublicKey | null; unreadCurrent: RoleBlock | null } {
  const signingPath = process.env.CONARIUM_AUDIT_SIGNING_KEY?.trim()
  if (signingPath) {
    const derived =
      auditListed.configured.find((key) => key.holdsPrivate && Boolean(key.pem)) ?? null
    if (derived) return { current: derived, unreadCurrent: null }
    return { current: null, unreadCurrent: unreadSigningFile(files, signingPath) }
  }
  return { current: firstReadableKey(auditListed.keys), unreadCurrent: null }
}

function keysOtherThan(keys: ConsolePublicKey[], current: ConsolePublicKey | null): ConsolePublicKey[] {
  if (!current) return keys
  return keys.filter((key) => key !== current)
}

function materialFromTrustPath(files: KeyFileCache, path: string): ConsolePublicKey {
  const hit = readPublicMaterial(files, path)
  const keyId = readKeyIdSidecar(files, path)
  return {
    path: hit?.path ?? null,
    commandPath: path,
    pem: hit?.pem ?? '',
    keyId,
    missingPubFile: !hit,
    mismatchPubFile: false,
    holdsPrivate: false,
    expectedKeyId: keyId,
    pubFileExists: files.exists(path),
    signingRole: null,
  }
}

function physicalFileId(files: KeyFileCache, path: string): string {
  try {
    const st = statSync(path)
    if (st.ino) return `ino:${st.dev}:${st.ino}`
  } catch {
    // A missing path is identified by the same real-path key the cache uses.
  }
  return `path:${files.cacheKey(path)}`
}

function nameExpectedPublicFile(files: KeyFileCache, privatePath: string): ConsolePublicKey {
  readExpectedPublicFiles(files, privatePath)
  return materialFromTrustPath(files, expectedPublicPath(privatePath))
}

function receiptRoleConfigured(): boolean {
  return parseReceiptTrustPubkeyPaths().length > 0 || Boolean(process.env.CONARIUM_RECEIPT_SIGNING_KEY?.trim())
}

function keyRepeatId(key: ConsolePublicKey): string {
  const der = key.pem ? spkiDerFromPem(key.pem) : null
  return `${der ? der.toString('hex') : `path:${resolve(key.commandPath)}`}\0${key.keyId ?? ''}`
}

function pushUniqueKey(out: ConsolePublicKey[], seen: Set<string>, key: ConsolePublicKey): void {
  const id = keyRepeatId(key)
  if (seen.has(id)) return
  seen.add(id)
  out.push(key)
}

function sameCommandPath(a: string, b: string): boolean {
  return resolve(a) === resolve(b)
}

function samePhysicalPath(files: KeyFileCache, a: string, b: string): boolean {
  return files.cacheKey(a) === files.cacheKey(b)
}

function listAuditKeys(files: KeyFileCache): {
  keys: ConsolePublicKey[]
  configured: ConsolePublicKey[]
  error: string | null
} {
  const signingPath = process.env.CONARIUM_AUDIT_SIGNING_KEY?.trim()
  const trustPaths = parseTrustPubkeyPaths()
  const keys: ConsolePublicKey[] = []
  const configured: ConsolePublicKey[] = []
  const seen = new Set<string>()
  let error: string | null = null
  if (signingPath) {
    const current = materialFromPrivate(
      files,
      signingPath,
      process.env.CONARIUM_AUDIT_KEY_ID?.trim(),
      'audit',
    )
    if (current) {
      configured.push(current)
      pushUniqueKey(keys, seen, current)
      if (!current.expectedKeyId) {
        error = missingSignerKeyIdMessage(signingPath, 'CONARIUM_AUDIT_KEY_ID')
      }
    } else {
      error = signingFileProblem(files, signingPath, 'audit')
      configured.push(nameExpectedPublicFile(files, signingPath))
    }
    for (const p of trustPaths) {
      const entry = materialFromTrustPath(files, p)
      configured.push(entry)
      if (current && samePhysicalPath(files, p, current.commandPath)) continue
      pushUniqueKey(keys, seen, entry)
    }
    return { keys, configured, error }
  }
  for (const p of trustPaths) {
    const entry = materialFromTrustPath(files, p)
    configured.push(entry)
    pushUniqueKey(keys, seen, entry)
  }
  return { keys, configured, error: null }
}

function collectAuditSpkis(auditKeys: ConsolePublicKey[]): Buffer[] {
  const out: Buffer[] = []
  for (const key of auditKeys) {
    const der = key.pem ? spkiDerFromPem(key.pem) : null
    if (der && !out.some((d) => d.equals(der))) out.push(der)
  }
  return out
}

function unreadAuditPublicFile(files: KeyFileCache, auditKeys: ConsolePublicKey[]): RoleBlock | null {
  const seen = new Set<string>()
  const consider = (path: string | undefined): RoleBlock | null => {
    if (!path) return null
    const key = files.cacheKey(path)
    if (seen.has(key)) return null
    seen.add(key)
    const hit = files.read(path)
    if (hit.kind === 'unreadable') {
      return { path: files.listedPath(path), reason: hit.reason, missing: false }
    }
    if (hit.kind === 'missing') {
      return { path: files.listedPath(path), reason: 'missing', missing: true }
    }
    return null
  }
  const signingPath = process.env.CONARIUM_AUDIT_SIGNING_KEY?.trim()
  const derivedAudit = signingPath
    ? auditKeys.find((key) => key.holdsPrivate && Boolean(key.pem) && Boolean(spkiDerFromPem(key.pem)))
    : undefined
  if (signingPath) {
    const blocked = consider(signingPath)
    if (blocked) return blocked
    if (!derivedAudit) {
      const raw = files.text(signingPath)
      if (raw != null && !holdsEd25519PrivateKey(raw)) {
        return { path: files.listedPath(signingPath), reason: 'no-private-key', missing: false }
      }
      return {
        path: files.listedPath(signingPath),
        reason: files.unreadableReason(signingPath) ?? 'missing',
        missing: files.wasMissing(signingPath),
      }
    }
  }
  for (const path of parseTrustPubkeyPaths()) {
    if (derivedAudit && samePhysicalPath(files, path, derivedAudit.commandPath)) continue
    const blocked = consider(path)
    if (blocked) return blocked
  }
  for (const key of auditKeys) {
    if (derivedAudit && key.holdsPrivate) continue
    if (derivedAudit && samePhysicalPath(files, key.commandPath, derivedAudit.commandPath)) continue
    const blocked = consider(key.commandPath)
    if (blocked) return blocked
  }
  if (signingPath && derivedAudit) {
    const pubPath = derivedAudit.commandPath
    files.read(pubPath)
  }
  return null
}

function keysShareClashingId(keys: ConsolePublicKey[]): string | null {
  const dersById = new Map<string, Buffer[]>()
  for (const key of keys) {
    if (!key.keyId) continue
    const der = key.pem ? spkiDerFromPem(key.pem) : null
    if (!der) continue
    const seen = dersById.get(key.keyId)
    if (!seen) {
      dersById.set(key.keyId, [der])
      continue
    }
    if (seen.some((prev) => !prev.equals(der))) return key.keyId
    if (!seen.some((prev) => prev.equals(der))) seen.push(der)
  }
  return null
}

function receiptAuditClash(receiptKeys: ConsolePublicKey[], auditKeys: ConsolePublicKey[]): string | null {
  for (const receipt of receiptKeys) {
    if (!receipt.keyId) continue
    const receiptDer = receipt.pem ? spkiDerFromPem(receipt.pem) : null
    if (!receiptDer) continue
    for (const audit of auditKeys) {
      if (audit.keyId !== receipt.keyId) continue
      const auditDer = audit.pem ? spkiDerFromPem(audit.pem) : null
      if (auditDer && !auditDer.equals(receiptDer)) return receipt.keyId
    }
  }
  return null
}

/**
 * One key-selection rule for the panel and the copy-paste verify command.
 * When CONARIUM_RECEIPT_SIGNING_KEY is set, its public half is the current
 * receipt key. Keys in CONARIUM_RECEIPT_TRUST_PUBKEYS are prior receipt keys
 * and follow it. Without a signing key, the first readable trust-list key
 * that is not the audit key is current. The audit key follows the same
 * rule: CONARIUM_AUDIT_SIGNING_KEY first, then CONARIUM_AUDIT_TRUST_PUBKEYS.
 * Without a receipt role, those audit keys are the --pubkey list. With a
 * receipt role, every audit key is its own --legacy-pubkey, current first.
 * A repeat is dropped only when both SPKI and keyId match.
 */
function selectConsoleReceiptKeysOnce(files: KeyFileCache): ConsoleReceiptSelection {
  const auditListed = listAuditKeys(files)
  const auditKeys = auditListed.keys
  const receiptRole = receiptRoleConfigured()
  if (!receiptRole) {
    const clash = keysShareClashingId(auditListed.configured)
    const selected = currentAuditKey(files, auditListed)
    const problems: string[] = []
    if (clash) {
      problems.push(
        `two audit keys share keyId "${clash}" but are different keys; the verify command is not printed`,
      )
    }
    if (auditListed.error) problems.push(auditListed.error)
    return {
      current: selected.current,
      checkedCurrent: selected.current,
      priors: keysOtherThan(auditKeys, selected.current),
      legacyKeys: [],
      configured: auditListed.configured,
      error: joinProblems(problems),
      files,
      roleBlock: null,
      unreadCurrent: selected.unreadCurrent,
    }
  }

  const auditDers = collectAuditSpkis(auditKeys)
  const signingPath = process.env.CONARIUM_RECEIPT_SIGNING_KEY?.trim()
  const receiptConfigured: ConsolePublicKey[] = []
  const receiptTrustEntries = parseReceiptTrustPubkeyPaths().map((p) => materialFromTrustPath(files, p))
  const trustKeys = receiptTrustEntries.filter((key) => !key.pem || !sameSpki(key.pem, auditDers))

  let current: ConsolePublicKey | null = null
  let receiptProblem: string | null = null
  let unreadCurrent: RoleBlock | null = null

  if (signingPath) {
    current = materialFromPrivate(
      files,
      signingPath,
      process.env.CONARIUM_RECEIPT_KEY_ID?.trim(),
      'receipt',
    )
    if (current) receiptConfigured.push(current)
    if (!current) {
      receiptProblem = signingFileProblem(files, signingPath, 'receipt')
      receiptConfigured.push(nameExpectedPublicFile(files, signingPath))
      unreadCurrent = unreadSigningFile(files, signingPath)
    } else if (!current.expectedKeyId) {
      receiptProblem = missingSignerKeyIdMessage(signingPath, 'CONARIUM_RECEIPT_KEY_ID')
    } else if (sameSpki(current.pem, auditDers)) {
      current = null
      receiptProblem =
        'no current receipt public key: the receipt signing key is the audit key; conarium-verify would get no --pubkey and exit 13'
    }
  } else {
    current = trustKeys.find((key) => Boolean(key.pem)) ?? trustKeys[0] ?? null
    if (!current) {
      receiptProblem =
        'no current receipt public key remains for --pubkey; the trust list holds only the audit key, so conarium-verify would exit 13'
    }
  }
  receiptConfigured.push(...receiptTrustEntries)

  const priors: ConsolePublicKey[] = []
  const seen = new Set<string>()
  if (current) seen.add(keyRepeatId(current))
  for (const key of trustKeys) {
    if (current && sameCommandPath(key.commandPath, current.commandPath) && keyRepeatId(key) === keyRepeatId(current)) {
      continue
    }
    pushUniqueKey(priors, seen, key)
  }

  const problems: string[] = []
  const receiptClash = keysShareClashingId(receiptConfigured)
  if (receiptClash) {
    problems.push(
      `two receipt keys share keyId "${receiptClash}" but are different keys; the verify command is not printed`,
    )
  }
  const auditClash = keysShareClashingId(auditListed.configured)
  if (auditClash) {
    problems.push(
      `two audit keys share keyId "${auditClash}" but are different keys; the verify command is not printed`,
    )
  }
  const cross = receiptAuditClash(receiptConfigured, auditListed.configured)
  if (cross) {
    problems.push(
      `an audit key and a receipt key share keyId "${cross}" but are different keys; the verify command is not printed`,
    )
  }
  if (auditListed.error) problems.push(auditListed.error)
  if (receiptProblem) problems.push(receiptProblem)

  const currentDer = current ? spkiDerFromPem(current.pem) : null
  const legacyKeys = currentDer
    ? auditKeys.filter((key) => {
        const der = key.pem ? spkiDerFromPem(key.pem) : null
        return !der || !der.equals(currentDer)
      })
    : auditKeys
  const roleBlock = unreadAuditPublicFile(files, auditKeys)
  const checkedCurrent = current
  if (roleBlock) current = null
  return {
    current,
    checkedCurrent,
    priors,
    legacyKeys,
    configured: [...receiptConfigured, ...auditListed.configured],
    error: joinProblems(problems),
    files,
    roleBlock,
    unreadCurrent,
  }
}

export function selectConsoleReceiptKeys(): {
  current: ConsolePublicKey | null
  priors: ConsolePublicKey[]
  legacyKeys: ConsolePublicKey[]
  error: string | null
} {
  const { current, priors, legacyKeys, error } = selectConsoleReceiptKeysOnce(new KeyFileCache())
  return { current, priors, legacyKeys, error }
}

function captionFromSelection(selection: ConsoleReceiptSelection): string {
  if (selection.roleBlock) {
    if (selection.roleBlock.missing) {
      return `The receipt key's role could not be checked because ${selection.roleBlock.path} is missing.`
    }
    if (selection.roleBlock.reason === 'no-private-key') {
      return `The receipt key's role could not be checked because ${selection.roleBlock.path} holds no private key.`
    }
    return `The receipt key's role could not be checked because ${selection.roleBlock.path} cannot be read (${selection.roleBlock.reason}).`
  }
  if (!selection.current && selection.unreadCurrent) {
    const unread = selection.unreadCurrent
    if (unread.missing) {
      return `The current receipt key could not be read because ${unread.path} is missing.`
    }
    if (unread.reason === 'no-private-key') {
      return `The current receipt key could not be read because ${unread.path} holds no private key.`
    }
    return `The current receipt key could not be read because ${unread.path} cannot be read (${unread.reason}).`
  }
  const { current, files } = selection
  if (current?.missingPubFile) {
    const reason = files.unreadableReason(current.commandPath)
    if (reason) {
      return `Current receipt key (${current.commandPath} cannot be read (${reason}))`
    }
    if (current.pubFileExists) {
      return `Current receipt key (${current.commandPath} is not an Ed25519 public key)`
    }
    return `Current receipt key (the ${current.commandPath} file is missing)`
  }
  if (current?.mismatchPubFile) {
    return `Current receipt key (${current.commandPath} does not match the signing key)`
  }
  return 'Current receipt key'
}

/**
 * Public PEM only. Never returns a private key block.
 * A caller that needs the PEM, the caption and the command together uses consoleReceiptView().
 */
export function publicPemForPanel(): string | null {
  return selectConsoleReceiptKeysOnce(new KeyFileCache()).current?.pem || null
}

/**
 * Caption for the panel key. Names the current receipt key, and a missing or stale .pub.pem.
 * A caller that needs the PEM, the caption and the command together uses consoleReceiptView().
 */
export function panelPublicKeyCaption(): string {
  return captionFromSelection(selectConsoleReceiptKeysOnce(new KeyFileCache()))
}

export function tailPinFromReceipts(
  receipts: Array<{ chain?: { hash?: string } }>,
): { count: number; lastHash: string } | null {
  if (!receipts.length) return null
  const hash = receipts[receipts.length - 1]?.chain?.hash
  if (typeof hash !== 'string' || !hash) return null
  return { count: receipts.length, lastHash: hash }
}

function toPrintedPath(path: string): string {
  return process.platform === 'win32' ? path.replace(/\\/g, '/') : path
}

const UNSAFE_PATH_CHARS = /["\u201C\u201D\u201E$`%!\r\n]/

function pathRenameReason(path: string): string | null {
  if (UNSAFE_PATH_CHARS.test(path) || (process.platform !== 'win32' && path.includes('\\'))) {
    return `rename ${toPrintedPath(path)}: the path holds a character the printed verify command cannot quote safely`
  }
  return null
}

function quoteCommandPath(path: string): string {
  const printed = toPrintedPath(path)
  if (/^[A-Za-z0-9._\-/:]+$/.test(printed)) return printed
  return `"${printed}"`
}

/**
 * Relative to the console working directory when the sink is inside it, so
 * the operator can paste the line where the console was started. Absolute
 * otherwise, so a sink in another directory is not reduced to a basename.
 */
function sinkArgForCommand(sink: string | null): string {
  if (!sink) return 'conarium-receipts.jsonl'
  const abs = isAbsolute(sink) ? resolve(sink) : resolve(process.cwd(), sink)
  const rel = relative(process.cwd(), abs)
  let printed = rel && !rel.startsWith('..') && !isAbsolute(rel) ? rel : abs
  if (!isAbsolute(printed) && printed.startsWith('-')) printed = `./${printed}`
  return printed
}

interface SigningExpectation {
  pem: string
  derHex: string
  keyId: string | null
  role: 'audit' | 'receipt' | null
}

interface MergedPublicFile {
  commandPath: string
  holdsPrivate: boolean
  pem: string
  signingKeyIds: string[]
  sidecarPaths: string[]
  expectations: SigningExpectation[]
  conflict: boolean
  roles: Array<'audit' | 'receipt'>
}

function expectationDerHex(pem: string): string {
  const der = pem ? spkiDerFromPem(pem) : null
  return der ? der.toString('hex') : `pem:${pem.trim()}`
}

function mergeNamedPublicFiles(files: KeyFileCache, keys: ConsolePublicKey[]): MergedPublicFile[] {
  const groups = new Map<
    string,
    MergedPublicFile & { sidecarSlots: Set<string>; expectationKeys: Set<string> }
  >()
  for (const key of keys) {
    const pemSlot = physicalFileId(files, key.commandPath)
    let group = groups.get(pemSlot)
    if (!group) {
      group = {
        commandPath: files.listedPath(key.commandPath),
        holdsPrivate: false,
        pem: '',
        signingKeyIds: [],
        sidecarPaths: [],
        expectations: [],
        conflict: false,
        roles: [],
        sidecarSlots: new Set<string>(),
        expectationKeys: new Set<string>(),
      }
      groups.set(pemSlot, group)
    }
    if (key.holdsPrivate) {
      group.holdsPrivate = true
      if (key.pem && !group.pem) group.pem = key.pem
      const derHex = expectationDerHex(key.pem)
      const role = key.signingRole ?? null
      const expectationKey = `${derHex}\0${key.expectedKeyId ?? ''}\0${role ?? ''}`
      if (!group.expectationKeys.has(expectationKey)) {
        group.expectationKeys.add(expectationKey)
        group.expectations.push({
          pem: key.pem,
          derHex,
          keyId: key.expectedKeyId,
          role,
        })
      }
      if (key.expectedKeyId && !group.signingKeyIds.includes(key.expectedKeyId)) {
        group.signingKeyIds.push(key.expectedKeyId)
      }
      if (role && !group.roles.includes(role)) group.roles.push(role)
    } else if (!group.pem && key.pem) {
      group.pem = key.pem
    }
    const sidecarPath = `${key.commandPath}.keyid`
    const sidecarSlot = physicalFileId(files, sidecarPath)
    if (!group.sidecarSlots.has(sidecarSlot)) {
      group.sidecarSlots.add(sidecarSlot)
      group.sidecarPaths.push(sidecarPath)
    }
  }
  return [...groups.values()]
    .map(({ sidecarSlots: _sidecarSlots, expectationKeys: _expectationKeys, ...group }) => {
      const ders = new Set(group.expectations.map((item) => item.derHex).filter(Boolean))
      const keyIds = new Set(
        group.expectations.map((item) => item.keyId).filter((item): item is string => Boolean(item)),
      )
      return {
        ...group,
        signingKeyIds: [...group.signingKeyIds].sort(),
        sidecarPaths: [...group.sidecarPaths].sort((a, b) =>
          physicalFileId(files, a).localeCompare(physicalFileId(files, b)),
        ),
        expectations: [...group.expectations].sort((a, b) =>
          `${a.role ?? ''}\0${a.derHex}\0${a.keyId ?? ''}`.localeCompare(
            `${b.role ?? ''}\0${b.derHex}\0${b.keyId ?? ''}`,
          ),
        ),
        roles: [...group.roles].sort(),
        conflict: ders.size > 1 || keyIds.size > 1,
      }
    })
    .sort((a, b) => physicalFileId(files, a.commandPath).localeCompare(physicalFileId(files, b.commandPath)))
}

function bindingConflictSentence(group: MergedPublicFile): string {
  const printedPub = toPrintedPath(group.commandPath)
  if (group.roles.length >= 2) {
    return `${printedPub} is expected by the ${group.roles[0]} signing key and the ${group.roles[1]} signing key, and those expectations cannot all hold`
  }
  return `${printedPub} is expected by more than one signing key, and those expectations cannot all hold`
}

function publicFileFixes(
  files: KeyFileCache,
  group: MergedPublicFile,
): {
  reasons: string[]
  writes: Array<{ path: string; content: string }>
  unreadable: boolean
  missing: boolean
  unreadableKeys: string[]
} {
  const reasons: string[] = []
  const writes: Array<{ path: string; content: string }> = []
  const unreadableKeys: string[] = []
  const pubPath = group.commandPath
  const printedPub = toPrintedPath(pubPath)
  const hit = readPublicMaterial(files, pubPath)
  let unreadable = files.wasUnreadable(pubPath)
  let missing = false
  const pubReason = files.unreadableReason(pubPath)
  const expectedPem = group.expectations[0]?.pem || group.pem

  if (group.conflict) reasons.push(bindingConflictSentence(group))

  if (!hit) {
    if (pubReason) {
      reasons.push(`${printedPub} cannot be read (${pubReason})`)
      unreadableKeys.push(files.cacheKey(pubPath))
    } else {
      reasons.push(
        files.exists(pubPath)
          ? `${printedPub} is not an Ed25519 public key`
          : `${printedPub} is missing or is not an Ed25519 public key`,
      )
      if (!files.exists(pubPath)) missing = true
    }
    if (!group.conflict && group.holdsPrivate && expectedPem) {
      writes.push({ path: printedPub, content: expectedPem.replace(/\s+$/, '') })
    }
  } else if (!group.conflict && group.holdsPrivate) {
    const fileDer = spkiDerFromPem(hit.pem)
    const computedDer = spkiDerFromPem(expectedPem)
    if (!fileDer || !computedDer || !fileDer.equals(computedDer)) {
      reasons.push(`${printedPub} does not match the signing key`)
      writes.push({ path: printedPub, content: expectedPem.replace(/\s+$/, '') })
    }
  }

  return { reasons, writes, unreadable, missing, unreadableKeys }
}

interface SidecarBinding {
  paths: string[]
  keyIds: string[]
  roles: Array<'audit' | 'receipt'>
  pemConflict: boolean
}

function collectSidecarBindings(
  files: KeyFileCache,
  keys: ConsolePublicKey[],
  groups: MergedPublicFile[],
): SidecarBinding[] {
  const conflictedPems = new Set(
    groups.filter((group) => group.conflict).map((group) => physicalFileId(files, group.commandPath)),
  )
  const pemExpectations = new Map<
    string,
    { keyIds: Set<string>; roles: Set<'audit' | 'receipt'> }
  >()
  for (const key of keys) {
    if (!key.holdsPrivate) continue
    const pemId = physicalFileId(files, key.commandPath)
    let expected = pemExpectations.get(pemId)
    if (!expected) {
      expected = { keyIds: new Set<string>(), roles: new Set<'audit' | 'receipt'>() }
      pemExpectations.set(pemId, expected)
    }
    if (key.expectedKeyId) expected.keyIds.add(key.expectedKeyId)
    if (key.signingRole) expected.roles.add(key.signingRole)
  }
  const byId = new Map<
    string,
    { paths: string[]; keyIds: Set<string>; roles: Set<'audit' | 'receipt'>; pemConflict: boolean }
  >()
  for (const key of keys) {
    const sidecar = `${key.commandPath}.keyid`
    const id = physicalFileId(files, sidecar)
    let binding = byId.get(id)
    if (!binding) {
      binding = { paths: [], keyIds: new Set<string>(), roles: new Set<'audit' | 'receipt'>(), pemConflict: false }
      byId.set(id, binding)
    }
    if (!binding.paths.includes(sidecar)) binding.paths.push(sidecar)
    const pemId = physicalFileId(files, key.commandPath)
    if (conflictedPems.has(pemId)) binding.pemConflict = true
    const expected = pemExpectations.get(pemId)
    if (!expected) continue
    for (const keyId of expected.keyIds) binding.keyIds.add(keyId)
    for (const role of expected.roles) binding.roles.add(role)
  }
  return [...byId.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, binding]) => ({
      paths: [...binding.paths].sort((a, b) => a.localeCompare(b)),
      keyIds: [...binding.keyIds].sort(),
      roles: [...binding.roles].sort(),
      pemConflict: binding.pemConflict,
    }))
}

function sidecarConflictSentence(binding: SidecarBinding): string {
  const printed = toPrintedPath(binding.paths[0] ?? '')
  if (binding.roles.length >= 2) {
    return `${printed} is expected by the ${binding.roles[0]} signing key and the ${binding.roles[1]} signing key, and those expectations cannot all hold`
  }
  return `${printed} is expected by more than one signing key, and those expectations cannot all hold`
}

function sidecarFixes(
  files: KeyFileCache,
  bindings: SidecarBinding[],
): {
  reasons: string[]
  writes: Array<{ path: string; content: string }>
  unreadable: boolean
  missing: boolean
  unreadableKeys: string[]
} {
  const reasons: string[] = []
  const writes: Array<{ path: string; content: string }> = []
  const unreadableKeys: string[] = []
  let unreadable = false
  let missing = false
  for (const binding of bindings) {
    const sidecar = binding.paths[0] ?? ''
    const printedSidecar = toPrintedPath(sidecar)
    const conflict = binding.keyIds.length > 1
    let sid: string | null = null
    let sawContent = false
    for (const path of binding.paths) {
      const sidRaw = files.text(path)
      const sidecarReason = files.unreadableReason(path)
      if (sidecarReason) {
        unreadable = true
        reasons.push(`${toPrintedPath(path)} keyId sidecar cannot be read (${sidecarReason})`)
        unreadableKeys.push(files.cacheKey(path))
        continue
      }
      if (sidRaw != null && sidRaw.trim().length > 0) {
        sawContent = true
        if (sid == null) sid = sidRaw.trim()
      }
    }
    if (!sawContent) {
      const sidecarReason = files.unreadableReason(sidecar)
      if (!sidecarReason) {
        missing = true
        reasons.push(`${printedSidecar} is missing or empty`)
      }
    }
    if (conflict) {
      reasons.push(sidecarConflictSentence(binding))
      continue
    }
    if (binding.pemConflict) continue
    const writeId = binding.keyIds[0]
    if (!writeId) continue
    if (!sid) {
      if (!files.unreadableReason(sidecar)) writes.push({ path: printedSidecar, content: writeId })
    } else if (sid !== writeId) {
      reasons.push(`${printedSidecar} names ${sid}; write ${writeId}`)
      writes.push({ path: printedSidecar, content: writeId })
    }
  }
  return { reasons, writes, unreadable, missing, unreadableKeys }
}

function collapseWritesByPhysicalFile(
  files: KeyFileCache,
  writes: Array<{ path: string; content: string }>,
): { writes: Array<{ path: string; content: string }>; reasons: string[] } {
  const groups = new Map<string, { paths: string[]; contents: Set<string> }>()
  for (const file of writes) {
    const id = physicalFileId(files, file.path)
    let group = groups.get(id)
    if (!group) {
      group = { paths: [], contents: new Set<string>() }
      groups.set(id, group)
    }
    if (!group.paths.includes(file.path)) group.paths.push(file.path)
    group.contents.add(file.content)
  }
  const collapsed: Array<{ path: string; content: string }> = []
  const reasons: string[] = []
  for (const id of [...groups.keys()].sort()) {
    const group = groups.get(id)
    if (!group) continue
    const path = [...group.paths].sort((a, b) => a.localeCompare(b))[0] ?? ''
    if (group.contents.size > 1) {
      reasons.push(`${path} cannot take two different contents`)
      continue
    }
    const content = [...group.contents][0]
    if (path && content) collapsed.push({ path, content })
  }
  return { writes: collapsed, reasons }
}

const UNREADABLE_WAY_OUT =
  'Make the file readable, or remove the entry from the trust list if it is no longer needed, keeping every key that older receipts still need.'

const MISSING_WAY_OUT =
  'Restore the file, or remove the entry from the trust list if it is no longer needed, keeping every key that older receipts still need.'

function endSentence(text: string): string {
  const trimmed = text.trimEnd()
  if (!trimmed) return trimmed
  return /[.!?]$/.test(trimmed) ? trimmed : `${trimmed}.`
}

function unreadableFileClause(path: string, reason: string): string {
  const printed = toPrintedPath(path)
  if (printed.endsWith('.keyid') || path.endsWith('.keyid')) {
    return `${printed} keyId sidecar cannot be read (${reason})`
  }
  return `${printed} cannot be read (${reason})`
}

function isConfiguredSigningPath(files: KeyFileCache, path: string): boolean {
  const audit = process.env.CONARIUM_AUDIT_SIGNING_KEY?.trim()
  const receipt = process.env.CONARIUM_RECEIPT_SIGNING_KEY?.trim()
  return Boolean(
    (audit && samePhysicalPath(files, path, audit)) || (receipt && samePhysicalPath(files, path, receipt)),
  )
}

function missingFileClause(files: KeyFileCache, path: string): string {
  const printed = toPrintedPath(path)
  if (printed.endsWith('.keyid') || path.endsWith('.keyid')) {
    return `${printed} keyId sidecar is missing or empty`
  }
  if (isConfiguredSigningPath(files, path)) {
    return `${printed} is missing or is not an Ed25519 private key`
  }
  return `${printed} is missing or is not an Ed25519 public key`
}

function formatUnreadyMessage(
  reasons: string[],
  unreadable: boolean,
  missing: boolean,
  blocks: string,
): string {
  const head = endSentence(
    `The verify command is not printed until these key files are ready: ${reasons.join('; ')}`,
  )
  const ways: string[] = []
  if (unreadable) ways.push(UNREADABLE_WAY_OUT)
  if (missing) ways.push(MISSING_WAY_OUT)
  const wayOut = ways.length > 0 ? ` ${ways.join(' ')}` : ''
  return `${head}${wayOut}${blocks ? `\n${blocks}` : '\n'}`
}

export function readinessMessageForNamedKeyFiles(
  keys: Array<{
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
  }>,
): string | null {
  return fileReadinessMessage(new KeyFileCache(), keys)
}

function fileReadinessMessage(files: KeyFileCache, keys: ConsolePublicKey[]): string | null {
  const reasons: string[] = []
  const writes: Array<{ path: string; content: string }> = []
  const named = new Set<string>()
  const namedUnreadable = new Set<string>()
  let unreadable = false
  let missing = false
  const groups = mergeNamedPublicFiles(files, keys)
  const sidecarBindings = collectSidecarBindings(files, keys, groups)
  for (const group of groups) {
    named.add(files.cacheKey(group.commandPath))
    named.add(physicalFileId(files, group.commandPath))
    for (const sidecar of group.sidecarPaths) {
      named.add(files.cacheKey(sidecar))
      named.add(physicalFileId(files, sidecar))
    }
    const fix = publicFileFixes(files, group)
    reasons.push(...fix.reasons)
    unreadable = unreadable || fix.unreadable
    missing = missing || fix.missing
    writes.push(...fix.writes)
    for (const key of fix.unreadableKeys) namedUnreadable.add(key)
  }
  const sidecarFix = sidecarFixes(files, sidecarBindings)
  reasons.push(...sidecarFix.reasons)
  unreadable = unreadable || sidecarFix.unreadable
  missing = missing || sidecarFix.missing
  writes.push(...sidecarFix.writes)
  for (const key of sidecarFix.unreadableKeys) namedUnreadable.add(key)
  const collapsed = collapseWritesByPhysicalFile(files, writes)
  reasons.push(...collapsed.reasons)
  for (const entry of files.unreadableEntries()) {
    if (namedUnreadable.has(entry.key)) continue
    unreadable = true
    reasons.push(unreadableFileClause(entry.path, entry.reason))
    namedUnreadable.add(entry.key)
  }
  for (const entry of files.missingEntries()) {
    if (named.has(entry.key) || named.has(physicalFileId(files, entry.path))) continue
    missing = true
    reasons.push(missingFileClause(files, entry.path))
  }
  if (reasons.length === 0) return null
  const blocks = collapsed.writes.map((file) => `FILE ${file.path}\n${file.content}\nEND FILE`).join('\n')
  return formatUnreadyMessage(reasons, unreadable, missing, blocks)
}

function verifyCommandFromSelection(
  selection: ConsoleReceiptSelection,
  sink: string | null,
  pin?: { count: number; lastHash: string } | null,
): string {
  const { current, checkedCurrent, priors, legacyKeys, configured, error, files } = selection
  const named = configured.length > 0
    ? configured
    : checkedCurrent
      ? [checkedCurrent, ...priors, ...legacyKeys]
      : [...priors, ...legacyKeys]
  const filesNotReady = fileReadinessMessage(files, named)
  const unread = files.unreadableEntries()
  const missingLeft = files.missingEntries()
  const fallbackUnready =
    unread.length > 0 || missingLeft.length > 0
      ? formatUnreadyMessage(
          [
            ...unread.map((entry) => unreadableFileClause(entry.path, entry.reason)),
            ...missingLeft.map((entry) => missingFileClause(files, entry.path)),
          ],
          unread.length > 0,
          missingLeft.length > 0,
          '',
        )
      : null
  const blockedFiles = filesNotReady ?? fallbackUnready
  if (error || blockedFiles || unread.length > 0) {
    const parts: string[] = []
    if (error) parts.push(endSentence(error))
    if (blockedFiles) parts.push(blockedFiles.trimEnd())
    if (parts.length > 0) return parts.join(' ')
  }
  if (!current) {
    return 'no signing key is configured; set CONARIUM_RECEIPT_SIGNING_KEY or CONARIUM_AUDIT_SIGNING_KEY, or a trust list in CONARIUM_RECEIPT_TRUST_PUBKEYS or CONARIUM_AUDIT_TRUST_PUBKEYS'
  }

  const fileArg = sinkArgForCommand(sink)
  const paths = [fileArg, current.commandPath, ...priors.map((k) => k.commandPath), ...legacyKeys.map((k) => k.commandPath)]
  for (const p of paths) {
    const rename = pathRenameReason(p)
    if (rename) return rename
  }

  let cmd = `npx conarium-verify ${quoteCommandPath(fileArg)} --pubkey ${quoteCommandPath(current.commandPath)}`
  for (const prior of priors) {
    cmd += ` --pubkey ${quoteCommandPath(prior.commandPath)}`
  }
  for (const legacy of legacyKeys) {
    cmd += ` --legacy-pubkey ${quoteCommandPath(legacy.commandPath)}`
  }
  if (pin && pin.count > 0 && pin.lastHash) {
    cmd += ` --expect-count ${pin.count} --expect-last-hash ${pin.lastHash}`
  }
  return cmd
}

/**
 * Copy-paste verify line. Mixed chains need the receipt key and every audit key.
 * A caller that needs the PEM, the caption and the command together uses consoleReceiptView().
 */
export function verifyCommandFor(
  sink: string | null,
  pin?: { count: number; lastHash: string } | null,
): string {
  return verifyCommandFromSelection(selectConsoleReceiptKeysOnce(new KeyFileCache()), sink, pin)
}

/** Panel PEM, caption and verify command from one reading of each key file. */
export function consoleReceiptView(
  sink: string | null,
  pin?: { count: number; lastHash: string } | null,
): { publicKey: string | null; publicKeyCaption: string; verify: string } {
  const selection = selectConsoleReceiptKeysOnce(new KeyFileCache())
  return {
    publicKey: selection.current?.pem || null,
    publicKeyCaption: captionFromSelection(selection),
    verify: verifyCommandFromSelection(selection, sink, pin),
  }
}
