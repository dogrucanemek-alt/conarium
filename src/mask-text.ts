/**
 * Shared PII/secret masking pipeline. Audit args, error text, and (later)
 * reason/target/governance all go through this — one copy, not three.
 */
import { normalizePiiText } from './pii_normalize.js'
import { resolveScanCharCap } from './digit_pii.js'
import type { CompiledCustomPattern } from './custom_patterns.js'
import type { DetectorToggles } from './types.js'
import { apply, detect, type Span, type SpanClass } from './mask/core.js'
import { beltCover } from './mask/belt.js'
import { maskNumericPii } from './mask/legacy_0254/digit_pii.js'
import { ibanMod97Ok, looksLikeIban, maskIbansInText, normalizeIban } from './mask/legacy_0254/iban.js'
import { maskSensitiveText as legacyMaskSensitiveText } from './mask/legacy_0254/legacy_mask_text.js'
import { detectSpeechSpans } from './mask/speech.js'

export interface MaskTextOptions {
  scanCharCap?: number
  detectors?: DetectorToggles
  customPatterns?: CompiledCustomPattern[]
}

export const SECRET_VALUE_RE =
  /\b(?:sk-[A-Za-z0-9]{12,}|sk_live_[A-Za-z0-9]{6,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{8,}|eyJ[A-Za-z0-9._-]{20,})\b/g

export function maskSecretShapedValues(text: string, token = '[MASKED_SECRET]'): string {
  SECRET_VALUE_RE.lastIndex = 0
  return text.replace(SECRET_VALUE_RE, token)
}

const SECRET = '[MASKED_SECRET]'
const PII = '[MASKED_PII]'

export interface MaskFieldOptions extends MaskTextOptions {
  pipeline: 'text' | 'governance' | 'speech'
  column?: string
  maskLabelledNames?: boolean
  only?: readonly SpanClass[]
}

function tokenTier(token: string): number {
  if (token === SECRET) return 0
  if (token === PII) return 1
  return 2
}

function preferToken(
  left: string | undefined,
  right: string | undefined,
  rules: readonly { label: string }[],
): string | undefined {
  if (!left) return right
  if (!right) return left
  const a = tokenTier(left)
  const b = tokenTier(right)
  if (a !== b) return a < b ? left : right
  if (a < 2) return left
  const ia = rules.findIndex((rule) => rule.label === left)
  const ib = rules.findIndex((rule) => rule.label === right)
  if (ia < 0) return ib < 0 ? left : right
  if (ib < 0) return left
  return ia <= ib ? left : right
}

function legacySpan(start: number, end: number): Span {
  return {
    start,
    end,
    cls: 'legacy',
    token: PII,
    source: 'belt',
  } as unknown as Span
}

/** Belt ranges carry no token. Only the part a core span does not already cover enters as PII. */
function beltOnlySpans(core: readonly Span[], belt: readonly { start: number; end: number }[]): Span[] {
  const raw: { start: number; end: number }[] = []
  for (let i = 0; i < core.length; i++) {
    const sp = core[i]
    if (sp.end > sp.start) raw.push({ start: sp.start, end: sp.end })
  }
  raw.sort((a, b) => a.start - b.start || a.end - b.end)
  const merged: { start: number; end: number }[] = []
  for (let i = 0; i < raw.length; i++) {
    const iv = raw[i]
    const cur = merged[merged.length - 1]
    if (!cur || iv.start > cur.end) merged.push({ start: iv.start, end: iv.end })
    else if (iv.end > cur.end) cur.end = iv.end
  }

  const ordered = unionBelt(beltByStart(belt))
  const out: Span[] = []
  // `head` only moves forward. Belt ranges are in start order, so an interval
  // that ended before this range cannot meet a later one.
  let head = 0
  for (let b = 0; b < ordered.length; b++) {
    const sp = ordered[b]
    if (sp.end <= sp.start) continue
    while (head < merged.length && merged[head].end <= sp.start) head++
    let cursor = sp.start
    for (let k = head; k < merged.length; k++) {
      const iv = merged[k]
      if (iv.start >= sp.end) break
      if (iv.start > cursor) out.push(legacySpan(cursor, Math.min(iv.start, sp.end)))
      if (iv.end > cursor) cursor = iv.end
      if (cursor >= sp.end) break
    }
    if (cursor < sp.end) out.push(legacySpan(cursor, sp.end))
  }
  return out
}

// Widest ranges of an ambiguous mask overlap. Cut the gaps once, on the
// union, or each range rebuilds the same gaps and the piece count squares.
function unionBelt(
  ordered: readonly { start: number; end: number }[],
): readonly { start: number; end: number }[] {
  for (let i = 1; i < ordered.length; i++) {
    if (ordered[i].start < ordered[i - 1].end) return mergeBelt(ordered)
  }
  return ordered
}

function mergeBelt(
  ordered: readonly { start: number; end: number }[],
): { start: number; end: number }[] {
  const merged: { start: number; end: number }[] = []
  for (let i = 0; i < ordered.length; i++) {
    const sp = ordered[i]
    if (sp.end <= sp.start) continue
    const cur = merged[merged.length - 1]
    if (cur && sp.start < cur.end) {
      if (sp.end > cur.end) cur.end = sp.end
    } else {
      merged.push({ start: sp.start, end: sp.end })
    }
  }
  return merged
}

function beltByStart(
  belt: readonly { start: number; end: number }[],
): readonly { start: number; end: number }[] {
  for (let i = 1; i < belt.length; i++) {
    if (belt[i].start < belt[i - 1].start) {
      const copy = belt.slice()
      copy.sort((a, b) => a.start - b.start)
      return copy
    }
  }
  return belt
}

function ownByClass(src: Record<string, number> | undefined): Record<string, number> {
  const bag: Record<string, number> = Object.create(null)
  if (!src) return bag
  for (const key of Object.keys(src)) {
    const n = src[key]
    if (typeof n !== 'number' || !(n > 0)) continue
    Object.defineProperty(bag, key, {
      value: n,
      writable: true,
      enumerable: true,
      configurable: true,
    })
  }
  return bag
}

function emptyBag(): Record<string, number> {
  return Object.create(null)
}

function addCount(bag: Record<string, number>, key: string, n = 1): void {
  if (!(n > 0)) return
  const prev = Object.prototype.hasOwnProperty.call(bag, key) ? bag[key] : 0
  Object.defineProperty(bag, key, {
    value: prev + n,
    writable: true,
    enumerable: true,
    configurable: true,
  })
}

function countClasses(spans: readonly Span[]): Record<string, number> {
  const bag = emptyBag()
  for (let i = 0; i < spans.length; i++) {
    if (spans[i].end > spans[i].start) addCount(bag, spans[i].cls)
  }
  return bag
}

function countMasked(core: readonly Span[], beltOnly: readonly Span[]): Record<string, number> {
  const bag = emptyBag()
  for (let i = 0; i < core.length; i++) {
    if (core[i].end > core[i].start) addCount(bag, core[i].cls)
  }
  for (let i = 0; i < beltOnly.length; i++) {
    if (beltOnly[i].end > beltOnly[i].start) addCount(bag, 'unclassified')
  }
  return bag
}

function wholeMasked(): Record<string, number> {
  const bag = emptyBag()
  addCount(bag, 'whole')
  return bag
}

// Fold each speech span into a core span of its class that it overlaps
// (widening that core span); otherwise add it. Core spans stay as the
// text pipeline produced them — two overlapping operator patterns stay
// two. Sort the speech spans and walk each class's cores once; do not
// walk every span for every speech span.
function absorbSpeech(spans: Span[], extra: readonly Span[]): void {
  if (extra.length === 0) return
  const speech = extra.slice()
  speech.sort((a, b) => (a.cls < b.cls ? -1 : a.cls > b.cls ? 1 : a.start - b.start || a.end - b.end))

  const byClass: Record<string, Span[]> = Object.create(null)
  for (let i = 0; i < spans.length; i++) {
    const sp = spans[i]
    const list = Object.prototype.hasOwnProperty.call(byClass, sp.cls)
      ? byClass[sp.cls]
      : (byClass[sp.cls] = [])
    list.push(sp)
  }
  for (const key of Object.keys(byClass)) {
    byClass[key].sort((a, b) => a.start - b.start || a.end - b.end)
  }

  let cls = ''
  let cores: Span[] = []
  let c = 0
  for (let i = 0; i < speech.length; i++) {
    const sp = speech[i]
    if (sp.cls !== cls) {
      cls = sp.cls
      cores = Object.prototype.hasOwnProperty.call(byClass, cls) ? byClass[cls] : []
      c = 0
    }
    while (c < cores.length && cores[c].end <= sp.start) c++
    let folded = false
    for (let k = c; k < cores.length && cores[k].start < sp.end; k++) {
      if (sp.start < cores[k].end) {
        if (sp.start < cores[k].start) cores[k].start = sp.start
        if (sp.end > cores[k].end) cores[k].end = sp.end
        folded = true
        break
      }
    }
    if (!folded) spans.push(sp)
  }
}

function isAsciiLetter(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

/**
 * 0.2.54's formatted-phone pattern starts with an optional 1–3 digit prefix
 * (`legacy_0254/digit_pii.ts`). After a reference `tx-1004-0` that prefix is
 * the reference's last digit. Trim it only when the word that ends with that
 * digit is a reference, at least one digit follows it, and the remainder is a
 * phone the core also covers, or the frozen phone pass emits those same digits
 * once the prefix digit is gone. A value that merely ends in one digit keeps
 * that digit inside the belt span.
 */
function dropReferenceDigitBeforePhone(
  text: string,
  sp: { start: number; end: number },
  core: readonly Span[],
): { start: number; end: number } | null {
  const start = sp.start
  const end = sp.end
  if (start <= 0 || end - start < 3 || end > text.length) return sp
  if (text.charCodeAt(start - 1) !== 45) return sp
  const digit = text.charCodeAt(start)
  if (digit < 48 || digit > 57) return sp
  const sep = text.charCodeAt(start + 1)
  if (!isShapeWs(sep)) return sp
  let j = start + 2
  while (j < end && isShapeWs(text.charCodeAt(j))) j++
  if (j >= end) return sp
  if (!isReferenceToken(tokenThrough(text, start))) return sp
  if (!hasDigit(text, j, end)) return sp
  const rest = { start: j, end }
  if (corePhoneCovers(core, rest) || legacyPhoneEmitsSameDigits(text, start, rest)) return rest
  return sp
}

// The formatted pattern in legacy_0254/digit_pii.ts. All-digit matches are
// refused there and classified by the digit-run pass instead: 10 digits, or
// 11 digits starting with 0, are phones.
const LEGACY_PHONE_FORMATTED =
  /(?<!\d)(?:\+?\d{1,3}[\s-]?)?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}(?!\d)/g

function corePhoneCovers(core: readonly Span[], rest: { start: number; end: number }): boolean {
  if (rest.end <= rest.start) return false
  for (let i = rest.start; i < rest.end; i++) {
    let inside = false
    for (let s = 0; s < core.length; s++) {
      const sp = core[s]
      if (sp.cls !== 'phone' || i < sp.start || i >= sp.end) continue
      inside = true
      break
    }
    if (!inside) return false
  }
  return true
}

function legacyPhoneEmitsSameDigits(
  text: string,
  prefixAt: number,
  rest: { start: number; end: number },
): boolean {
  const want = digitsBetween(text, rest.start, rest.end)
  if (!want) return false
  const without = text.slice(0, prefixAt) + text.slice(prefixAt + 1)
  const masked = maskNumericPii(without).text
  const spans = spansReplacedBy(without, masked, PII)
  if (!spans) return false
  for (let i = 0; i < spans.length; i++) {
    const sp = spans[i]
    if (digitsBetween(without, sp.start, sp.end) !== want) continue
    if (sliceIsLegacyPhone(without, sp.start, sp.end)) return true
  }
  return false
}

function sliceIsLegacyPhone(text: string, start: number, end: number): boolean {
  const digits = digitsBetween(text, start, end)
  if (digits.length === 10) return true
  if (digits.length === 11 && digits.charCodeAt(0) === 48) return true
  const slice = text.slice(start, end)
  if (/^\d+$/.test(slice)) return false
  const re = new RegExp(LEGACY_PHONE_FORMATTED.source, 'g')
  let match: RegExpExecArray | null
  while ((match = re.exec(text)) !== null) {
    if (match.index === start && match.index + match[0].length === end) return true
    if (re.lastIndex === match.index) {
      re.lastIndex = match.index + 1
      if (re.lastIndex > text.length) break
    }
  }
  return false
}

function isShapeWs(c: number): boolean {
  return c === 32 || c === 9 || c === 10 || c === 13
}

/**
 * Shape is only the candidate class: two ASCII letters, a hyphen, and a
 * later space (`tx-1004-a tckn …`). A compact IBAN has no second token, so
 * the digit proof below would pass with nothing to check and the belt would
 * uncover a value the core never saw. Crossing a space is required.
 *
 * Drop the span only when every proof holds. The span must be exactly one
 * the frozen 0.2.54 IBAN pass emits (`legacy_0254/iban.ts`); a span from
 * any other legacy detector stays. The first token must be a reference,
 * not itself a value. At least one digit must follow that token, and every
 * such digit must sit inside a core span. An empty proof, or a first token
 * that is PII, keeps the belt span.
 */
function beltSpanIsHyphenCountryAcrossWords(text: string, sp: { start: number; end: number }): boolean {
  const start = sp.start
  const end = sp.end
  if (end - start < 4 || start < 0 || end > text.length) return false
  if (!isAsciiLetter(text.charCodeAt(start)) || !isAsciiLetter(text.charCodeAt(start + 1))) return false
  if (text.charCodeAt(start + 2) !== 45) return false
  for (let i = start + 3; i < end; i++) {
    if (isShapeWs(text.charCodeAt(i))) return true
  }
  return false
}

function dropProvenFalseIban(
  text: string,
  sp: { start: number; end: number },
  ibanSpans: readonly { start: number; end: number }[] | null,
  core: readonly Span[],
): boolean {
  if (!ibanSpans) return false
  let exact = false
  for (let i = 0; i < ibanSpans.length; i++) {
    if (ibanSpans[i].start === sp.start && ibanSpans[i].end === sp.end) {
      exact = true
      break
    }
  }
  if (!exact) return false
  if (!isReferenceToken(firstTokenOf(text, sp.start, sp.end))) return false
  return digitsPastReferenceCovered(text, sp, core)
}

// `tx-1004-a`: letters, a hyphen, alphanumerics, and at most one further hyphen.
function referenceShape(token: string): boolean {
  let i = 0
  if (i >= token.length || !isAsciiLetter(token.charCodeAt(i))) return false
  while (i < token.length && isAsciiLetter(token.charCodeAt(i))) i++
  if (i >= token.length || token.charCodeAt(i) !== 45) return false
  i++
  const head = i
  while (i < token.length && isAlnumCode(token.charCodeAt(i))) i++
  if (i === head) return false
  if (i === token.length) return true
  if (token.charCodeAt(i) !== 45) return false
  i++
  const tail = i
  while (i < token.length && isAlnumCode(token.charCodeAt(i))) i++
  return i > tail && i === token.length
}

function isAlnumCode(c: number): boolean {
  return (c >= 48 && c <= 57) || isAsciiLetter(c)
}

// Eight digits in total, and no run longer than six. A card or an account
// number fails closed and the belt span stays.
function referenceDigitsOk(token: string): boolean {
  let total = 0
  let run = 0
  for (let i = 0; i < token.length; i++) {
    const c = token.charCodeAt(i)
    if (c >= 48 && c <= 57) {
      total++
      run++
      if (total > 8 || run > 6) return false
    } else {
      run = 0
    }
  }
  return true
}

function referenceIbanClear(token: string): boolean {
  const normalized = normalizeIban(token)
  return !looksLikeIban(normalized) && !ibanMod97Ok(normalized)
}

// Run on the token alone. A span from the core, or a mask from any frozen
// 0.2.54 detector, means the token is a value. IP is included so a detector
// that the field left off cannot sneak a value through as a reference.
function detectorEmitsOnToken(token: string): boolean {
  const found = detect(token, { detectors: { ip: true } })
  if (found.wholeField) return true
  for (let i = 0; i < found.spans.length; i++) {
    if (found.spans[i].end > found.spans[i].start) return true
  }
  return legacyMaskSensitiveText(token, { detectors: { ip: true } }) !== token
}

function isReferenceToken(token: string): boolean {
  return (
    referenceShape(token) &&
    referenceDigitsOk(token) &&
    referenceIbanClear(token) &&
    !detectorEmitsOnToken(token)
  )
}

function firstTokenOf(text: string, start: number, end: number): string {
  let i = start
  while (i < end && !isShapeWs(text.charCodeAt(i))) i++
  return text.slice(start, i)
}

function tokenThrough(text: string, index: number): string {
  let start = index
  while (start > 0 && !isShapeWs(text.charCodeAt(start - 1))) start--
  return text.slice(start, index + 1)
}

function hasDigit(text: string, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    const c = text.charCodeAt(i)
    if (c >= 48 && c <= 57) return true
  }
  return false
}

function digitsPastReferenceCovered(
  text: string,
  sp: { start: number; end: number },
  core: readonly Span[],
): boolean {
  let tokenEnd = sp.start
  while (tokenEnd < sp.end && !isShapeWs(text.charCodeAt(tokenEnd))) tokenEnd++
  const merged = mergeIntervals(core)
  let k = 0
  let saw = false
  for (let i = tokenEnd; i < sp.end; i++) {
    const c = text.charCodeAt(i)
    if (c < 48 || c > 57) continue
    saw = true
    while (k < merged.length && merged[k].end <= i) k++
    if (k >= merged.length || merged[k].start > i) return false
  }
  return saw
}

function mergeIntervals(spans: readonly { start: number; end: number }[]): { start: number; end: number }[] {
  const raw: { start: number; end: number }[] = []
  for (let i = 0; i < spans.length; i++) {
    if (spans[i].end > spans[i].start) raw.push({ start: spans[i].start, end: spans[i].end })
  }
  raw.sort((a, b) => a.start - b.start || a.end - b.end)
  const merged: { start: number; end: number }[] = []
  for (let i = 0; i < raw.length; i++) {
    const iv = raw[i]
    const cur = merged[merged.length - 1]
    if (!cur || iv.start > cur.end) merged.push({ start: iv.start, end: iv.end })
    else if (iv.end > cur.end) cur.end = iv.end
  }
  return merged
}

function legacyIbanSpans(text: string): { start: number; end: number }[] | null {
  const masked = maskIbansInText(text).text
  if (masked === text) return []
  return spansReplacedBy(text, masked, PII)
}

const ALIGN_STEP_CAP = 80

/** Ranges a masker replaced with `token`. Null when more than one alignment fits, or none does. */
function spansReplacedBy(
  source: string,
  masked: string,
  token: string,
): { start: number; end: number }[] | null {
  if (masked === source) return []
  if (source.includes(token)) return null
  const literals: string[] = []
  let i = 0
  while (i <= masked.length) {
    const at = i === masked.length ? -1 : masked.indexOf(token, i)
    if (at < 0) {
      literals.push(masked.slice(i))
      break
    }
    literals.push(masked.slice(i, at))
    i = at + token.length
    if (i === masked.length) {
      literals.push('')
      break
    }
  }
  if (literals.length < 2) return null
  if (!source.startsWith(literals[0])) return null
  const last = literals[literals.length - 1]
  if (!source.endsWith(last)) return null
  const suffixAt = source.length - last.length
  if (suffixAt < literals[0].length) return null

  const found: { start: number; end: number }[][] = []
  const spans: { start: number; end: number }[] = []
  let steps = 0
  let capped = false
  const walk = (nextLit: number, spanStart: number): void => {
    if (capped || found.length > 1) return
    steps++
    if (steps > ALIGN_STEP_CAP) {
      capped = true
      return
    }
    if (nextLit === literals.length - 1) {
      if (spanStart < suffixAt) {
        spans.push({ start: spanStart, end: suffixAt })
        found.push(spans.slice())
        spans.pop()
      }
      return
    }
    const piece = literals[nextLit]
    if (piece.length === 0) return
    let from = spanStart + 1
    while (!capped && found.length < 2) {
      const at = source.indexOf(piece, from)
      if (at < 0 || at + piece.length > suffixAt) break
      if (at <= spanStart) {
        from = at + 1
        continue
      }
      spans.push({ start: spanStart, end: at })
      walk(nextLit + 1, at + piece.length)
      spans.pop()
      from = at + 1
    }
  }
  walk(1, literals[0].length)
  if (capped || found.length !== 1) return null
  const chosen = found[0]
  if (reconstruct(source, chosen, token) !== masked) return null
  return chosen
}

function reconstruct(
  source: string,
  spans: readonly { start: number; end: number }[],
  token: string,
): string {
  let out = ''
  let cursor = 0
  for (let i = 0; i < spans.length; i++) {
    const sp = spans[i]
    if (sp.start < cursor || sp.end < sp.start || sp.end > source.length) return ''
    out += source.slice(cursor, sp.start) + token
    cursor = sp.end
  }
  out += source.slice(cursor)
  return out
}

function digitsBetween(text: string, start: number, end: number): string {
  let d = ''
  for (let i = start; i < end; i++) {
    const c = text.charCodeAt(i)
    if (c >= 48 && c <= 57) d += text[i]
  }
  return d
}

function coreToApply(spans: readonly Span[], only: readonly SpanClass[] | undefined): readonly Span[] {
  if (!only) return spans
  const allow = new Set(only)
  const out: Span[] = []
  for (let i = 0; i < spans.length; i++) {
    if (allow.has(spans[i].cls)) out.push(spans[i])
  }
  return out
}

function wholeFieldResult(
  text: string,
  byClass: Record<string, number>,
  classes: Record<string, number>,
): {
  text: string
  count: number
  byClass: Record<string, number>
  classes: Record<string, number>
  masked: Record<string, number>
} {
  return { text, count: 1, byClass, classes, masked: wholeMasked() }
}

// The core detects on its own. The belt keeps every span 0.2.54 masked.
// When the belt cannot decide, the whole field is masked.
export function maskField(text: string, opts: MaskFieldOptions): {
  text: string
  count: number
  byClass: Record<string, number>
  classes: Record<string, number>
  masked: Record<string, number>
} {
  if (text.length > resolveScanCharCap(opts.scanCharCap)) {
    return wholeFieldResult(PII, emptyBag(), emptyBag())
  }
  try {
    const normalized = normalizePiiText(text)
    const rules = opts.customPatterns ?? []
    const detected = detect(normalized, {
      detectors: opts.detectors,
      customPatterns: rules,
      column: opts.column,
      maskLabelledNames: opts.maskLabelledNames,
    })
    let speechUnclassified: { start: number; end: number }[] = []
    if (opts.pipeline === 'speech') {
      const found = detectSpeechSpans(normalized)
      absorbSpeech(detected.spans, found.classified)
      speechUnclassified = found.unclassified
    }
    const belt = beltCover({
      raw: text,
      normalized,
      pipeline: opts.pipeline === 'governance' ? 'governance' : 'text',
      policy: {
        detectors: opts.detectors,
        scanCharCap: opts.scanCharCap,
        maskLabelledNames: opts.maskLabelledNames,
      },
      customPatterns: rules,
      column: opts.column,
      scanCharCap: opts.scanCharCap,
    })
    const byClass = ownByClass(detected.byClass)
    const classes = countClasses(detected.spans)
    if (!belt.ok) return wholeFieldResult(PII, byClass, classes)
    const whole = preferToken(detected.wholeField?.token, belt.wholeField, rules)
    if (whole) return wholeFieldResult(whole, byClass, classes)
    const coreApplied = coreToApply(detected.spans, opts.only)
    const beltSpans: { start: number; end: number }[] = []
    let ibanSpans: { start: number; end: number }[] | null | undefined
    for (let i = 0; i < belt.spans.length; i++) {
      const sp = belt.spans[i]
      if (beltSpanIsHyphenCountryAcrossWords(normalized, sp)) {
        if (ibanSpans === undefined) ibanSpans = legacyIbanSpans(normalized)
        if (dropProvenFalseIban(normalized, sp, ibanSpans, detected.spans)) continue
      }
      const trimmed = dropReferenceDigitBeforePhone(normalized, sp, detected.spans)
      if (trimmed && trimmed.end > trimmed.start) beltSpans.push(trimmed)
    }
    const beltRanges = speechUnclassified.length === 0
      ? beltSpans
      : beltSpans.concat(speechUnclassified)
    const beltOnly = beltOnlySpans(detected.spans, beltRanges)
    const applied = apply(normalized, coreApplied.concat(beltOnly))
    return {
      text: applied.text,
      count: applied.regions,
      byClass,
      classes,
      masked: countMasked(coreApplied, beltOnly),
    }
  } catch {
    return wholeFieldResult(PII, emptyBag(), emptyBag())
  }
}

// The core detects on its own. The belt keeps every span 0.2.54 masked.
// When the belt cannot decide, the whole field is masked.
export function maskSensitiveText(text: string, opts: MaskTextOptions = {}): string {
  return maskField(text, {
    pipeline: 'text',
    scanCharCap: opts.scanCharCap,
    detectors: opts.detectors,
    customPatterns: opts.customPatterns,
  }).text
}
