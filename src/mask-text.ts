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
 * the reference's last digit, and the mask becomes `tx-1004-[MASKED_PII]`.
 * Drop that one digit and the space; the phone value stays covered.
 */
function dropReferenceDigitBeforePhone(
  text: string,
  sp: { start: number; end: number },
): { start: number; end: number } | null {
  const start = sp.start
  const end = sp.end
  if (start <= 0 || end - start < 3 || end > text.length) return sp
  if (text.charCodeAt(start - 1) !== 45) return sp
  const digit = text.charCodeAt(start)
  if (digit < 48 || digit > 57) return sp
  const sep = text.charCodeAt(start + 1)
  if (sep !== 32 && sep !== 9 && sep !== 10 && sep !== 13) return sp
  let j = start + 2
  while (j < end) {
    const c = text.charCodeAt(j)
    if (c !== 32 && c !== 9 && c !== 10 && c !== 13) break
    j++
  }
  if (j >= end) return null
  return { start: j, end }
}

/**
 * 0.2.54's IBAN anchor is `/[A-Za-z]{2}[\s-]*\d{2}/` (`legacy_0254/iban.ts`).
 * The hyphen in that class reads `tx-10` inside a reference `tx-1004-a` as a
 * country code and check digits. The same class then walks spaces, so the
 * candidate crosses the next words and stops where mod-97 happens to pass
 * (`TX1004ATCKN10000000450IB`, inside the word `iban`). That span is not an
 * IBAN value. The core still masks a real TCKN, IBAN and phone inside it.
 * A hyphenated token with no space stays on the belt: a single token that
 * 0.2.54 masked is still masked.
 */
function beltSpanIsHyphenCountryAcrossWords(text: string, sp: { start: number; end: number }): boolean {
  const start = sp.start
  const end = sp.end
  if (end - start < 4 || start < 0 || end > text.length) return false
  if (!isAsciiLetter(text.charCodeAt(start)) || !isAsciiLetter(text.charCodeAt(start + 1))) return false
  if (text.charCodeAt(start + 2) !== 45) return false
  for (let i = start + 3; i < end; i++) {
    const c = text.charCodeAt(i)
    if (c === 32 || c === 9 || c === 10 || c === 13) return true
  }
  return false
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
    for (let i = 0; i < belt.spans.length; i++) {
      const sp = belt.spans[i]
      if (beltSpanIsHyphenCountryAcrossWords(normalized, sp)) continue
      const trimmed = dropReferenceDigitBeforePhone(normalized, sp)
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
