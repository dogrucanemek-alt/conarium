/**
 * A belt span that merely looks like `tx-10 …` is not dropped on shape alone.
 * It is dropped only when it is the frozen 0.2.54 IBAN pass's own span, the
 * first token is a reference rather than a value, and at least one digit
 * after that token is already inside a core span — every such digit.
 */
import { describe, expect, it } from 'vitest'
import { maskField } from './mask-text.js'
import { detect } from './mask/core.js'
import { ibanMod97Ok, looksLikeIban, normalizeIban } from './mask/legacy_0254/iban.js'

const IBAN = 'TR150006100000000000000004'
const PHONE = '0555000004'
const TCKN = '10000000450'
const SUFFIXES = [...'abcdef0123456789']

// XY is not a core country. The normalized form is a checksum-valid IBAN,
// so the frozen 0.2.54 pass masks it and the core emits nothing.
const BELT_ONLY = 'xy-33 3456 7890 1234 5678 90'

function fullLine(suffix: string): string {
  return `FAKE cust 1004 2026-12-02 card 750.00 TRY ref tx-1004-${suffix} tckn ${TCKN} iban ${IBAN} phone ${PHONE}`
}

function maskedFull(suffix: string): string {
  return `FAKE cust 1004 2026-12-02 card 750.00 TRY ref tx-1004-${suffix} tckn [MASKED_PII] iban [MASKED_PII] phone [MASKED_PII]`
}

describe('hyphen belt spans stay up unless the IBAN pass and the core both prove them safe to drop', () => {
  it('keeps the reference on the two payment lines, for every suffix, beside an IBAN and beside a phone', () => {
    for (const suffix of SUFFIXES) {
      expect(maskField(fullLine(suffix), { pipeline: 'text' }).text, `full ${suffix}`).toBe(maskedFull(suffix))
      expect(maskField(`FAKE ref tx-1004-${suffix} ${IBAN}`, { pipeline: 'text' }).text, `iban ${suffix}`).toBe(
        `FAKE ref tx-1004-${suffix} [MASKED_PII]`,
      )
      expect(maskField(`FAKE ref tx-1004-${suffix} ${PHONE}`, { pipeline: 'text' }).text, `phone ${suffix}`).toBe(
        `FAKE ref tx-1004-${suffix} [MASKED_PII]`,
      )
    }
  })

  it('keeps a checksum-valid hyphen IBAN the core never sees', () => {
    const normalized = normalizeIban(BELT_ONLY)
    expect(looksLikeIban(normalized)).toBe(true)
    expect(ibanMod97Ok(normalized)).toBe(true)
    expect(detect(BELT_ONLY).spans).toEqual([])

    expect(maskField(BELT_ONLY, { pipeline: 'text' }).text).toBe('[MASKED_PII]')
    expect(maskField(`ab-note ${BELT_ONLY}`, { pipeline: 'text' }).text).toBe(`ab-note [MASKED_PII]`)
    expect(maskField(BELT_ONLY, { pipeline: 'governance' }).text).toBe('[MASKED_PII]')
  })

  it('keeps a hyphen-prefixed belt span that the email pass widened past the IBAN span', () => {
    const text = `see ab-cd@example.com ${BELT_ONLY} thanks`
    for (const pipeline of ['text', 'governance'] as const) {
      const out = maskField(text, { pipeline }).text
      expect(out, pipeline).toBe('see [MASKED_PII] thanks')
      expect(out, pipeline).not.toContain('3456')
      expect(out, pipeline).not.toContain('xy-33')
    }
  })

  it('still masks hyphenated IBANs and phones', () => {
    const masked = [
      'TR-33 0006 1005 1978 6457 8413 26',
      'DE89-3704-0044-0532-0130-00',
      'GB-82 WEST 1234 5698 7654 32',
      '0555-000-0004',
      '+90-555-000-00-04',
      '0532 123 45 67',
    ]
    for (const text of masked) {
      expect(maskField(text, { pipeline: 'text' }).text, text).toBe('[MASKED_PII]')
    }
  })

  it('trims a reference digit only when the remainder is a phone the core covers', () => {
    expect(maskField('ab-1 555 123 4567', { pipeline: 'text' }).text).toBe('ab-1 [MASKED_PII]')
  })

  it('keeps a compact IBAN the core does not know, with or without a hyphen', () => {
    const compact = 'XY33345678901234567890'
    const hyphenated = 'XY-33345678901234567890'
    expect(ibanMod97Ok(compact)).toBe(true)
    expect(detect(compact).spans).toEqual([])
    expect(detect(hyphenated).spans).toEqual([])
    expect(maskField(compact, { pipeline: 'text' }).text).toBe('[MASKED_PII]')
    expect(maskField(hyphenated, { pipeline: 'text' }).text).toBe('[MASKED_PII]')
  })

  it('keeps a compact non-core IBAN when the next token is a phone the core covers', () => {
    // 1000000064 is the 10-digit tail that makes the 32-character form mod-97
    // valid. Spacing it as a phone is what gives the core a span; the glued
    // tail does not, so the belt has nothing to prove and keeps the field.
    const text = 'xy-33345678901234567890 100 000 0064'
    const normalized = normalizeIban(text)
    expect(normalized).toBe('XY333456789012345678901000000064')
    expect(looksLikeIban(normalized)).toBe(true)
    expect(ibanMod97Ok(normalized)).toBe(true)
    expect(detect('xy-33345678901234567890').spans).toEqual([])
    expect(detect(text).spans.some((sp) => sp.cls === 'phone')).toBe(true)

    for (const pipeline of ['text', 'governance'] as const) {
      const out = maskField(text, { pipeline }).text
      expect(out, pipeline).toBe('[MASKED_PII]')
      expect(out, pipeline).not.toContain('33345678901234567890')
    }
  })

  it('keeps a 16-digit hyphen-prefixed token the core does not call a card', () => {
    // XY check digits for BBAN 123456789012340555000004 are 44. The 16-digit
    // head is not a Luhn card. The phone is the core's, so the old proof
    // dropped the belt and returned the head.
    const text = 'xy-44-12345678901234 0555000004'
    const normalized = normalizeIban(text)
    expect(normalized).toBe('XY44123456789012340555000004')
    expect(looksLikeIban(normalized)).toBe(true)
    expect(ibanMod97Ok(normalized)).toBe(true)
    expect(detect('xy-44-12345678901234').spans).toEqual([])
    expect(detect(text).spans.map((sp) => sp.cls)).toEqual(['phone'])

    for (const pipeline of ['text', 'governance'] as const) {
      expect(maskField(text, { pipeline }).text, pipeline).toBe('[MASKED_PII]')
    }
  })

  it('keeps a hyphen belt span when nothing after the first token is a digit', () => {
    const letterTail = 'xy-83 ABCDEFGHIJK'
    expect(normalizeIban(letterTail)).toBe('XY83ABCDEFGHIJK')
    expect(looksLikeIban(normalizeIban(letterTail))).toBe(true)
    expect(ibanMod97Ok(normalizeIban(letterTail))).toBe(true)
    expect(detect(letterTail).spans).toEqual([])

    const referenceTail = 'tx-1004-a VLYLYNYX'
    expect(normalizeIban(referenceTail)).toBe('TX1004AVLYLYNYX')
    expect(looksLikeIban(normalizeIban(referenceTail))).toBe(true)
    expect(ibanMod97Ok(normalizeIban(referenceTail))).toBe(true)
    expect(detect('tx-1004-a').spans).toEqual([])
    expect(detect(referenceTail).spans).toEqual([])

    for (const pipeline of ['text', 'governance'] as const) {
      expect(maskField(letterTail, { pipeline }).text, `letters ${pipeline}`).toBe('[MASKED_PII]')
      expect(maskField(`${letterTail} note`, { pipeline }).text, `note ${pipeline}`).toBe('[MASKED_PII] note')
      expect(maskField(referenceTail, { pipeline }).text, `ref ${pipeline}`).toBe('[MASKED_PII]')
    }
  })

  it('does not trim the last digit of a token that is not a reference', () => {
    expect(maskField('ab-x1234567-8 555 123 4567', { pipeline: 'text' }).text).toBe(
      'ab-x1234567-[MASKED_PII]',
    )
    expect(maskField('a-1-2-3 555 123 4567', { pipeline: 'text' }).text).toBe('a-1-2-[MASKED_PII]')
    expect(maskField('ab-x1234567-8 555 123 4567', { pipeline: 'governance' }).text).toBe(
      'ab-x1234567-[MASKED_PII]',
    )
  })

  it('keeps a compact IBAN beside an unformatted phone the core does not split off', () => {
    const text = 'xy-33345678901234567890 0555000004'
    expect(ibanMod97Ok(normalizeIban(text))).toBe(false)
    expect(maskField(text, { pipeline: 'text' }).text).toBe('[MASKED_PII] [MASKED_PII]')
    expect(maskField(text, { pipeline: 'governance' }).text).toBe('[MASKED_PII] [MASKED_PII]')
  })
})
