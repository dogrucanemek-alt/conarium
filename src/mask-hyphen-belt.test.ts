/**
 * A belt span that merely looks like `tx-10 …` is not dropped on shape alone.
 * It is dropped only when it is the frozen 0.2.54 IBAN pass's own span and
 * every digit past the reference token is already inside a core span.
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
})
