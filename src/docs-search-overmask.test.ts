/**
 * Docs search cuts a file at 150 characters, then Governance.redact masks the
 * snippet. A reference `tx-1004-a` was read as an IBAN that ran through the
 * TCKN and into the word `iban`, so the two payments could not be told apart.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { DocsConnector } from './connectors/docs.js'
import { Governance } from './governance.js'
import { capSearchResult, resolveGovernedSearchScope } from './search_policy.js'

const IBAN = 'TR150006100000000000000004'
const PHONE = '0555000004'
const TCKN = '10000000450'
const SUFFIXES = [...'abcdef0123456789']

function fullLine(suffix: string): string {
  return `FAKE cust 1004 2026-12-02 card 750.00 TRY ref tx-1004-${suffix} tckn ${TCKN} iban ${IBAN} phone ${PHONE}`
}

function maskedFull(suffix: string): string {
  return `FAKE cust 1004 2026-12-02 card 750.00 TRY ref tx-1004-${suffix} tckn [MASKED_PII] iban [MASKED_PII] phone [MASKED_PII]`
}

const dir = mkdtempSync(join(tmpdir(), 'conarium-docs-mask-'))

function writeDoc(name: string, body: string): void {
  writeFileSync(join(dir, name), body)
}

for (const suffix of SUFFIXES) {
  writeDoc(`full-${suffix}.txt`, fullLine(suffix))
  writeDoc(`iban-${suffix}.txt`, `FAKE ref tx-1004-${suffix} ${IBAN}`)
  writeDoc(`phone-${suffix}.txt`, `FAKE ref tx-1004-${suffix} ${PHONE}`)
}
const longBody = `${fullLine('a')} ${'x'.repeat(80)}`
writeDoc('long-a.txt', longBody)

afterAll(() => {
  rmSync(dir, { recursive: true, force: true })
})

async function searched() {
  const gov = new Governance({
    allowConnectors: ['docs'],
    allowTables: ['*'],
    maskColumns: [],
  })
  const conn = new DocsConnector({
    type: 'docs',
    name: 'docs',
    description: 'local notes',
    config: { path: dir },
  })
  await conn.connect()
  const requested = await resolveGovernedSearchScope(conn, gov, 'FAKE')
  const raw = await conn.search('FAKE', requested)
  const capped = capSearchResult(raw, gov.maxRows())
  const masked = gov.redact(capped)
  const rawByFile = new Map(capped.rows.map((row) => [String(row.file), String(row.contentSnippet)]))
  const maskedByFile = new Map(masked.rows.map((row) => [String(row.file), String(row.contentSnippet)]))
  return { rawByFile, maskedByFile }
}

describe('docs search snippets do not mask the transaction reference', () => {
  it('cuts at 150 characters, then masks only the TCKN, the IBAN and the phone', async () => {
    const { rawByFile, maskedByFile } = await searched()
    const window = `${longBody.slice(0, 150)}...`
    expect(fullLine('a').length).toBeLessThanOrEqual(150)
    expect(rawByFile.get('full-a.txt')).toBe(fullLine('a'))
    expect(rawByFile.get('full-b.txt')).toBe(fullLine('b'))
    expect(rawByFile.get('long-a.txt')).toBe(window)
    expect(longBody.slice(0, 150)).toHaveLength(150)

    expect(maskedByFile.get('full-a.txt')).toBe(maskedFull('a'))
    expect(maskedByFile.get('full-b.txt')).toBe(maskedFull('b'))
    expect(maskedByFile.get('long-a.txt')).toBe(maskedFull('a') + window.slice(fullLine('a').length))
  })

  it('keeps a reference ending in a-f or 0-9, beside an IBAN and beside a phone', async () => {
    const { maskedByFile } = await searched()
    for (const suffix of SUFFIXES) {
      expect(maskedByFile.get(`full-${suffix}.txt`), suffix).toBe(maskedFull(suffix))
      expect(maskedByFile.get(`iban-${suffix}.txt`), `iban ${suffix}`).toBe(
        `FAKE ref tx-1004-${suffix} [MASKED_PII]`,
      )
      expect(maskedByFile.get(`phone-${suffix}.txt`), `phone ${suffix}`).toBe(
        `FAKE ref tx-1004-${suffix} [MASKED_PII]`,
      )
    }
  })
})
