/**
 * The Postgres gate's cost on text its parser cannot close.
 *
 * A fuzz run stopped on 181 bytes that held the Postgres gate for 50 seconds:
 * an `E'` with no closing quote, then a select list. pgsql-ast-parser's lexer
 * retries its escape-string pattern in every combination before it gives up,
 * and each whitespace character after the opener about doubles that work.
 *
 * Every timed call here runs under a deadline. Without the pre-scan these
 * inputs do not return in any time a test run can wait for, and vitest cannot
 * interrupt synchronous work; `node:vm` can, so the unfixed code fails these
 * tests instead of hanging them.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'
import { parse } from 'pgsql-ast-parser'
import { describe, expect, it } from 'vitest'
import { PostgresConnector } from '../connectors/postgres.js'
import { Governance, PolicyError } from '../governance.js'
import { guardMssqlQuery } from './mssql.js'
import { guardOracleQuery } from './oracle.js'
import {
  MAX_POSTGRES_SQL_CHARS,
  postgresLexRefusal,
  postgresLexScan,
  postgresPreParseRefusal,
} from './postgres-prescan.js'
import { parsePostgresSql, postgresAdapter } from './postgres.js'
import { POSTGRES_PARSE_BUDGET } from './postgres-budget.js'

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const FUZZ_INPUT = readFileSync(
  join(root, 'fuzz', 'corpus', 'sql-gate', 'pg-unterminated-escape-string.txt'),
  'utf8',
)

const PG = new Governance({
  allowTables: ['public.customers'],
  denyTables: ['public.secrets'],
  maskColumns: ['*.email'],
  maxRows: 50,
})
const MSSQL = { allowTables: ['dbo.customers'], denyTables: ['dbo.secrets'], maskColumns: ['*.email'], maxRows: 50 }
const ORACLE = { allowTables: ['app.customers'], denyTables: ['app.secrets'], maskColumns: ['*.email'], maxRows: 50 }

const B = '\\'

/** Run synchronous work and stop it at the deadline. A timeout throws. */
const sandbox = vm.createContext({ run: () => undefined as unknown })
function within<T>(ms: number, fn: () => T): T {
  sandbox.run = fn
  return vm.runInContext('run()', sandbox, { timeout: ms }) as T
}

type Outcome = { outcome: 'allow'; sql: string } | { outcome: 'deny'; reason: string; ms: number }

function gate(guard: (sql: string) => { sql: string }, sql: string, deadlineMs = 2000): Outcome & { ms: number } {
  const t0 = performance.now()
  try {
    const res = within(deadlineMs, () => guard(sql))
    return { outcome: 'allow', sql: res.sql, ms: performance.now() - t0 }
  } catch (err) {
    const ms = performance.now() - t0
    if (!(err instanceof PolicyError)) throw err
    return { outcome: 'deny', reason: err.message, ms }
  }
}

const pg = (sql: string) => gate((s) => PG.guardQuery(s), sql)

describe('the deadline these tests stand on', () => {
  it('stops synchronous work that would not return', () => {
    expect(() => within(50, () => { for (;;) { /* never */ } })).toThrow(/timed out/)
  })
  it('stops the parser itself on the unclosed escape string', () => {
    // The parser, not the gate: this is the cost the pre-scan keeps away. Red
    // here after a pgsql-ast-parser upgrade means its lexer no longer retries,
    // which is good news about the parser and not a fault in the gate; the
    // pre-scan stays correct either way, and this assertion can then go.
    expect(() => within(300, () => parse("SELECT E'" + ' '.repeat(40)))).toThrow(/timed out/)
  })
})

describe('the fuzz input from the sql-gate target (181 bytes)', () => {
  it('is the recorded input', () => {
    expect(Buffer.byteLength(FUZZ_INPUT)).toBe(181)
    expect(FUZZ_INPUT).toContain("E'Ld")
  })

  const dialects: ReadonlyArray<readonly [string, (sql: string) => { sql: string }, string]> = [
    ['postgres', (s) => PG.guardQuery(s), 'SELECT id FROM public.customers'],
    ['mssql', (s) => guardMssqlQuery(s, MSSQL), 'SELECT id FROM dbo.customers'],
    ['oracle', (s) => guardOracleQuery(s, ORACLE), 'SELECT id FROM app.customers'],
  ]
  for (const [name, guard, warm] of dialects) {
    it(`${name}: denied with a PolicyError within 100 ms`, () => {
      // The first call of a dialect compiles its grammar; that is not the input's cost.
      // The bound is the best of three runs. One run under parallel load can sit
      // past 100 ms while the input's own cost does not.
      expect(gate(guard, warm).outcome).toBe('allow')
      let best = Infinity
      for (let i = 0; i < 3; i++) {
        const res = gate(guard, FUZZ_INPUT)
        expect(res.outcome).toBe('deny')
        if (res.ms < best) best = res.ms
      }
      expect(best).toBeLessThan(100)
    })
  }

  it('postgres names the unclosed literal instead of a column offset', () => {
    const res = pg(FUZZ_INPUT)
    expect(res).toMatchObject({ outcome: 'deny' })
    expect((res as { reason: string }).reason).toBe(
      "Failed to parse SQL: unterminated or empty escape string (E'...') at offset 48",
    )
  })
})

describe('a literal the lexer cannot close is denied before the parser, whatever follows it', () => {
  const SPACES = ' '.repeat(60)
  const cases: ReadonlyArray<readonly [string, string, RegExp]> = [
    ["E' then spaces", `SELECT E'${SPACES}`, /escape string/],
    ["E' then tabs and newlines", `SELECT E'${'\t\n'.repeat(30)}`, /escape string/],
    ["E' then backslash-space pairs", `SELECT E'${(B + ' ').repeat(40)}`, /escape string/],
    ["E' closed only by a backslash-quote", `SELECT E'${SPACES}${B}'`, /escape string/],
    // The lexer's retry ends the escape string at the doubled quote; the quote
    // after it opens a plain string that does not close.
    ["E' whose last quote is a doubled one", `SELECT id FROM public.customers WHERE name = E'a''${SPACES}`, /unterminated string literal at offset 49/],
    ['$$ then spaces', `SELECT $$${SPACES}`, /dollar-quoted/],
    ["E' inside a block comment", `SELECT id /* E'${SPACES}*/ FROM public.customers`, /escape string/],
    ['$$ inside a block comment', `SELECT id /* $$${SPACES}*/ FROM public.customers`, /dollar-quoted/],
    ["E' after #-, which is an operator and not a comment", `SELECT id #-- E'${SPACES}`, /escape string/],
    ["E' on the line after a comment ended by a carriage return", `SELECT id -- note\rFROM public.customers WHERE name = E'${SPACES}`, /escape string/],
    ["E' on the line after a comment ended by U+2028", `SELECT id -- note FROM public.customers WHERE name = E'${SPACES}`, /escape string/],
    ["E' after a closed string", `SELECT 'a', E'${SPACES}`, /escape string/],
    ["E' after a closed quoted identifier", `SELECT "a", E'${SPACES}`, /escape string/],
    ['a plain string left open', `SELECT id FROM public.customers WHERE name = 'a${SPACES}`, /string literal/],
    ['a quoted identifier left open', `SELECT "id${SPACES}FROM public.customers`, /quoted identifier/],
  ]
  for (const [name, sql, reason] of cases) {
    it(name, () => {
      // The bound is the best of three runs. One run under parallel load can sit
      // past 100 ms while the input's own cost does not.
      pg('SELECT id FROM public.customers')
      let best = Infinity
      let seen = ''
      for (let i = 0; i < 3; i++) {
        const res = pg(sql)
        expect(res.outcome).toBe('deny')
        seen = (res as { reason: string }).reason
        if (res.ms < best) best = res.ms
      }
      expect(seen).toMatch(/^Failed to parse SQL: /)
      expect(seen).toMatch(reason)
      expect(best).toBeLessThan(100)
    })
  }

  it('the adapter reports a parse failure, and the parse door throws', () => {
    const sql = `SELECT E'${SPACES}`
    expect(within(2000, () => postgresAdapter.inspect(sql))).toMatchObject({ parseFailed: true, statementCount: 0 })
    expect(() => within(2000, () => parsePostgresSql(sql))).toThrow(/escape string/)
  })

  it('the connector refuses the same text when it is called without the gate', async () => {
    const connector = new PostgresConnector({ type: 'postgres', name: 'pg', description: 'fixture', config: { mock: 'true' } })
    // The connector checks the text before its first await, so the deadline covers it.
    // The bound is the best of three runs. The rejection is awaited before the
    // timing assertion, so a failed timing assertion does not leave it unhandled.
    let best = Infinity
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now()
      const refused = within(2000, () => connector.query(`SELECT E'${SPACES}`))
      const ms = performance.now() - t0
      await expect(refused).rejects.toThrow(/cannot parse the query: unterminated or empty escape string/)
      if (ms < best) best = ms
    }
    expect(best).toBeLessThan(100)
    await expect(connector.query("SELECT id FROM public.customers WHERE name = E'x'")).resolves.toMatchObject({ rowCount: 1 })
  })
})

describe('time grows with the text, not with the whitespace after the opener', () => {
  // Checked by growth, as G11 in mask-rewrite-gate.test.ts: each input is timed
  // after a warm-up call, the runs alternate, and the fastest of nine counts.
  // Sixteen times the input may take at most 64 times as long. Linear work grows
  // about 16 times; the lexer's own retry doubles per added whitespace character,
  // so its growth has no number, and the deadline is what reports it.
  const RUNS = 9
  const MAX_GROWTH = 64
  const growth = (run: (s: string) => void, small: string, large: string): number =>
    within(20_000, () => {
      run(large)
      run(small)
      let fastSmall = Infinity
      let fastLarge = Infinity
      for (let i = 0; i < RUNS; i++) {
        let t = performance.now()
        run(small)
        fastSmall = Math.min(fastSmall, performance.now() - t)
        t = performance.now()
        run(large)
        fastLarge = Math.min(fastLarge, performance.now() - t)
      }
      return fastLarge / Math.max(fastSmall, 0.01)
    })
  const denied = (sql: string) => {
    try {
      PG.guardQuery(sql)
    } catch (err) {
      if (err instanceof PolicyError) return
      throw err
    }
    throw new Error('expected a deny')
  }
  const list = (items: number) => `SELECT id, E'Ld${', ELT id'.repeat(items)}`

  it('the growth check goes red on quadratic work', () => {
    let sink = 0
    const quadratic = (s: string) => {
      for (let i = 0; i < s.length; i++) for (let j = 0; j < s.length; j++) sink += s.charCodeAt(j) & 1
    }
    expect(growth(quadratic, 'a'.repeat(250), 'a'.repeat(4000))).toBeGreaterThan(MAX_GROWTH)
    expect(sink).toBeGreaterThan(0)
  })
  it('Governance.guardQuery: a select list of 60 to 960 items after an unclosed E\'', () => {
    expect(list(960).length).toBeLessThanOrEqual(MAX_POSTGRES_SQL_CHARS)
    expect(growth(denied, list(60), list(960))).toBeLessThan(MAX_GROWTH)
  })
  it('postgresLexRefusal: 62,500 to 1,000,000 characters, past the length bound', () => {
    const text = (chars: number) => `SELECT E'${' \t\n,a'.repeat(chars / 5)}`
    const scan = (s: string) => {
      if (!postgresLexRefusal(s)) throw new Error('expected a refusal')
    }
    expect(growth(scan, text(62_500), text(1_000_000))).toBeLessThan(MAX_GROWTH)
  })
  it('postgresLexRefusal: a text it accepts, 62,500 to 1,000,000 characters', () => {
    const text = (chars: number) => `SELECT ${"E'a b', 'c''d', \"e f\", $$g h$$, x -- i\n".repeat(chars / 40)}1`
    const scan = (s: string) => {
      if (postgresLexRefusal(s)) throw new Error('expected no refusal')
    }
    expect(growth(scan, text(62_500), text(1_000_000))).toBeLessThan(MAX_GROWTH)
  })
})

describe('queries the parser can close are decided as before', () => {
  // Outcomes and rewritten SQL recorded from main 8d7b263 with the same policy,
  // before the pre-scan existed. A deny is the parser's or the policy's own.
  const ALLOW = 'allow'
  const DENY = 'deny'
  const cases: ReadonlyArray<readonly [string, 'allow' | 'deny', string | RegExp]> = [
    // escape strings
    [`SELECT id FROM public.customers WHERE name = E'a${B}nb'`, ALLOW, "SELECT id  FROM public.customers   WHERE (name = ('a\nb')) LIMIT (50)"],
    ["SELECT id FROM public.customers WHERE name = E'it''s'", ALLOW, "SELECT id  FROM public.customers   WHERE (name = ('it''s')) LIMIT (50)"],
    [`SELECT id FROM public.customers WHERE name = E'a${B}${B}'`, ALLOW, `SELECT id  FROM public.customers   WHERE (name = (E'a${B}${B}')) LIMIT (50)`],
    [`SELECT id FROM public.customers WHERE name = e'tab${B}there'`, ALLOW, "SELECT id  FROM public.customers   WHERE (name = ('tab\there')) LIMIT (50)"],
    ["SELECT id FROM public.customers WHERE name = E'multi\nline'", ALLOW, "SELECT id  FROM public.customers   WHERE (name = ('multi\nline')) LIMIT (50)"],
    ["SELECT E'x' AS tag, id FROM public.customers", ALLOW, "SELECT ('x') AS tag , id  FROM public.customers   LIMIT (50)"],
    ["SELECT email FROM public.customers WHERE name = E'x'", ALLOW, "SELECT email  FROM public.customers   WHERE (name = ('x')) LIMIT (50)"],
    [`WITH c AS (SELECT id, email FROM public.customers WHERE name = E'q${B}tq') SELECT * FROM c`, ALLOW, "WITH c AS (SELECT id , email  FROM public.customers   WHERE (name = ('q\tq')) ) SELECT *  FROM c   LIMIT (50)"],
    ["SELECT id FROM public.secrets WHERE name = E'x'", DENY, "Access to table 'public.secrets' is not permitted by policy."],
    // The parser decodes an escape string with JSON.parse, which has no \' escape.
    // V8 adds the line and column to this JSON.parse message from Node 22 on.
    [`SELECT id FROM public.customers WHERE name = E'a${B}'b'`, DENY, /^Failed to parse SQL: Bad escaped character in JSON at position 2( \(line 1 column 3\))?$/],
    ["SELECT id FROM public.customers WHERE name = E'a' 'b'", DENY, 'Failed to parse SQL: Syntax error at line 1 col 51:'],
    // dollar quotes: the lexer reads $$…$$, the grammar has no place for it in a SELECT
    ["SELECT id FROM public.customers WHERE name = $$a 'b' c$$", DENY, 'Failed to parse SQL: Syntax error at line 1 col 46:'],
    ['SELECT id FROM public.customers WHERE name = $$$$', DENY, 'Failed to parse SQL: Syntax error at line 1 col 46:'],
    ['SELECT $$x$$ FROM public.customers', DENY, 'Failed to parse SQL: Syntax error at line 1 col 8:'],
    ['SELECT id FROM public.customers WHERE name = $tag$abc$tag$', DENY, 'Failed to parse SQL: invalid syntax at line 1 col 46:'],
    ['SELECT id FROM public.customers WHERE id = $1', ALLOW, 'SELECT id  FROM public.customers   WHERE (id = ($1)) LIMIT (50)'],
    // quoted identifiers
    ['SELECT "id", "name" FROM "public"."customers"', ALLOW, 'SELECT id , name  FROM public.customers   LIMIT (50)'],
    ['SELECT "id" AS "the id", "na""me" FROM public.customers', ALLOW, 'SELECT id AS "the id" , "na""me"  FROM public.customers   LIMIT (50)'],
    ['SELECT "E\'x" FROM public.customers', ALLOW, 'SELECT "E\'x"  FROM public.customers   LIMIT (50)'],
    ['SELECT id FROM "public"."secrets"', DENY, "Access to table 'public.secrets' is not permitted by policy."],
    // an E or a $$ that opens nothing
    ["SELECT id FROM public.customers WHERE name = 'JOE' AND city = 'THE'", ALLOW, "SELECT id  FROM public.customers   WHERE ((name = ('JOE')) AND (city = ('THE'))) LIMIT (50)"],
    ["SELECT id FROM public.customers WHERE name = 'E' AND code = 'e'", ALLOW, "SELECT id  FROM public.customers   WHERE ((name = ('E')) AND (code = ('e'))) LIMIT (50)"],
    ["SELECT id FROM public.customers WHERE name = 'a $$ b'", ALLOW, "SELECT id  FROM public.customers   WHERE (name = ('a $$ b')) LIMIT (50)"],
    ["SELECT xE'x' FROM public.customers", ALLOW, "SELECT (('x')::xe )  FROM public.customers   LIMIT (50)"],
    ["SELECT id FROM public.customers -- E' trailing note\n WHERE id = 1", ALLOW, 'SELECT id  FROM public.customers   WHERE (id = (1)) LIMIT (50)'],
    ["SELECT id FROM public.customers -- it's a note\n WHERE id = 1", ALLOW, 'SELECT id  FROM public.customers   WHERE (id = (1)) LIMIT (50)'],
    ['SELECT id FROM public.customers -- $$ note\n WHERE id = 1', ALLOW, 'SELECT id  FROM public.customers   WHERE (id = (1)) LIMIT (50)'],
    ["SELECT id FROM public.customers WHERE note = 'x' -- E'\n", ALLOW, "SELECT id  FROM public.customers   WHERE (note = ('x')) LIMIT (50)"],
    ['SELECT id /* plain note */ FROM public.customers', ALLOW, 'SELECT id  FROM public.customers   LIMIT (50)'],
    ["SELECT id /* E'x' note */ FROM public.customers", ALLOW, 'SELECT id  FROM public.customers   LIMIT (50)'],
    ['SELECT id, name FROM public.customers WHERE id #- 1 = 2', ALLOW, 'SELECT id , name  FROM public.customers   WHERE ((id #- (1)) = (2)) LIMIT (50)'],
    ['SELECT id - -1 FROM public.customers', ALLOW, 'SELECT (id - (-1))  FROM public.customers   LIMIT (50)'],
    ['SELECT id FROM public.customers LIMIT 5', ALLOW, 'SELECT id  FROM public.customers   LIMIT (5)'],
    ['SELECT id FROM public.customers; SELECT id FROM public.customers', DENY, 'Multiple statements are not permitted.'],
  ]
  for (const [sql, outcome, expected] of cases) {
    it(`${outcome}: ${JSON.stringify(sql)}`, () => {
      const res = pg(sql)
      expect(res.outcome).toBe(outcome)
      if (res.outcome === 'allow') expect(res.sql).toBe(expected)
      else if (expected instanceof RegExp) expect(res.reason.split('\n')[0]).toMatch(expected)
      else expect(res.reason.split('\n')[0]).toBe(expected)
      expect(postgresPreParseRefusal(sql)).toBeUndefined()
    })
  }
})

describe('texts main denied through the parser are still denied, now by name', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ["SELECT id FROM public.customers WHERE name = E''", "unterminated or empty escape string (E'...') at offset 45"],
    ["SELECT id FROM public.customers WHERE name = E'a", "unterminated or empty escape string (E'...') at offset 45"],
    [`SELECT id FROM public.customers WHERE name = E'a${B}`, "unterminated or empty escape string (E'...') at offset 45"],
    ["SELECT id FROM public.customers WHERE name = 'a", 'unterminated string literal at offset 45'],
    ['SELECT id FROM public.customers WHERE name = $$a', 'unterminated dollar-quoted string at offset 45'],
    ['SELECT "id FROM public.customers', 'unterminated or unsupported quoted identifier at offset 7'],
    ['SELECT "a*b" FROM public.customers', 'unterminated or unsupported quoted identifier at offset 7'],
    ["SELECT id /* it's */ FROM public.customers", 'unterminated string literal at offset 15'],
    ["SELECT 1E'x' FROM public.customers", 'escape string directly after a number at offset 8'],
  ]
  for (const [sql, reason] of cases) {
    it(JSON.stringify(sql), () => {
      // The parser on its own still refuses each of these: the pre-scan adds no refusal here.
      expect(() => within(2000, () => parse(sql))).toThrow()
      expect(pg(sql)).toMatchObject({ outcome: 'deny', reason: `Failed to parse SQL: ${reason}` })
    })
  }
})

describe('an escape string the lexer closes only by its retry', () => {
  // Its first reading takes `''` as a doubled quote and runs to the end. The
  // lexer then retries and ends the literal at the last `''`, whose second
  // quote opens the next token. The pre-scan follows that reading, so these
  // are decided as main decided them; the retry's cost is the parse budget's.
  const allowed: ReadonlyArray<readonly [string, string]> = [
    [`SELECT id /* E'a''b${B}' */ FROM public.customers`, 'SELECT id  FROM public.customers   LIMIT (50)'],
    ["SELECT id /* ' */ /* ' */ FROM public.customers", 'SELECT id  FROM public.customers   LIMIT (50)'],
  ]
  for (const [sql, expected] of allowed) {
    it(`allowed as before: ${JSON.stringify(sql)}`, () => {
      expect(within(2000, () => parse(sql))).toHaveLength(1)
      expect(postgresPreParseRefusal(sql)).toBeUndefined()
      expect(pg(sql)).toMatchObject({ outcome: 'allow', sql: expected })
    })
  }
  it('an escape string with no doubled quote after its first item still closes nowhere', () => {
    expect(postgresLexRefusal(`SELECT E'''${" ".repeat(10)}`)).toMatch(/escape string/)
    expect(postgresLexRefusal(`SELECT E'a${B}`)).toMatch(/escape string/)
  })
  it('a retry the parser cannot finish in time is denied by the budget, not by a hang', () => {
    // The retry tries about two readings per whitespace character after the
    // doubled quote; sixty of them is past any wait.
    const sql = `SELECT id /* E'a''b${B}' */${' '.repeat(60)}FROM public.customers`
    expect(postgresPreParseRefusal(sql)).toBeUndefined()
    const res = gate((s) => PG.guardQuery(s), sql, 10_000)
    expect(res).toMatchObject({ outcome: 'deny' })
    expect((res as { reason: string }).reason).toMatch(/^Failed to parse SQL: the Postgres parser did not finish within 1000 ms/)
    expect(res.ms).toBeLessThan(POSTGRES_PARSE_BUDGET.ms + 1500)
  }, 15_000)
})

describe('the length bound', () => {
  const pad = (chars: number) => {
    const head = "SELECT id FROM public.customers WHERE name = '"
    return `${head}${'x'.repeat(chars - head.length - 1)}'`
  }
  it(`a statement of ${MAX_POSTGRES_SQL_CHARS} characters is parsed`, () => {
    const sql = pad(MAX_POSTGRES_SQL_CHARS)
    expect(sql).toHaveLength(MAX_POSTGRES_SQL_CHARS)
    expect(pg(sql).outcome).toBe('allow')
  })
  it('one character more is denied without parsing', () => {
    const res = pg(pad(MAX_POSTGRES_SQL_CHARS + 1))
    expect(res).toMatchObject({
      outcome: 'deny',
      reason: `Failed to parse SQL: the statement is ${MAX_POSTGRES_SQL_CHARS + 1} characters; the Postgres gate parses at most ${MAX_POSTGRES_SQL_CHARS}`,
    })
    expect(res.ms).toBeLessThan(100)
  })
  it('the costliest shape found, at the bound, is answered within the parse budget', () => {
    // FROM t,t,t… grew fastest per character when the bound was chosen. It
    // parses in about half a second here; a slower machine may reach the
    // budget instead. Either way the answer is a deny within the budget.
    const sql = `SELECT * FROM t${',t'.repeat(4088)}`
    expect(sql).toHaveLength(MAX_POSTGRES_SQL_CHARS - 1)
    const res = gate((s) => PG.guardQuery(s), sql, 30_000)
    expect(res.outcome).toBe('deny')
    expect((res as { reason: string }).reason).toMatch(
      /^(Unqualified table 't' is not permitted|Failed to parse SQL: the Postgres parser did not finish within 1000 ms)/,
    )
    expect(res.ms).toBeLessThan(POSTGRES_PARSE_BUDGET.ms + 1500)
  }, 40_000)
  it('the length is checked before any other rule reads the text', () => {
    // A write statement is denied by name when it fits the bound; past the
    // bound the length answers first, so nothing else read the text.
    const write = `DELETE FROM public.customers WHERE note = '${'x'.repeat(MAX_POSTGRES_SQL_CHARS)}'`
    expect(pg('DELETE FROM public.customers')).toMatchObject({ outcome: 'deny', reason: 'Only read-only SELECT/WITH queries are permitted.' })
    const res = pg(write)
    expect(res).toMatchObject({
      outcome: 'deny',
      reason: `Failed to parse SQL: the statement is ${write.length} characters; the Postgres gate parses at most ${MAX_POSTGRES_SQL_CHARS}`,
    })
    expect(res.ms).toBeLessThan(100)
  })
  it('a longer one never reaches the parser', () => {
    const res = pg(`SELECT * FROM t${',t'.repeat(16_000)}`)
    expect(res.outcome).toBe('deny')
    expect(res.ms).toBeLessThan(100)
  })
})

describe('the pre-scan agrees with the parser on random text', () => {
  // The pre-scan restates how the parser's lexer finds its tokens. If a parser
  // upgrade changes that, these properties are what goes red:
  //   refused      -> the parser refuses the same text
  //   not refused  -> with every whitespace character written 32 times, still
  //                   not refused, and the parser answers inside the deadline.
  //                   One whitespace character after a missed opener would then
  //                   cost 2^32 retries.
  //   closed only by the lexer's retry -> still not refused once widened, and
  //                   the parser answers the unwidened text inside the
  //                   deadline. Widened, its cost is the parse budget's.
  const ATOMS = [
    "E'", "e'", "'", "'", "''", '"', '""', '$$', '$', '$1', B, `${B}'`, `${B} `, B + B, ' ', ' ', '\n', '\r', '\t',
    ' ', '--', '-', '#-', '#', '/*', '*/', '*', 'a', 'E', 'e', '1', ',', '.', 'x', 'é', '_', 'SELECT ',
    ' FROM t', '(', ')', '>', '::', ';',
  ]
  let seed = 20261129
  const rnd = () => {
    seed = (seed + 0x6d2b79f5) >>> 0
    let t = seed
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  const parses = (sql: string, deadlineMs: number): boolean => {
    try {
      within(deadlineMs, () => parse(sql))
      return true
    } catch (err) {
      if ((err as { code?: string }).code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') throw err
      return false
    }
  }

  it('4,000 texts built from quotes, openers, comment marks and whitespace', () => {
    let refused = 0
    let retried = 0
    let read = 0
    for (let k = 0; k < 4000; k++) {
      let sql = rnd() < 0.6 ? 'SELECT ' : ''
      const atoms = 1 + Math.floor(rnd() * 14)
      for (let i = 0; i < atoms; i++) sql += ATOMS[Math.floor(rnd() * ATOMS.length)]
      const scan = postgresLexScan(sql)
      if (scan.refusal) {
        refused += 1
        expect(parses(sql, 5000), `refused, but the parser reads ${JSON.stringify(sql)}`).toBe(false)
      } else if (scan.retries > 0) {
        // An escape string that closes only by the lexer's retry: the parser
        // pays about two tries per whitespace character after its last `''`,
        // so this text is not widened. Unwidened it has at most a few dozen.
        retried += 1
        expect(postgresLexRefusal(sql.replace(/\s/g, (ws) => ws.repeat(32)))).toBeUndefined()
        if (parses(sql, 5000)) read += 1
      } else {
        const wide = sql.replace(/\s/g, (ws) => ws.repeat(32))
        expect(postgresLexRefusal(wide), `refused once widened: ${JSON.stringify(sql)}`).toBeUndefined()
        if (parses(wide, 5000)) read += 1
      }
    }
    // Both branches are exercised, and some of the accepted texts are real statements.
    expect(refused).toBeGreaterThan(1000)
    expect(4000 - refused).toBeGreaterThan(1000)
    expect(read).toBeGreaterThan(100)
  }, 120_000)

  it("1,000 texts with an escape string whose last quote before the end is a doubled one", () => {
    // Random atoms rarely build one: any lone quote after the opener closes it
    // the first way. Here nothing after the opener is a lone quote except
    // through a backslash, so only the retry can close the escape string.
    const NO_LONE_QUOTE = ATOMS.filter((a) => a !== "'" && a !== "E'" && a !== "e'")
    const pick = (k: number) => {
      let s = ''
      for (let i = 0; i < k; i++) s += NO_LONE_QUOTE[Math.floor(rnd() * NO_LONE_QUOTE.length)]
      return s
    }
    let retried = 0
    let refused = 0
    for (let k = 0; k < 1000; k++) {
      const sql = `SELECT E'${pick(1 + Math.floor(rnd() * 5))}''${pick(Math.floor(rnd() * 8))}`
      const scan = postgresLexScan(sql)
      if (scan.refusal) {
        refused += 1
        expect(parses(sql, 5000), `refused, but the parser reads ${JSON.stringify(sql)}`).toBe(false)
      } else {
        if (scan.retries > 0) retried += 1
        expect(postgresLexRefusal(sql.replace(/\s/g, (ws) => ws.repeat(32)))).toBeUndefined()
        parses(sql, 5000)
      }
    }
    expect(retried).toBeGreaterThan(30)
    expect(refused).toBeGreaterThan(100)
  }, 120_000)
})
