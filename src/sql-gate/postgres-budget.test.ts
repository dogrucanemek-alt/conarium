/**
 * The Postgres parse under its time and heap budget.
 *
 * The parse runs on a thread of its own and the caller waits for it with
 * `Atomics.wait`, so a parse that would run long, or grow past its heap, ends
 * with an error instead of holding the process. These tests take the budget
 * down to make that happen on shapes that parse in well under a second with the
 * gate's own budget.
 */
import vm from 'node:vm'
import { parse } from 'pgsql-ast-parser'
import { describe, expect, it } from 'vitest'
import { PostgresConnector } from '../connectors/postgres.js'
import {
  parsePostgresWithinBudget,
  POSTGRES_PARSE_BUDGET,
  stopPostgresParserThread,
} from './postgres-budget.js'

const COMMAS = `SELECT * FROM t${',t'.repeat(4088)}`
const PARENS = `SELECT ${'('.repeat(3995)}1${')'.repeat(3995)} FROM public.customers`

function timed<T>(fn: () => T): { value?: T; error?: Error; ms: number } {
  const t0 = performance.now()
  try {
    return { value: fn(), ms: performance.now() - t0 }
  } catch (err) {
    return { error: err as Error, ms: performance.now() - t0 }
  }
}

describe('the parse door under its budget', () => {
  it('answers what the parser answers', () => {
    for (const sql of [
      'SELECT id FROM public.customers',
      "WITH c AS (SELECT id, email FROM public.customers WHERE name = E'q\\tq') SELECT * FROM c",
      'SELECT a.id, b.total FROM public.a a JOIN public.b b ON b.a_id = a.id WHERE a.id IN (1, 2, 3) ORDER BY 2 DESC LIMIT 5',
      'SELECT id FROM public.customers UNION ALL SELECT id FROM public.customers_backup',
    ]) {
      expect(parsePostgresWithinBudget(sql)).toEqual(parse(sql))
    }
  })

  it("passes the parser's own error through", () => {
    for (const sql of ['SELEC id FROM t', 'SELECT id FROM public.customers WHERE', "SELECT E'a\\'b' FROM t"]) {
      let expected = ''
      try {
        parse(sql)
      } catch (err) {
        expected = (err as Error).message
      }
      expect(expected).not.toBe('')
      expect(() => parsePostgresWithinBudget(sql)).toThrow(expected)
    }
  })

  it('stops a parse that runs past its time, and the next parse is answered', () => {
    parsePostgresWithinBudget('SELECT 1')
    const res = timed(() => parsePostgresWithinBudget(COMMAS, { ms: 50, heapMb: POSTGRES_PARSE_BUDGET.heapMb }))
    expect(res.error?.message).toBe('the Postgres parser did not finish within 50 ms and 256 MB of heap')
    expect(res.ms).toBeLessThan(1000)
    const next = timed(() => parsePostgresWithinBudget('SELECT id FROM public.customers'))
    expect(next.value).toHaveLength(1)
    expect(next.ms).toBeLessThan(5000)
  })

  it('stops a parse that grows past its heap without ending this process', () => {
    // 4,000 nested parentheses need about 180 MB; 16 MB ends the thread with an
    // out-of-memory error. The wait then runs to its time, because a dead
    // thread signals nothing.
    const res = timed(() => parsePostgresWithinBudget(PARENS, { ms: 3000, heapMb: 16 }))
    expect(res.error?.message).toBe('the Postgres parser did not finish within 3000 ms and 16 MB of heap')
    expect(res.ms).toBeLessThan(5000)
    // The gate's budget reads the same text.
    expect(parsePostgresWithinBudget(PARENS)).toHaveLength(1)
  }, 20_000)

  it('a wait cut off from outside does not leave its parse in the way of the next one', () => {
    const sandbox = vm.createContext({ run: () => undefined as unknown })
    sandbox.run = () => parsePostgresWithinBudget(COMMAS, { ms: 20_000, heapMb: POSTGRES_PARSE_BUDGET.heapMb })
    expect(() => vm.runInContext('run()', sandbox, { timeout: 30 })).toThrow(/timed out/)
    // Without the restart the thread would still be on COMMAS, and this would
    // wait for it.
    const next = timed(() => parsePostgresWithinBudget('SELECT 1', { ms: 200, heapMb: POSTGRES_PARSE_BUDGET.heapMb }))
    expect(next.error).toBeUndefined()
    expect(next.value).toHaveLength(1)
  })

  it('starts again after the thread is stopped', () => {
    stopPostgresParserThread()
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
  })
})

describe('the connector parses under the same budget', () => {
  it('a text the parser cannot read is refused by name', async () => {
    const connector = new PostgresConnector({ type: 'postgres', name: 'pg', description: 'fixture', config: { mock: 'true' } })
    await expect(connector.query('SELECT id FROM public.customers WHERE')).rejects.toThrow(/^PostgresConnector cannot parse the query: Unexpected end of input/)
    await expect(connector.query('SELECT id FROM public.customers')).resolves.toMatchObject({ rowCount: 1 })
  })
})
