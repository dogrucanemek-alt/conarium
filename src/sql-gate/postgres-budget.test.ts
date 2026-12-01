/**
 * The Postgres parse under its time and heap budget.
 *
 * The parse runs in a process of its own and the caller waits for it with
 * `Atomics.wait`, so a parse that would run long, or grow past its heap, ends
 * with an error instead of holding or ending this process. These tests take the
 * budget down to make that happen on shapes that parse in well under a second
 * with the gate's own budget.
 */
import vm from 'node:vm'
import { Worker } from 'node:worker_threads'
import { parse, toSql } from 'pgsql-ast-parser'
import { describe, expect, it, vi } from 'vitest'
import { PostgresConnector } from '../connectors/postgres.js'
import { Governance, PolicyError } from '../governance.js'
import { getOwn } from '../safe-object.js'
import {
  decodePostgresParse,
  parsePostgresWithinBudget,
  POSTGRES_PARSE_BUDGET,
  POSTGRES_PARSE_ENCODER_SOURCE,
  POSTGRES_PARSER_PROCESS_OPTIONS,
  stopPostgresParserThread,
} from './postgres-budget.js'

const COMMAS = `SELECT * FROM t${',t'.repeat(4088)}`
const SEMICOLONS = 'SELECT 1' + ';'.repeat(8184)
const DEEP = { ms: 10_000, heapMb: 256 }
const GATE = new Governance({
  allowTables: ['public.customers'],
  denyTables: ['public.secrets'],
  maskColumns: ['*.email'],
  maxRows: 50,
})

const encode = new Function(
  `'use strict'\n${POSTGRES_PARSE_ENCODER_SOURCE}\nreturn encode\n`,
)() as (value: unknown) => unknown

function timed<T>(fn: () => T): { value?: T; error?: Error; ms: number } {
  const t0 = performance.now()
  try {
    return { value: fn(), ms: performance.now() - t0 }
  } catch (err) {
    return { error: err as Error, ms: performance.now() - t0 }
  }
}

/** Own keys, their order, holes, undefined, -0, NaN and prototypes. An explicit stack, including cycles. */
function sameValue(left: unknown, right: unknown): boolean {
  const stack: Array<[unknown, unknown]> = [[left, right]]
  const paired = new Map<object, object>()
  while (stack.length) {
    const [x, y] = stack.pop() as [unknown, unknown]
    if (Object.is(x, y)) continue
    if (typeof x !== 'object' || typeof y !== 'object' || x === null || y === null) return false
    if (Object.getPrototypeOf(x) !== Object.getPrototypeOf(y)) return false
    if (paired.get(x) === y) continue
    if (paired.has(x)) return false
    paired.set(x, y)
    if (Array.isArray(x) || Array.isArray(y)) {
      if (!Array.isArray(x) || !Array.isArray(y)) return false
      if (x.length !== y.length) return false
      for (let i = x.length - 1; i >= 0; i--) {
        const holeX = !Object.prototype.hasOwnProperty.call(x, i)
        const holeY = !Object.prototype.hasOwnProperty.call(y, i)
        if (holeX !== holeY) return false
        if (!holeX) stack.push([x[i], y[i]])
      }
      continue
    }
    const keysX = Object.keys(x)
    const keysY = Object.keys(y)
    if (keysX.length !== keysY.length) return false
    for (let i = keysX.length - 1; i >= 0; i--) {
      if (keysX[i] !== keysY[i]) return false
      stack.push([getOwn(x, keysX[i]), getOwn(y, keysY[i])])
    }
  }
  return true
}

function plusTerms(n: number): string {
  return `SELECT ${Array.from({ length: n }, () => '1').join('+')} FROM public.customers`
}

function largest(build: (n: number) => string): number {
  let lo = 1
  let hi = 8192
  let best = 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (build(mid).length <= 8192) {
      best = mid
      lo = mid + 1
    } else hi = mid - 1
  }
  return best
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

  it('heap exhaustion ends only the parser process', () => {
    // Fails on 902816e: the first call ends the test process, which counts as
    // failing. This replaces the 16 MB heap test. The bound here is 64 MB.
    for (let i = 0; i < 5; i++) {
      expect(() => parsePostgresWithinBudget(SEMICOLONS, { ms: 3000, heapMb: 64 })).toThrow(
        'the Postgres parser did not finish within 3000 ms and 64 MB of heap',
      )
    }
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
  }, 40_000)

  it('the same statement at the production budget, through the gate', () => {
    // Does not have to fail on 902816e: the crash there is not reliable within ten requests.
    for (let i = 0; i < 10; i++) {
      let caught: unknown
      try {
        GATE.guardQuery(SEMICOLONS)
      } catch (err) {
        caught = err
      }
      expect(caught).toBeInstanceOf(PolicyError)
      expect((caught as Error).message).toContain(
        'the Postgres parser did not finish within 1000 ms and 256 MB of heap',
      )
    }
    expect(GATE.guardQuery('SELECT id FROM public.customers').sql).toContain('public.customers')
  }, 60_000)

  it('the parser process options', () => {
    // Fails on 902816e: the parser is a worker thread, and this options object is not exported.
    process.env.CONARIUM_PARSER_ENV_PROBE = '1'
    try {
      const options = POSTGRES_PARSER_PROCESS_OPTIONS
      expect([...options.stdio]).toEqual(['ignore', 'ignore', 'ignore', 'ipc'])
      expect(options.windowsHide).toBe(true)
      expect(options.shell).toBe(false)
      expect(options.execArgv).toEqual([])
      expect(options.execArgv).not.toBe(process.execArgv)
      for (const arg of process.execArgv) expect(options.execArgv).not.toContain(arg)
      const env = options.env
      expect(Object.keys(env).filter((key) => key !== 'SystemRoot')).toEqual([])
      for (const key of Object.keys(process.env)) {
        if (key === 'SystemRoot') continue
        expect(env[key]).toBeUndefined()
      }
      const systemRoot = process.env.SystemRoot ?? process.env.SYSTEMROOT
      if (systemRoot === undefined) expect(env.SystemRoot).toBeUndefined()
      else expect(env.SystemRoot).toBe(systemRoot)
      expect(env.CONARIUM_PARSER_ENV_PROBE).toBeUndefined()
    } finally {
      delete process.env.CONARIUM_PARSER_ENV_PROBE
    }
  })

  it('a wait cut off from outside does not leave its parse in the way of the next one', () => {
    const sandbox = vm.createContext({ run: () => undefined as unknown })
    sandbox.run = () => parsePostgresWithinBudget(COMMAS, { ms: 20_000, heapMb: POSTGRES_PARSE_BUDGET.heapMb })
    expect(() => vm.runInContext('run()', sandbox, { timeout: 30 })).toThrow(/timed out/)
    // Without the restart the process would still be on COMMAS, and this would
    // wait for it.
    const next = timed(() => parsePostgresWithinBudget('SELECT 1', { ms: 200, heapMb: POSTGRES_PARSE_BUDGET.heapMb }))
    expect(next.error).toBeUndefined()
    expect(next.value).toHaveLength(1)
  }, 20_000)

  it('starts again after the parser process is stopped', async () => {
    // The parse does not wait for the stop. The await is only so this stop
    // has settled before a later test calls stopPostgresParserThread: a stop
    // still in progress is the promise that later call joins.
    const stopping = stopPostgresParserThread()
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
    await stopping
  })

  it('ends the relay thread after a parse, and the next parse is answered', async () => {
    // The parse after the stop is answered by a new relay and a new parser
    // process. The two stops at the end both resolve; the second finds no relay.
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
    await expect(stopPostgresParserThread()).resolves.toBeUndefined()
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
    await expect(stopPostgresParserThread()).resolves.toBeUndefined()
    await expect(stopPostgresParserThread()).resolves.toBeUndefined()
  })

  it('two stops started together both wait until the relay thread has exited', async () => {
    // A relay thread cannot exit during a microtask drain. Both calls share
    // one promise, so neither can settle there, before that thread has exited.
    // The parse afterwards is answered by a new relay.
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
    const first = stopPostgresParserThread()
    const second = stopPostgresParserThread()
    expect(second).toBe(first)
    let settled = false
    first.then(
      () => {
        settled = true
      },
      () => {
        settled = true
      },
    )
    for (let i = 0; i < 16; i++) await Promise.resolve()
    expect(settled).toBe(false)
    await first
    expect(settled).toBe(true)
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
  })

  it('a parse started while a stop is in progress is answered', async () => {
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
    const stopping = stopPostgresParserThread()
    let settled = false
    stopping.then(
      () => {
        settled = true
      },
      () => {
        settled = true
      },
    )
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
    expect(settled).toBe(false)
    await stopping
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
  }, 20_000)

  it('the stop keeps a ref until the relay thread has exited', async () => {
    // The relay worker is unref()'d and Atomics.waitAsync does not ref the
    // loop, so the ref'd interval the stop starts is what keeps beforeExit
    // from ending the process before worker.terminate(). The test follows
    // that interval itself, because other timers on this thread can start or
    // end while the stop runs. At the clearInterval call it records whether
    // the interval is still ref'd and whether the relay has emitted 'exit'.
    // Node keeps hasRef() true after a timer is cleared, so the end of the
    // interval is seen at that call.
    expect(parsePostgresWithinBudget('SELECT 1')).toHaveLength(1)
    const realTerminate = Worker.prototype.terminate
    const realClearInterval = globalThis.clearInterval
    let relayExited = false
    const atClear: Array<{ handle: unknown; refd: boolean; relayExited: boolean }> = []
    try {
      vi.spyOn(Worker.prototype, 'terminate').mockImplementation(function (this: Worker) {
        this.once('exit', () => {
          relayExited = true
        })
        return realTerminate.call(this)
      })
      vi.spyOn(globalThis, 'clearInterval').mockImplementation((handle) => {
        const timer = handle as NodeJS.Timeout | undefined
        const refd = typeof timer?.hasRef === 'function' && timer.hasRef()
        atClear.push({ handle, refd, relayExited })
        realClearInterval(handle)
      })
      const setSpy = vi.spyOn(globalThis, 'setInterval')
      let settled = false
      const stopping = stopPostgresParserThread().then(
        () => {
          settled = true
        },
        () => {
          settled = true
        },
      )
      const intervals = setSpy.mock.results.map((result) => result.value as NodeJS.Timeout)
      setSpy.mockRestore()
      const clearOf = (interval: NodeJS.Timeout) => atClear.find((entry) => entry.handle === interval)
      expect(settled).toBe(false)
      expect(relayExited).toBe(false)
      expect(intervals.length).toBeGreaterThan(0)
      for (const interval of intervals) {
        expect(interval.hasRef()).toBe(true)
        expect(clearOf(interval)).toBeUndefined()
      }
      await stopping
      expect(settled).toBe(true)
      expect(relayExited).toBe(true)
      for (const interval of intervals) {
        const entry = clearOf(interval)
        expect(entry).toBeDefined()
        expect(entry?.refd).toBe(true)
        expect(entry?.relayExited).toBe(true)
      }
    } finally {
      vi.restoreAllMocks()
    }
  })

  it('depth parity with the parser', () => {
    // Fails on 902816e: the 1,300-term `+` statement parses in this thread, and
    // the worker's structured clone then throws "Maximum call stack size exceeded".
    // Depths are 500, 1,000, 1,300, 2,000, 3,000 and the largest that fits in
    // 8,192 characters. 1,300 and the largest always run; the others run while
    // the test is inside 35 s, so the whole test stays under 60 s.
    const shapes: ReadonlyArray<{ name: string; build: (n: number) => string }> = [
      { name: '+', build: plusTerms },
      { name: '||', build: (n) => `SELECT ${Array.from({ length: n }, () => "'a'").join('||')}` },
      { name: '::int', build: (n) => `SELECT 1${'::int'.repeat(n)}` },
      { name: "->'a'", build: (n) => `SELECT col${"->'a'".repeat(n)}` },
      { name: 'NOT', build: (n) => `SELECT ${'NOT '.repeat(n)}TRUE` },
      { name: 'unary -', build: (n) => `SELECT ${'-'.repeat(n)}1` },
      { name: '*', build: (n) => `SELECT ${Array.from({ length: n }, () => '1').join('*')}` },
      { name: 'abs', build: (n) => `SELECT ${'abs('.repeat(n)}1${')'.repeat(n)}` },
      { name: 'ARRAY', build: (n) => `SELECT ${'ARRAY['.repeat(n)}1${']'.repeat(n)}` },
      { name: 'coalesce', build: (n) => `SELECT ${'coalesce('.repeat(n)}1${')'.repeat(n)}` },
      { name: 'parentheses', build: (n) => `SELECT ${'('.repeat(n)}1${')'.repeat(n)}` },
    ]
    const jobs: Array<{ name: string; depth: number; sql: string; required: boolean }> = []
    for (const shape of shapes) {
      const max = largest(shape.build)
      const depths = new Set<number>([max])
      for (const depth of [500, 1000, 1300, 2000, 3000]) {
        if (depth <= max) depths.add(depth)
      }
      for (const depth of depths) {
        jobs.push({
          name: shape.name,
          depth,
          sql: shape.build(depth),
          required: depth === 1300 || depth === max,
        })
      }
    }
    jobs.sort((a, b) => Number(b.required) - Number(a.required))
    const started = performance.now()
    let sawPlus1300 = false
    for (const job of jobs) {
      if (!job.required && performance.now() - started > 35_000) continue
      expect(job.sql.length).toBeLessThanOrEqual(8192)
      let direct: unknown
      let thrown = false
      try {
        direct = parse(job.sql)
      } catch {
        thrown = true
      }
      if (thrown) expect(() => parsePostgresWithinBudget(job.sql, DEEP)).toThrow()
      else expect(sameValue(parsePostgresWithinBudget(job.sql, DEEP), direct)).toBe(true)
      if (job.name === '+' && job.depth === 1300) sawPlus1300 = true
    }
    expect(sawPlus1300).toBe(true)
    expect(plusTerms(1300)).toHaveLength(2628)
  }, 60_000)

  it('a deep sum the parser and toSql read in this thread is allowed through the gate', () => {
    // Fails on 902816e: at 1,300 terms the parser and toSql read the statement
    // in this thread, and Governance.guardQuery denies it with "Failed to parse
    // SQL: Maximum call stack size exceeded" from the worker's structured clone.
    // The depths rise so the gate's own walk runs warm first: cold code uses
    // larger stack frames, and toSql then runs out of stack on a shallower sum.
    let checked1300 = false
    for (const n of [400, 700, 1000, 1300]) {
      const sql = plusTerms(n)
      let readable = true
      try {
        for (const statement of parse(sql)) toSql.statement(statement)
      } catch {
        readable = false
      }
      if (!readable) continue
      expect(GATE.guardQuery(sql).sql).toContain('public.customers')
      if (n === 1300) checked1300 = true
    }
    expect(plusTerms(1300)).toHaveLength(2628)
    expect(checked1300).toBe(true)
  }, 30_000)

  it('the codec round-trips values the parser rarely produces', () => {
    // Fails on 902816e: there is no encoder text, and a structured clone cannot
    // round-trip these values out of the worker.
    const roundTrip = (value: unknown): unknown => {
      const back = decodePostgresParse(JSON.parse(JSON.stringify(encode(value))))
      expect(sameValue(back, value)).toBe(true)
      return back
    }
    roundTrip({ a: 1, b: undefined, c: 3 })
    const hole: unknown[] = []
    hole.length = 3
    hole[0] = 1
    hole[2] = 2
    const missing = [1, undefined, 2]
    expect(sameValue(hole, missing)).toBe(false)
    roundTrip(hole)
    roundTrip(missing)
    roundTrip({ z: -0, n: Number.NaN, p: Number.POSITIVE_INFINITY, m: Number.NEGATIVE_INFINITY })
    const shared = { s: 1 }
    const boxed = roundTrip({ a: shared, b: shared }) as { a: typeof shared; b: typeof shared }
    expect(boxed.a).toBe(boxed.b)
    const cycle: { name: string; self?: unknown } = { name: 'c' }
    cycle.self = cycle
    const decoded = roundTrip(cycle) as { self: unknown }
    expect(decoded.self).toBe(decoded)
    roundTrip({ r: 1, k: { a: 2 } })
    const bare = Object.create(null) as { a: number; nested: { b: number } }
    bare.a = 1
    bare.nested = Object.create(null)
    bare.nested.b = 2
    roundTrip(bare)
    expect(() => encode(1n)).toThrow('the parse result holds a value the gate cannot carry: bigint')
    expect(() => encode(new Map())).toThrow('the parse result holds a value the gate cannot carry: Map')
    class Carrier {
      constructor(readonly n: number) {
        void n
      }
    }
    expect(() => encode(new Carrier(1))).toThrow('the parse result holds a value the gate cannot carry: Carrier')
  })

  it("statements equal the parser's own", () => {
    // Does not fail on 902816e: these statements are shallow, so the worker's
    // structured clone still matches the parser.
    const texts = [
      'SELECT id FROM public.customers LIMIT 5',
      'SELECT id FROM public.customers OFFSET 10',
      'SELECT id FROM public.customers LIMIT 5 OFFSET 2',
      'SELECT 1e999',
      'SELECT -0.0',
      'SELECT NULL',
      'SELECT TRUE',
      'SELECT FALSE',
      'SELECT true',
      'SELECT false',
      "SELECT 'line\u2028break'",
      "SELECT 'café'",
      "SELECT 'İstanbul'",
      'SELECT \'snowman \u2603\'',
      'SELECT 1 -- trailing comment\n',
      'SELECT /* block */ 1',
      'SELECT 1; SELECT 2',
      'SELECT 1; SELECT 2; SELECT 3',
      "SELECT 'a''b'",
      'SELECT 1 + 2 * 3',
      'SELECT NULL IS NULL',
      'SELECT 1 IS NOT NULL',
      'SELECT DISTINCT 1',
      'SELECT 1 AS one ORDER BY 1 ASC',
      'SELECT count(*) FROM public.customers',
      "SELECT 'a' LIKE 'a%'",
      'SELECT 1 IN (1, 2, 3)',
      'SELECT 1 BETWEEN 0 AND 2',
      "SELECT CASE WHEN true THEN 'x' ELSE 'y' END",
      'WITH c AS (SELECT 1 AS id) SELECT id FROM c',
      'SELECT ARRAY[1, 2, 3]',
      "SELECT 'a' || 'b'",
      'SELECT -1',
      'SELECT ((1))',
      "SELECT E'a\\n'",
      "SELECT id FROM public.customers WHERE name = E'it''s'",
    ]
    expect(texts.length).toBeGreaterThanOrEqual(30)
    for (const sql of texts) {
      let expected: unknown
      let expectedError: string | undefined
      try {
        expected = parse(sql)
      } catch (err) {
        expectedError = (err as Error).message
      }
      if (expectedError !== undefined) expect(() => parsePostgresWithinBudget(sql)).toThrow(expectedError)
      else expect(sameValue(parsePostgresWithinBudget(sql), expected)).toBe(true)
    }
  }, 30_000)
})

describe('the connector parses under the same budget', () => {
  it('a text the parser cannot read is refused by name', async () => {
    const connector = new PostgresConnector({ type: 'postgres', name: 'pg', description: 'fixture', config: { mock: 'true' } })
    await expect(connector.query('SELECT id FROM public.customers WHERE')).rejects.toThrow(/^PostgresConnector cannot parse the query: Unexpected end of input/)
    await expect(connector.query('SELECT id FROM public.customers')).resolves.toMatchObject({ rowCount: 1 })
  })
})
