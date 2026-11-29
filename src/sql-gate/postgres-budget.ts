/**
 * pgsql-ast-parser on a thread of its own, with a time and a heap budget.
 *
 * The parse is synchronous and its cost grows faster than the text: under the
 * gate's length bound, `SELECT * FROM t,t,t,…` still takes about half a second,
 * and a shape nobody has measured yet may take longer or need more memory. A
 * length cannot bound that. Here the caller waits at most `ms` for the answer,
 * and the thread that parses cannot grow its heap past `heapMb`. A parse that
 * misses either is stopped with its thread, and the caller gets an error, which
 * every caller of the parse door already turns into a deny.
 *
 * The wait is synchronous (`Atomics.wait`), so the gate keeps its synchronous
 * signature and the order of its checks. While a parse runs, this thread waits
 * for it, at most `ms`; the parse itself cannot run past that.
 */
import { createRequire } from 'node:module'
import { MessageChannel, receiveMessageOnPort, Worker } from 'node:worker_threads'
import type { Statement } from 'pgsql-ast-parser'

export interface ParseBudget {
  /** Longest wait for one parse, in milliseconds. */
  readonly ms: number
  /** Largest heap the parser thread may grow to, in megabytes. */
  readonly heapMb: number
}

/**
 * The gate's budget. Measured on one machine, near the length bound:
 * statements made of long lists (columns, IN values, OR or AND terms, CASE
 * branches, joins, UNION arms) parse in 40-180 ms; 4,000 nested parentheses in
 * about 250 ms and 180 MB; `FROM t,t,t,…` in 0.5-0.9 s depending on load;
 * `SELECT 1;;;…` does not finish within it.
 */
export const POSTGRES_PARSE_BUDGET: ParseBudget = Object.freeze({ ms: 1000, heapMb: 256 })

/** Longest wait for a new thread to load the parser. It happens once, and again after a stop. */
const STARTUP_MS = 10_000

const PARSER_PATH = createRequire(import.meta.url).resolve('pgsql-ast-parser')

const THREAD_SOURCE = `
'use strict'
const { parentPort, workerData } = require('node:worker_threads')
const { parse } = require(workerData.parserPath)
Atomics.store(workerData.ready, 0, 1)
Atomics.notify(workerData.ready, 0)
parentPort.on('message', ({ sql, port, done }) => {
  let reply
  try {
    reply = { ok: true, statements: parse(sql) }
  } catch (err) {
    reply = { ok: false, message: String(err && err.message) }
  }
  try {
    port.postMessage(reply)
  } catch (err) {
    port.postMessage({ ok: false, message: 'the parse result could not be passed back: ' + String(err && err.message) })
  }
  port.close()
  Atomics.store(done, 0, 1)
  Atomics.notify(done, 0)
})
`

interface ParserThread {
  readonly worker: Worker
  readonly heapMb: number
}

let current: ParserThread | undefined
/** Set while a caller waits. Still set at the next call when the last wait was cut off (a vm timeout, for example). */
let waiting = false

function start(heapMb: number): ParserThread {
  const ready = new Int32Array(new SharedArrayBuffer(4))
  const worker = new Worker(THREAD_SOURCE, {
    eval: true,
    workerData: { parserPath: PARSER_PATH, ready },
    resourceLimits: { maxOldGenerationSizeMb: heapMb },
  })
  const thread: ParserThread = { worker, heapMb }
  // A thread that runs out of heap ends with an 'error' event. Without a
  // listener, that event would end this process.
  worker.on('error', () => {
    if (current === thread) current = undefined
  })
  worker.on('exit', () => {
    if (current === thread) current = undefined
  })
  worker.unref()
  if (Atomics.wait(ready, 0, 0, STARTUP_MS) === 'timed-out') {
    void worker.terminate()
    throw new Error(`the Postgres parser thread did not start within ${STARTUP_MS} ms`)
  }
  return thread
}

function stop(): void {
  const thread = current
  current = undefined
  if (thread) void thread.worker.terminate()
}

/** Ends the parser thread. The next parse starts a new one. */
export function stopPostgresParserThread(): void {
  stop()
}

/** pgsql-ast-parser's `parse`, answered within `budget` or thrown. */
export function parsePostgresWithinBudget(
  sql: string,
  budget: ParseBudget = POSTGRES_PARSE_BUDGET,
): Statement[] {
  // A wait that was cut off left its parse running on the thread.
  if (waiting || (current && current.heapMb !== budget.heapMb)) stop()
  waiting = false
  current ??= start(budget.heapMb)
  const { port1, port2 } = new MessageChannel()
  const done = new Int32Array(new SharedArrayBuffer(4))
  waiting = true
  try {
    current.worker.postMessage({ sql, port: port2, done }, [port2])
    // A thread that died (out of heap) sets nothing, so this wait also ends at `ms`.
    if (Atomics.wait(done, 0, 0, budget.ms) === 'timed-out') {
      stop()
      throw new Error(
        `the Postgres parser did not finish within ${budget.ms} ms and ${budget.heapMb} MB of heap`,
      )
    }
    const received = receiveMessageOnPort(port1)
    const reply = received?.message as
      | { ok: true; statements: Statement[] }
      | { ok: false; message: string }
      | undefined
    if (!reply) {
      stop()
      throw new Error('the Postgres parser thread answered nothing')
    }
    if (!reply.ok) throw new Error(reply.message)
    return reply.statements
  } finally {
    waiting = false
    port1.close()
  }
}
