/**
 * pgsql-ast-parser in a process of its own, with a time and a heap budget.
 *
 * The parse is synchronous and its cost grows faster than the text. A length
 * cannot bound that. The caller waits at most `ms` for the answer. The process
 * that parses is started with a heap of `heapMb` megabytes, and exhausting that
 * heap ends only that process. A parse that does not answer within `ms`, or
 * whose process exits while the parse is pending, is stopped and the caller
 * gets an error, which every caller of the parse door already turns into a deny.
 *
 * The statements come back as a flat table. Nothing on the way reads or writes
 * them by recursion, so a deep statement is not denied for its shape.
 *
 * The wait is synchronous (`Atomics.wait`), so the gate keeps its synchronous
 * signature and the order of its checks. A relay thread only moves strings; it
 * has no heap limit. The parser process inherits neither this process's
 * arguments nor its environment. A query that arrives while the parser process
 * is starting waits for that start, up to the startup allowance, in addition
 * to `ms`.
 */
import { createRequire } from 'node:module'
import { MessageChannel, receiveMessageOnPort, Worker } from 'node:worker_threads'
import type { Statement } from 'pgsql-ast-parser'
import { setOwn } from '../safe-object.js'

export interface ParseBudget {
  /** Longest wait for one parse, in milliseconds. The startup wait is separate. */
  readonly ms: number
  /** Heap of the parser process, in megabytes (`--max-old-space-size`). */
  readonly heapMb: number
}

/**
 * The gate's budget: one second and 256 MB of heap, in the parser's own
 * process. A statement it does not finish within that is denied. A query can
 * also wait for the process to start when it arrives while that process
 * restarts.
 */
export const POSTGRES_PARSE_BUDGET: ParseBudget = Object.freeze({ ms: 1000, heapMb: 256 })

/** Longest wait for a new parser process to load the parser. It is in addition to `ms`. */
const STARTUP_MS = 10_000

/**
 * Bound, in milliseconds, for two waits. The relay waits this long for the
 * parser child it killed to emit `exit`, then stores its acknowledgement
 * anyway. `stopPostgresParserThread` waits this long for that acknowledgement,
 * then terminates the relay thread anyway.
 */
const RELAY_STOP_ACK_MS = 1000

const PARSER_PATH = createRequire(import.meta.url).resolve('pgsql-ast-parser')

/**
 * The text the parser process runs to flatten a value. Tests turn this same
 * text into a function with `new Function`. An explicit stack walks the value;
 * the table it returns is shallow, so `JSON.stringify` does not follow the
 * value's nesting.
 */
export const POSTGRES_PARSE_ENCODER_SOURCE = `function encode(root) {
  function fail(type) {
    throw new Error('the parse result holds a value the gate cannot carry: ' + type)
  }
  function typeOf(value) {
    var t = typeof value
    if (t !== 'object') return t
    if (value === null) return 'null'
    var proto = Object.getPrototypeOf(value)
    if (proto !== null && typeof proto.constructor === 'function' && proto.constructor.name) {
      return proto.constructor.name
    }
    return 'object'
  }
  function scalar(value) {
    if (value === undefined) return ['u']
    if (value === null) return null
    var t = typeof value
    if (t === 'string' || t === 'boolean') return value
    if (t === 'number') {
      if (Object.is(value, -0)) return ['n', '-0']
      if (value !== value) return ['n', 'NaN']
      if (value === Infinity) return ['n', 'Infinity']
      if (value === -Infinity) return ['n', '-Infinity']
      return value
    }
    fail(typeOf(value))
  }
  function readOwn(obj, key) {
    var desc = Object.getOwnPropertyDescriptor(obj, key)
    if (!desc || !('value' in desc)) fail('accessor')
    return desc.value
  }
  if (root === null || typeof root !== 'object') fail(typeOf(root))
  var table = []
  var ids = new Map()
  var stack = []
  function add(obj) {
    var proto = Object.getPrototypeOf(obj)
    var index = table.length
    ids.set(obj, index)
    if (Array.isArray(obj)) {
      if (proto !== Array.prototype) fail(typeOf(obj))
      if (Object.getOwnPropertySymbols(obj).length) fail('symbol')
      table.push({ a: new Array(obj.length) })
      stack.push({ obj: obj, index: index, slot: 0, array: true })
      return ['r', index]
    }
    if (proto !== Object.prototype && proto !== null) fail(typeOf(obj))
    if (Object.getOwnPropertySymbols(obj).length) fail('symbol')
    var keys = Object.keys(obj)
    var entry = { k: keys, v: new Array(keys.length) }
    if (proto === null) entry.p = null
    table.push(entry)
    stack.push({ obj: obj, index: index, slot: 0, array: false, keys: keys })
    return ['r', index]
  }
  function place(value) {
    if (value !== null && typeof value === 'object') {
      var seen = ids.get(value)
      if (seen !== undefined) return ['r', seen]
      return add(value)
    }
    return scalar(value)
  }
  add(root)
  while (stack.length) {
    var frame = stack[stack.length - 1]
    if (frame.array) {
      if (frame.slot >= frame.obj.length) {
        stack.pop()
        continue
      }
      var i = frame.slot++
      if (!Object.prototype.hasOwnProperty.call(frame.obj, i)) {
        table[frame.index].a[i] = ['h']
        continue
      }
      table[frame.index].a[i] = place(readOwn(frame.obj, String(i)))
    } else {
      if (frame.slot >= frame.keys.length) {
        stack.pop()
        continue
      }
      var j = frame.slot++
      table[frame.index].v[j] = place(readOwn(frame.obj, frame.keys[j]))
    }
  }
  return table
}
`

function parserEnvironment(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  const systemRoot = process.env.SystemRoot ?? process.env.SYSTEMROOT
  if (systemRoot !== undefined) env.SystemRoot = systemRoot
  return env
}

/**
 * What `spawn` uses for the parser process, apart from the heap flag. The heap
 * flag is added per budget. `execArgv` is empty: the process does not inherit
 * this process's arguments. `env` is read when the property is read, and copies
 * `SystemRoot` only.
 */
export const POSTGRES_PARSER_PROCESS_OPTIONS = Object.freeze({
  stdio: Object.freeze(['ignore', 'ignore', 'ignore', 'ipc'] as const),
  windowsHide: true as const,
  shell: false as const,
  execArgv: Object.freeze([] as const),
  get env(): NodeJS.ProcessEnv {
    return Object.freeze(parserEnvironment())
  },
})

function buildChildSource(): string {
  return [
    "'use strict'",
    "process.on('disconnect', function () { process.exit(0) })",
    POSTGRES_PARSE_ENCODER_SOURCE,
    'var parseFn',
    "process.on('message', function (msg) {",
    "  if (!msg || typeof msg.id !== 'number') return",
    '  var reply',
    '  try {',
    '    var table = encode(parseFn(msg.sql))',
    "    reply = { id: msg.id, ok: true, json: JSON.stringify(table) }",
    '  } catch (err) {',
    "    reply = { id: msg.id, ok: false, message: String(err && err.message) }",
    '  }',
    '  try {',
    '    process.send(reply)',
    '  } catch (err) {',
    "    try { process.send({ id: msg.id, ok: false, message: 'the parse result could not be passed back: ' + String(err && err.message) }) } catch (sendErr) {}",
    '  }',
    '})',
    'try {',
    `  parseFn = require(${JSON.stringify(PARSER_PATH)}).parse`,
    "  if (typeof parseFn !== 'function') throw new Error('pgsql-ast-parser has no parse')",
    "  process.send({ ready: true })",
    '} catch (err) {',
    "  try { process.send({ ready: false, message: String(err && err.message) }) } catch (sendErr) {}",
    '  process.exit(1)',
    '}',
    '',
  ].join('\n')
}

const CHILD_SOURCE = buildChildSource()

const RELAY_SOURCE = `
'use strict'
const { spawn } = require('node:child_process')
const { parentPort, workerData } = require('node:worker_threads')

var child = null
var ready = false
var heapMb = null
var pending = null
var seq = 0

function budgetText(ms, mb) {
  return 'the Postgres parser did not finish within ' + ms + ' ms and ' + mb + ' MB of heap'
}

function settle(request, reply) {
  if (request.settled) return
  request.settled = true
  if (request.timer) clearTimeout(request.timer)
  if (request.startupTimer) clearTimeout(request.startupTimer)
  if (pending === request) pending = null
  try { request.port.postMessage(reply) } catch (err) {}
  try { request.port.close() } catch (err) {}
  Atomics.store(request.done, 0, 1)
  Atomics.notify(request.done, 0)
}

function dropChild() {
  var proc = child
  child = null
  ready = false
  if (!proc) return
  proc.__dropped = true
  if (proc.__startTimer) clearTimeout(proc.__startTimer)
  try { proc.kill('SIGKILL') } catch (err) {}
}

function confirmDropped(proc, done) {
  var acked = false
  var timer
  function finish() {
    if (acked) return
    acked = true
    clearTimeout(timer)
    Atomics.store(done, 0, 1)
    Atomics.notify(done, 0)
  }
  timer = setTimeout(finish, ${RELAY_STOP_ACK_MS})
  proc.once('exit', finish)
}

function ensureChild(mb) {
  if (child && heapMb === mb) return
  if (child) dropChild()
  heapMb = mb
  var args = workerData.execArgv.concat([
    '--max-old-space-size=' + String(mb),
    '-e',
    workerData.childSource,
  ])
  var proc = spawn(workerData.execPath, args, {
    stdio: workerData.stdio,
    windowsHide: workerData.windowsHide,
    shell: workerData.shell,
    env: workerData.env,
  })
  child = proc
  ready = false
  proc.unref()
  proc.__startTimer = setTimeout(function () {
    if (child === proc && !ready) {
      try { proc.kill('SIGKILL') } catch (err) {}
    }
  }, workerData.startupMs)
  if (typeof proc.__startTimer.unref === 'function') proc.__startTimer.unref()

  proc.on('message', function (msg) {
    if (child !== proc) return
    if (msg && msg.ready === true) {
      if (child !== proc) return
      ready = true
      if (proc.__startTimer) clearTimeout(proc.__startTimer)
      pump()
      return
    }
    if (msg && msg.ready === false) {
      if (pending && !pending.settled) {
        var failed = pending
        var next = failed.heapMb
        settle(failed, { ok: false, message: budgetText(failed.ms, failed.heapMb) })
        dropChild()
        ensureChild(next)
      } else {
        dropChild()
      }
      return
    }
    if (!msg || !pending || pending.settled || msg.id !== pending.id) return
    var request = pending
    if (msg.ok) settle(request, { ok: true, json: msg.json })
    else settle(request, { ok: false, message: String(msg.message) })
  })

  proc.on('exit', function () {
    if (proc.__startTimer) clearTimeout(proc.__startTimer)
    if (proc.__dropped) return
    if (child === proc) {
      child = null
      ready = false
    }
    if (pending && !pending.settled && (pending.proc === proc || !pending.sent)) {
      var request = pending
      var next = request.heapMb
      settle(request, { ok: false, message: budgetText(request.ms, request.heapMb) })
      ensureChild(next)
    }
  })

  proc.on('error', function () {
    if (proc.__dropped) return
    proc.__dropped = true
    if (child === proc) {
      child = null
      ready = false
    }
    if (pending && !pending.settled && (pending.proc === proc || !pending.sent)) {
      var request = pending
      var next = request.heapMb
      settle(request, { ok: false, message: budgetText(request.ms, request.heapMb) })
      ensureChild(next)
    }
  })
}

function onBudget(request) {
  if (request.settled || pending !== request) return
  var next = request.heapMb
  settle(request, { ok: false, message: budgetText(request.ms, request.heapMb) })
  dropChild()
  ensureChild(next)
}

function pump() {
  if (!pending || pending.sent || pending.settled || !ready || !child) return
  var request = pending
  request.sent = true
  request.proc = child
  request.id = ++seq
  if (request.startupTimer) clearTimeout(request.startupTimer)
  request.timer = setTimeout(function () { onBudget(request) }, request.ms)
  if (typeof request.timer.unref === 'function') request.timer.unref()
  try {
    child.send({ id: request.id, sql: request.sql })
  } catch (err) {
    onBudget(request)
  }
}

parentPort.on('message', function (msg) {
  try {
    if (!msg || msg.type === 'stop') {
      if (pending && !pending.settled) {
        pending.settled = true
        if (pending.timer) clearTimeout(pending.timer)
        if (pending.startupTimer) clearTimeout(pending.startupTimer)
        pending = null
      }
      var dropped = child
      if (dropped && msg && msg.done) confirmDropped(dropped, msg.done)
      dropChild()
      heapMb = null
      if (msg && msg.done && !dropped) {
        Atomics.store(msg.done, 0, 1)
        Atomics.notify(msg.done, 0)
      }
      return
    }
    if (msg.type !== 'parse') return
    if (pending && !pending.settled) {
      var wasSent = pending.sent
      pending.settled = true
      if (pending.timer) clearTimeout(pending.timer)
      if (pending.startupTimer) clearTimeout(pending.startupTimer)
      pending = null
      if (wasSent) dropChild()
    }
    var request = {
      sql: msg.sql,
      port: msg.port,
      done: msg.done,
      ms: msg.ms,
      heapMb: msg.heapMb,
      sent: false,
      settled: false,
    }
    pending = request
    if (!child || heapMb !== msg.heapMb) ensureChild(msg.heapMb)
    request.startupTimer = setTimeout(function () {
      if (request.settled || pending !== request || request.sent) return
      var next = request.heapMb
      settle(request, { ok: false, message: 'the Postgres parser process did not start within ' + workerData.startupMs + ' ms' })
      dropChild()
      ensureChild(next)
    }, workerData.startupMs)
    if (typeof request.startupTimer.unref === 'function') request.startupTimer.unref()
    if (ready) pump()
  } catch (err) {
    if (pending && !pending.settled) {
      settle(pending, { ok: false, message: String(err && err.message) })
    }
  }
})

parentPort.on('close', function () {
  dropChild()
})
`

interface ParseReply {
  ok: true
  json: string
}

interface ParseFailure {
  ok: false
  message: string
}

function isArrayEntry(entry: object): entry is { a: unknown[] } {
  return 'a' in entry && Array.isArray((entry as { a?: unknown }).a)
}

function isObjectEntry(entry: object): entry is { k: unknown[]; v: unknown[]; p?: null } {
  return 'k' in entry && Array.isArray((entry as { k?: unknown }).k) && Array.isArray((entry as { v?: unknown }).v)
}

function markerKind(value: unknown): string | undefined {
  if (!Array.isArray(value) || typeof value[0] !== 'string') return undefined
  return value[0]
}

function resolveValue(raw: unknown, nodes: unknown[]): unknown {
  const kind = markerKind(raw)
  if (kind !== undefined) {
    const marker = raw as unknown[]
    if (kind === 'r') {
      const index = marker[1]
      if (typeof index !== 'number' || !Number.isInteger(index) || index < 0 || index >= nodes.length) {
        throw new Error('the parse result could not be passed back: bad reference')
      }
      return nodes[index]
    }
    if (kind === 'u') return undefined
    if (kind === 'h') return undefined
    if (kind === 'n') {
      if (marker[1] === 'NaN') return Number.NaN
      if (marker[1] === 'Infinity') return Number.POSITIVE_INFINITY
      if (marker[1] === '-Infinity') return Number.NEGATIVE_INFINITY
      if (marker[1] === '-0') return -0
      throw new Error('the parse result could not be passed back: bad number')
    }
    throw new Error('the parse result could not be passed back: bad marker')
  }
  if (raw === null || typeof raw === 'string' || typeof raw === 'boolean' || typeof raw === 'number') return raw
  throw new Error('the parse result could not be passed back: bad value')
}

/**
 * Reads a table produced by `POSTGRES_PARSE_ENCODER_SOURCE`. Every entry is
 * created first. An explicit stack then links them, so the walk does not
 * recurse with the value's depth.
 */
export function decodePostgresParse(table: unknown): unknown {
  if (!Array.isArray(table) || table.length === 0) {
    throw new Error('the parse result could not be passed back: empty table')
  }
  const nodes: unknown[] = new Array(table.length)
  for (let i = 0; i < table.length; i++) {
    const entry = table[i]
    if (!entry || typeof entry !== 'object') throw new Error('the parse result could not be passed back: bad entry')
    if (isArrayEntry(entry)) nodes[i] = new Array(entry.a.length)
    else if (isObjectEntry(entry)) nodes[i] = entry.p === null ? Object.create(null) : {}
    else throw new Error('the parse result could not be passed back: bad entry')
  }
  const stack: Array<{ index: number; slot: number }> = []
  for (let i = table.length - 1; i >= 0; i--) stack.push({ index: i, slot: 0 })
  while (stack.length) {
    const frame = stack[stack.length - 1]
    const entry = table[frame.index] as object
    if (isArrayEntry(entry)) {
      if (frame.slot >= entry.a.length) {
        stack.pop()
        continue
      }
      const slot = frame.slot++
      const raw = entry.a[slot]
      if (markerKind(raw) === 'h') continue
      ;(nodes[frame.index] as unknown[])[slot] = resolveValue(raw, nodes)
    } else {
      const objectEntry = entry as { k: unknown[]; v: unknown[] }
      if (frame.slot >= objectEntry.k.length) {
        stack.pop()
        continue
      }
      const slot = frame.slot++
      const key = objectEntry.k[slot]
      if (typeof key !== 'string') throw new Error('the parse result could not be passed back: bad key')
      setOwn(nodes[frame.index] as object, key, resolveValue(objectEntry.v[slot], nodes))
    }
  }
  return nodes[0]
}

interface RelayState {
  readonly worker: Worker
}

let relay: RelayState | undefined
let trackedHeap: number | undefined
/** Set while a caller waits. Still set at the next call when the last wait was cut off (a vm timeout, for example). */
let waiting = false
/** The stop in progress. Callers that arrive during it share this promise. Cleared when it settles. */
let stopInProgress: Promise<void> | undefined

function budgetError(budget: ParseBudget): Error {
  return new Error(
    `the Postgres parser did not finish within ${budget.ms} ms and ${budget.heapMb} MB of heap`,
  )
}

function ensureRelay(): Worker {
  if (relay) return relay.worker
  const worker = new Worker(RELAY_SOURCE, {
    eval: true,
    workerData: {
      execPath: process.execPath,
      childSource: CHILD_SOURCE,
      startupMs: STARTUP_MS,
      stdio: [...POSTGRES_PARSER_PROCESS_OPTIONS.stdio],
      windowsHide: POSTGRES_PARSER_PROCESS_OPTIONS.windowsHide,
      shell: POSTGRES_PARSER_PROCESS_OPTIONS.shell,
      execArgv: [...POSTGRES_PARSER_PROCESS_OPTIONS.execArgv],
      env: parserEnvironment(),
    },
  })
  worker.unref()
  worker.on('error', () => {
    if (relay?.worker === worker) {
      relay = undefined
      trackedHeap = undefined
    }
  })
  worker.on('exit', () => {
    if (relay?.worker === worker) {
      relay = undefined
      trackedHeap = undefined
    }
  })
  relay = { worker }
  return worker
}

/** Tells the relay to drop the parser process. The relay thread stays, and the next parse reuses it. */
function stop(): void {
  const worker = relay?.worker
  if (!worker) return
  worker.postMessage({ type: 'stop' })
}

interface RelayStopWait {
  waitAsync(
    typedArray: Int32Array,
    index: number,
    value: number,
    timeout: number,
  ):
    | { readonly async: false; readonly value: 'not-equal' | 'timed-out' }
    | { readonly async: true; readonly value: Promise<'ok' | 'timed-out'> }
}

/**
 * Resolves once the relay has stored `done`, or after `ms`. Does not block
 * this thread. Node 20 has `Atomics.waitAsync`; the ES2022 library this file
 * is checked against does not name it.
 */
function waitForRelayStop(done: Int32Array, ms: number): Promise<void> {
  try {
    const waited = (Atomics as unknown as RelayStopWait).waitAsync(done, 0, 0, ms)
    if (!waited.async) return Promise.resolve()
    return waited.value.then(
      () => undefined,
      () => undefined,
    )
  } catch {
    return Promise.resolve()
  }
}

/**
 * Ends the parser child the relay is running and then the relay thread.
 * The promise resolves once that relay thread has exited. The stop is posted
 * first. The relay stores its acknowledgement only after the child it killed
 * has emitted `exit`, or after 1 s if `exit` does not come; with no child
 * running it stores the acknowledgement at once. The thread is terminated
 * after that acknowledgement, or after 1 s if the acknowledgement does not
 * arrive. When the promise resolves, the relay thread has exited, and the
 * parser child it had has exited unless that 1 s bound elapsed without
 * `exit`. While the stop is in progress the event loop stays alive, so
 * awaiting the promise is enough for the thread to have exited before the
 * process ends. A call made during the stop returns the same promise and
 * resolves no earlier. A parse that starts a new relay during the stop is
 * not held up by it and is not ended by it. With no relay and no stop in
 * progress, the promise resolves at once.
 */
export function stopPostgresParserThread(): Promise<void> {
  if (stopInProgress) return stopInProgress
  const worker = relay?.worker
  if (!worker) return Promise.resolve()
  relay = undefined
  trackedHeap = undefined
  const done = new Int32Array(new SharedArrayBuffer(4))
  let posted = false
  try {
    worker.postMessage({ type: 'stop', done })
    posted = true
  } catch {
    posted = false
  }
  // The worker is unref()'d and Atomics.waitAsync does not keep the event
  // loop alive. This timer does, from the moment the stop starts until the
  // relay thread has exited, including when the caller is a beforeExit handler.
  const keepAlive = setInterval(() => {}, 1000)
  stopInProgress = (async () => {
    try {
      if (posted) await waitForRelayStop(done, RELAY_STOP_ACK_MS)
      try {
        await worker.terminate()
      } catch {
        // The thread has already exited.
      }
    } finally {
      clearInterval(keepAlive)
      stopInProgress = undefined
    }
  })()
  return stopInProgress
}

/** pgsql-ast-parser's `parse`, answered within `budget` or thrown. */
export function parsePostgresWithinBudget(
  sql: string,
  budget: ParseBudget = POSTGRES_PARSE_BUDGET,
): Statement[] {
  if (waiting || (trackedHeap !== undefined && trackedHeap !== budget.heapMb)) stop()
  waiting = false
  const worker = ensureRelay()
  trackedHeap = budget.heapMb
  const { port1, port2 } = new MessageChannel()
  const done = new Int32Array(new SharedArrayBuffer(4))
  waiting = true
  try {
    try {
      worker.postMessage(
        { type: 'parse', sql, port: port2, done, ms: budget.ms, heapMb: budget.heapMb },
        [port2],
      )
    } catch {
      void worker.terminate()
      if (relay?.worker === worker) relay = undefined
      trackedHeap = undefined
      throw budgetError(budget)
    }
    const backstop = budget.ms + STARTUP_MS + 1000
    if (Atomics.wait(done, 0, 0, backstop) === 'timed-out') {
      void worker.terminate()
      if (relay?.worker === worker) relay = undefined
      trackedHeap = undefined
      throw budgetError(budget)
    }
    const received = receiveMessageOnPort(port1)
    const reply = received?.message as ParseReply | ParseFailure | undefined
    if (!reply) {
      void worker.terminate()
      if (relay?.worker === worker) relay = undefined
      trackedHeap = undefined
      throw new Error('the Postgres parser process answered nothing')
    }
    if (!reply.ok) throw new Error(reply.message)
    if (typeof reply.json !== 'string') throw new Error('the Postgres parser process answered nothing')
    return decodePostgresParse(JSON.parse(reply.json)) as Statement[]
  } finally {
    waiting = false
    port1.close()
  }
}
