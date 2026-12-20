#!/usr/bin/env node
/**
 * The anchor service refuses to start when a PQ signing key is configured and
 * the runtime cannot sign ML-DSA-87.
 *
 * The bin imports dist/, so this runs after the build (npm run test:checks),
 * not under vitest, which CI runs before the build.
 *
 * Asserted:
 *   1. with only the Ed25519 key, the service starts listening
 *   2. with a PQ key and the probe fault set, it exits 2 before listening
 */
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const ANCHOR_BIN = join(root, 'bin', 'conarium-anchor-service.mjs')
const { writeKeyPairFiles, writePqKeyPairFiles } = await import(new URL('../dist/keys.js', import.meta.url).href)

function mlDsaAvailable() {
  try {
    return generateKeyPairSync('ml-dsa-87').publicKey.asymmetricKeyType === 'ml-dsa-87'
  } catch {
    return false
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer()
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      const port = typeof address === 'object' && address ? address.port : 0
      server.close(() => resolve(port))
    })
    server.on('error', reject)
  })
}

function runAnchorBin(env, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [ANCHOR_BIN], { env, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let settled = false
    const finish = (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ code, stdout, stderr })
    }
    const timer = setTimeout(() => {
      child.kill()
      finish(null)
    }, timeoutMs)
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString()
      if (stdout.includes('listening') && stdout.includes('bin-ed')) child.kill()
    })
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString()
    })
    child.on('exit', (code) => finish(code))
  })
}

if (!mlDsaAvailable()) {
  console.log('SKIP  ::  anchor service PQ probe (this runtime cannot generate ML-DSA-87 keys)')
  process.exit(0)
}

const dir = mkdtempSync(join(tmpdir(), 'conarium-anchor-pq-probe-'))
try {
  const ed = writeKeyPairFiles(join(dir, 'ed'), 'bin-ed')
  const pq = writePqKeyPairFiles(join(dir, 'pq'))
  const tokens = join(dir, 'tokens.json')
  writeFileSync(tokens, JSON.stringify({ tok: 'acme' }))
  const port = await freePort()
  const baseEnv = {
    ...process.env,
    CONARIUM_ANCHOR_TOKENS: tokens,
    CONARIUM_ANCHOR_BASE_URL: 'https://anchor.example',
    CONARIUM_ANCHOR_SIGNING_KEY: ed.privatePath,
    CONARIUM_ANCHOR_STORE: join(dir, 'store.jsonl'),
    CONARIUM_ANCHOR_PORT: String(port),
    CONARIUM_ANCHOR_HOST: '127.0.0.1',
    CONARIUM_ANCHOR_UPGRADE_MINUTES: '0',
  }
  delete baseEnv.CONARIUM_ANCHOR_PQ_SIGNING_KEY
  delete baseEnv.CONARIUM_ANCHOR_PQ_KEY_ID
  delete baseEnv.CONARIUM_PQ_PROBE_FAULT

  const classic = await runAnchorBin(baseEnv)
  assert.match(classic.stdout, /listening/, `classic start: ${classic.stderr}`)
  assert.match(classic.stdout, /bin-ed/)

  const refused = await runAnchorBin({
    ...baseEnv,
    CONARIUM_ANCHOR_PQ_SIGNING_KEY: pq.privatePath,
    CONARIUM_PQ_PROBE_FAULT: 'both',
  })
  assert.equal(refused.code, 2, `${refused.stdout}\n${refused.stderr}`)
  assert.doesNotMatch(refused.stdout, /listening/)
  assert.match(refused.stderr, /unsupported/)
  console.log('PASS  ::  anchor service exits 2 before listening when the PQ key is configured and the probe fails')
} finally {
  rmSync(dir, { recursive: true, force: true })
}
