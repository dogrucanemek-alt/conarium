#!/usr/bin/env node
/**
 * conarium-anchor-service — run the hosted anchoring endpoint.
 *
 * Usage:
 *   CONARIUM_ANCHOR_TOKENS=./anchor.tokens.json \
 *   CONARIUM_ANCHOR_BASE_URL=https://anchor.conarium.dev \
 *   node bin/conarium-anchor-service.mjs
 *
 * Env:
 *   CONARIUM_ANCHOR_TOKENS       required — JSON map of {"token":"owner-id"}
 *   CONARIUM_ANCHOR_BASE_URL     required — public origin used to build verify URLs
 *   CONARIUM_ANCHOR_SIGNING_KEY  required — Ed25519 private PEM path
 *   CONARIUM_ANCHOR_KEY_ID       optional — else read <pem>.keyid
 *   CONARIUM_ANCHOR_PQ_SIGNING_KEY  optional — ML-DSA-87 private PEM. Unset: classic records.
 *                                 Set, and this Node cannot sign and verify ML-DSA-87: exit 2
 *                                 before listen. CONARIUM_ANCHOR_PQ_KEY_ID, if set, must equal
 *                                 the id derived from that public key.
 *   CONARIUM_ANCHOR_STORE        default ./anchor-store.jsonl
 *   CONARIUM_ANCHOR_PORT         default 8797
 *   CONARIUM_ANCHOR_HOST         default 127.0.0.1 (put a TLS proxy in front)
 *   CONARIUM_ANCHOR_RATE         default 60 submissions per owner per minute
 *   CONARIUM_ANCHOR_UPGRADE_MINUTES  default 60; 0 disables the background pass
 *
 * Exits non-zero on missing configuration rather than starting an endpoint that
 * accepts anonymous writes — an anchoring service anyone can write to is a disk
 * filling up, not a service. A countersign service without a key is not one.
 */
import { existsSync, statSync } from 'fs'
import { createAnchorService, loadTokensFile, readTokensSnapshot } from '../dist/anchor-service.js'
import { loadAnchorPqSigningKey, loadAnchorSigningKey, pqRuntimeReady, setPqProbeFaultForTests } from '../dist/keys.js'

// Test seam only. The probe itself does not read the environment. A fault can
// only make the probe fail, so a configured PQ key then refuses to start.
const probeFault = process.env.CONARIUM_PQ_PROBE_FAULT
if (probeFault === 'sign' || probeFault === 'verify' || probeFault === 'both') {
  setPqProbeFaultForTests(probeFault)
}

function need(name) {
  const v = process.env[name]
  if (!v) {
    console.error(`missing required env ${name}`)
    process.exit(2)
  }
  return v
}

const tokensPath = need('CONARIUM_ANCHOR_TOKENS')
const baseUrl = need('CONARIUM_ANCHOR_BASE_URL')
const signingKeyPath = need('CONARIUM_ANCHOR_SIGNING_KEY')

if (!existsSync(tokensPath)) {
  console.error(`token file not found: ${tokensPath}`)
  process.exit(2)
}

let tokens = loadTokensFile(tokensPath)
if (tokens.size === 0) {
  console.error(`token file ${tokensPath} defines no tokens — refusing to start`)
  process.exit(2)
}
let lastMtime = statSync(tokensPath).mtimeMs

function currentTokens() {
  try {
    const st = statSync(tokensPath)
    if (st.mtimeMs === lastMtime) return tokens
    const snap = readTokensSnapshot(tokensPath)
    if (!snap.authoritative) {
      console.error('token reload not authoritative — keeping previous set')
      return tokens
    }
    tokens = snap.tokens
    lastMtime = st.mtimeMs
  } catch {
    console.error('token reload failed — keeping previous set')
  }
  return tokens
}

if (!existsSync(signingKeyPath)) {
  console.error(`signing key file not found: ${signingKeyPath}`)
  process.exit(2)
}

let signingKey
try {
  signingKey = loadAnchorSigningKey()
} catch (err) {
  console.error(err.message)
  process.exit(2)
}

let pqSigningKey
const pqKeyPath = process.env.CONARIUM_ANCHOR_PQ_SIGNING_KEY
if (pqKeyPath) {
  if (!existsSync(pqKeyPath)) {
    console.error(`PQ signing key file not found: ${pqKeyPath}`)
    process.exit(2)
  }
  try {
    pqSigningKey = loadAnchorPqSigningKey()
    if (!pqRuntimeReady()) {
      console.error('createAnchorService: ML-DSA-87 runtime unsupported')
      process.exit(2)
    }
  } catch (err) {
    console.error(err.message)
    process.exit(2)
  }
}

const storePath = process.env.CONARIUM_ANCHOR_STORE ?? './anchor-store.jsonl'
const port = Number(process.env.CONARIUM_ANCHOR_PORT ?? 8797)
const host = process.env.CONARIUM_ANCHOR_HOST ?? '127.0.0.1'
const submitsPerMinute = Number(process.env.CONARIUM_ANCHOR_RATE ?? 60)
const upgradeMinutes = Number(process.env.CONARIUM_ANCHOR_UPGRADE_MINUTES ?? 60)

let app
let runUpgrade
let runStamp
try {
  ;({ app, runUpgrade, runStamp } = createAnchorService({
    storePath,
    tokens,
    getTokens: currentTokens,
    publicBaseUrl: baseUrl,
    submitsPerMinute,
    signingKey,
    ...(pqSigningKey ? { pqSigningKey } : {}),
  }))
} catch (err) {
  console.error(err.message)
  process.exit(2)
}

app.listen(port, host, () => {
  console.log(`conarium-anchor listening on http://${host}:${port}`)
  console.log(`  store   ${storePath}`)
  console.log(`  owners  ${new Set(tokens.values()).size}`)
  console.log(`  keyId   ${signingKey.keyId}`)
  console.log(`  public  ${baseUrl}`)
})

// Bitcoin confirmation takes hours, so nobody should have to remember to run
// the upgrade. This loop is the difference between a proof and a promise.
if (upgradeMinutes > 0) {
  const tick = async () => {
    try {
      const s = await runStamp()
      if (s.stamped) console.log(`stamped log head (${s.stamped}/${s.attempted})`)
      const r = await runUpgrade()
      if (r.upgraded) console.log(`upgraded ${r.upgraded}/${r.checked} pending stamp(s)`)
    } catch (err) {
      console.error(`maintenance pass failed: ${err.message}`)
    }
  }
  setInterval(tick, upgradeMinutes * 60_000).unref?.()
  setTimeout(tick, 10_000).unref?.()
}
