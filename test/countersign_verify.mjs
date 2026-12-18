/**
 * C4 — offline countersign verifier.
 * RED 2026-08-15: bin/conarium-countersign-verify.mjs does not exist.
 */
import { spawnSync } from 'node:child_process'
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto'
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert'
import request from 'supertest'
import { createPrivateKey } from 'node:crypto'
import { createAnchorService } from '../dist/anchor-service.js'
import { buildHybridVectors, HYBRID_SKIP_REASON } from './countersign_hybrid_vectors.mjs'
import { countersignDigest, judgeCountersign } from '../bin/conarium-countersign-verify.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const BIN = join(ROOT, 'bin', 'conarium-countersign-verify.mjs')

function run(args) {
  const res = spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return { code: res.status ?? 1, stdout: res.stdout || '', stderr: res.stderr || '' }
}

const dir = mkdtempSync(join(tmpdir(), 'cnr-csig-'))
const pair = generateKeyPairSync('ed25519')
const privatePem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
const publicPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString()
const pubPath = join(dir, 'key.pub.pem')
writeFileSync(pubPath, publicPem)
writeFileSync(pubPath + '.keyid', 'c4-test-key\n')

const { app, readStore } = createAnchorService({
  storePath: join(dir, 'anchors.jsonl'),
  tokens: new Map([['tok', 'acme']]),
  publicBaseUrl: 'https://anchor.example/',
  signingKey: { keyId: 'c4-test-key', privateKey: createPrivateKey(privatePem) },
  stamp: async () => Buffer.from('ots').toString('base64'),
})

const created = await request(app).post('/anchor').set('authorization', 'Bearer tok').send({
  hash: 'sha256:' + 'ab'.repeat(32),
})
assert.equal(created.status, 201, `submit failed: ${created.status} ${created.text}`)
const rec = readStore()[0]
const recPath = join(dir, 'record.json')
writeFileSync(recPath, JSON.stringify(rec) + '\n')

const good = run([recPath, '--pubkey', pubPath])
assert.equal(good.code, 0, `valid countersign expected 0, got ${good.code}: ${good.stderr}`)

// The usage line promises <record.json>. Every case above writes one compact
// line, which is the one shape a person is least likely to produce by hand:
// `curl … | jq . > record.json` yields a pretty-printed object whose first line
// is just "{". That was rejected as "invalid JSON" — valid JSON, our own
// documented input, refused.
const prettyPath = join(dir, 'record.pretty.json')
writeFileSync(prettyPath, JSON.stringify(rec, null, 2) + '\n')
const pretty = run([prettyPath, '--pubkey', pubPath])
assert.equal(pretty.code, 0, `pretty-printed record expected 0, got ${pretty.code}: ${pretty.stderr}`)

const broken = JSON.parse(JSON.stringify(rec))
broken.sig.value = broken.sig.value.replace(/A/g, 'B').replace(/B/g, 'A')
if (broken.sig.value === rec.sig.value) broken.sig.value = 'AAAA'
const brokenPath = join(dir, 'broken.json')
writeFileSync(brokenPath, JSON.stringify(broken) + '\n')
const badSig = run([brokenPath, '--pubkey', pubPath])
assert.equal(badSig.code, 13, `broken sig expected 13, got ${badSig.code}: ${badSig.stderr}`)

const schema = run([join(dir, 'nope.json'), '--pubkey', pubPath])
assert.equal(schema.code, 20, `missing file expected 20, got ${schema.code}: ${schema.stderr}`)

const unreachable = run([recPath, '--pubkey', pubPath, '--log-url', 'http://127.0.0.1:1/anchor/missing'])
assert.equal(unreachable.code, 15, `unreachable log expected 15, got ${unreachable.code}: ${unreachable.stderr}`)
assert.match(unreachable.stderr, /could not be checked|could not check/i)

const inclPath = join(dir, 'inclusion.json')
writeFileSync(inclPath, JSON.stringify(created.body.inclusion) + '\n')
const withIncl = run([recPath, '--pubkey', pubPath, '--inclusion', inclPath])
assert.equal(withIncl.code, 0, `inclusion expected 0, got ${withIncl.code}: ${withIncl.stderr}`)

function statuses(stdout) {
  const ed = stdout.match(/^ed25519: (\S+)/m)
  const pq = stdout.match(/^pq: (\S+)/m)
  return { ed: ed?.[1], pq: pq?.[1] }
}

const cap = run(['--pq-capability'])
assert.equal(cap.code, 0, cap.stderr)
const capability = cap.stdout.trim()
assert.ok(capability === 'capable' || capability === 'incapable', capability)

// The pinned-key rule, exercised without ML-DSA: an incapable runtime reports
// unsupported-runtime and legacy does not refuse. Stricter policies do.
// A hybrid record still needs role and edKeyId on that same runtime.
{
  const pair = generateKeyPairSync('ed25519')
  const edKey = { publicKey: pair.publicKey, keyId: 'ed-policy' }
  const pqId = '0011223344556677'
  const pin = { publicKey: null, keyId: pqId }
  const base = {
    type: 'submit',
    id: 'policy',
    digest: 'sha256:' + 'ab'.repeat(32),
    hash: '11'.repeat(32),
    seq: 1,
    prevHash: '00'.repeat(32),
    owner: 'acme',
  }
  function judge(body, policy) {
    const digest = countersignDigest(body)
    const rec = {
      ...body,
      sig: {
        alg: 'Ed25519',
        keyId: edKey.keyId,
        value: cryptoSign(null, Buffer.from(digest, 'utf8'), pair.privateKey).toString('base64'),
      },
    }
    if (typeof body.pqKeyId === 'string') {
      rec.pqSig = { alg: 'ML-DSA-87', keyId: body.pqKeyId, value: Buffer.from('pq').toString('base64') }
    }
    return judgeCountersign(rec, policy, edKey, pin, 'incapable')
  }
  const full = { ...base, edKeyId: edKey.keyId, pqKeyId: pqId, role: 'countersign-submit' }
  const legacy = judge(full, 'legacy')
  assert.equal(legacy.ok, true, `legacy pinned incapable should pass: ${legacy.refusal}`)
  assert.equal(legacy.ed.status, 'ok')
  assert.equal(legacy.pq.status, 'unsupported-runtime')
  const optional = judge(full, 'hybrid-optional')
  assert.equal(optional.ok, false)
  assert.equal(optional.refusal, 'pq-unsupported-runtime')
  assert.equal(optional.pq.status, 'unsupported-runtime')
  const required = judge(full, 'hybrid-required')
  assert.equal(required.ok, false)
  assert.equal(required.refusal, 'pq-unsupported-runtime')
  const noRole = judge({ ...base, edKeyId: edKey.keyId, pqKeyId: pqId }, 'legacy')
  assert.equal(noRole.ok, false)
  assert.equal(noRole.refusal, 'wrong-role')
  assert.equal(noRole.ed.status, 'ok')
  assert.equal(noRole.pq.status, 'unsupported-runtime')
  const noEd = judge({ ...base, pqKeyId: pqId, role: 'countersign-submit' }, 'legacy')
  assert.equal(noEd.ok, false)
  assert.equal(noEd.refusal, 'ed25519-invalid')
  assert.equal(noEd.ed.status, 'invalid')
  const classic = judge(base, 'legacy')
  assert.equal(classic.ok, true, classic.refusal)
  assert.equal(classic.pq.status, 'missing')
}
console.log('PASS  ::  pinned PQ key under legacy does not refuse an unchecked signature')

if (capability === 'capable') {
  const pq = generateKeyPairSync('ml-dsa-87')
  const pqPath = join(dir, 'empty-pq.pub.pem')
  writeFileSync(pqPath, pq.publicKey.export({ type: 'spki', format: 'pem' }))
  writeFileSync(pqPath + '.keyid', '\n')
  const emptySidecar = run([recPath, '--pubkey', pubPath, '--pubkey-pq', pqPath])
  assert.equal(emptySidecar.code, 13, emptySidecar.stderr)
  assert.match(emptySidecar.stderr, /empty keyId sidecar/)
  console.log('PASS  ::  empty PQ key-id sidecar refused')
} else {
  console.log('SKIP  empty PQ key-id sidecar: this runtime has no ML-DSA-87')
}

const skipped = await buildHybridVectors({ probe: () => null, quiet: true })
assert.equal(skipped.hybridSkipped, true)
assert.equal(skipped.reason, HYBRID_SKIP_REASON)
assert.ok(skipped.cases.length >= 2)
assert.ok(skipped.cases.every((c) => c.pinPq === false))

const vectors = await buildHybridVectors()
for (const c of vectors.cases) {
  const args = [c.file, '--pubkey', vectors.edPub, '--policy', c.policy]
  if (c.pinPq) args.push('--pubkey-pq', vectors.pqPub)
  const got = run(args)
  const want = c.expect[capability]
  const seen = statuses(got.stdout)
  assert.equal(got.code, want.exitCode, `${c.name}: exit ${got.code} ${got.stderr}`)
  assert.equal(seen.ed, want.ed, `${c.name}: ed25519 ${seen.ed} stdout=${got.stdout}`)
  assert.equal(seen.pq, want.pq, `${c.name}: pq ${seen.pq} stdout=${got.stdout}`)
}

console.log('PASS  ::  conarium-countersign-verify exit codes 0 / 13 / 15 / 20')
if (vectors.hybridSkipped) {
  console.log(`SKIP  ::  hybrid countersign vectors (${vectors.reason})`)
} else {
  console.log(`PASS  ::  hybrid countersign vectors (${capability})`)
}
process.exit(0)
