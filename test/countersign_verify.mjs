/**
 * C4 — offline countersign verifier.
 * RED 2026-08-15: bin/conarium-countersign-verify.mjs does not exist.
 */
import { spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto'
import { existsSync, mkdtempSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert'
import request from 'supertest'
import { createPrivateKey } from 'node:crypto'
import { createAnchorService } from '../dist/anchor-service.js'
import { buildHybridVectors, HYBRID_SKIP_REASON } from './countersign_hybrid_vectors.mjs'
import { countersignDigest, judgeCountersign } from '../bin/countersign-verify-lib.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const BIN = join(ROOT, 'bin', 'conarium-countersign-verify.mjs')
const LIB = join(ROOT, 'bin', 'countersign-verify-lib.mjs')

function runAt(bin, args, env) {
  const res = spawnSync(process.execPath, [bin, ...args], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: env ? { ...process.env, ...env } : process.env,
  })
  return { code: res.status ?? 1, stdout: res.stdout || '', stderr: res.stderr || '' }
}

function run(args, env) {
  return runAt(BIN, args, env)
}

// npm's Unix bin is a symlink. On Windows a file symlink needs a privilege this
// process does not have, so the fallback is a directory junction: Node then
// reports the junction path in argv and the real file in import.meta.url, which
// is the same split that makes the strict path compare skip main().
function verifierThroughLink(linkDir) {
  const fileLink = join(linkDir, 'conarium-countersign-verify')
  try {
    symlinkSync(BIN, fileLink)
    return { path: fileLink, kind: 'symlink' }
  } catch (err) {
    if (err.code !== 'EPERM' && err.code !== 'EACCES') throw err
    const via = join(linkDir, 'via')
    symlinkSync(dirname(BIN), via, 'junction')
    return { path: join(via, 'conarium-countersign-verify.mjs'), kind: 'junction' }
  }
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

{
  const linkDir = join(dir, 'invoked-not-real')
  mkdirSync(linkDir)
  const linked = verifierThroughLink(linkDir)
  assert.notEqual(resolve(linked.path), resolve(BIN), 'the invocation path has to be a different path than the real file')
  const invalid = runAt(linked.path, [brokenPath, '--pubkey', pubPath])
  assert.notEqual(
    invalid.code,
    0,
    `verifier through ${linked.kind} exited 0 on an invalid record\nstdout=${invalid.stdout}\nstderr=${invalid.stderr}`,
  )
  assert.equal(invalid.code, 13, `verifier through ${linked.kind} expected 13, got ${invalid.code}: ${invalid.stderr}`)
  const valid = runAt(linked.path, [recPath, '--pubkey', pubPath])
  assert.equal(valid.code, 0, `verifier through ${linked.kind} on a valid record expected 0, got ${valid.code}: ${valid.stderr}`)
  console.log(`PASS  ::  verifier through ${linked.kind} exits 13 on a broken signature and 0 on a valid record`)
}

const libraryRan = runAt(LIB, [brokenPath, '--pubkey', pubPath])
assert.equal(libraryRan.code, 20, `the library file must not exit 0: ${libraryRan.stdout}\n${libraryRan.stderr}`)
assert.match(libraryRan.stderr, /library/)

const npmBinName = process.platform === 'win32' ? 'conarium-countersign-verify.cmd' : 'conarium-countersign-verify'
const npmBin = join(ROOT, 'node_modules', '.bin', npmBinName)
if (existsSync(npmBin)) {
  const invalid = spawnSync(npmBin, [brokenPath, '--pubkey', pubPath], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: process.platform === 'win32',
  })
  const code = invalid.status ?? 1
  assert.notEqual(code, 0, `npm bin on an invalid record exited 0\n${invalid.stdout}\n${invalid.stderr}`)
  assert.equal(code, 13, `npm bin expected 13, got ${code}: ${invalid.stderr}`)
  console.log('PASS  ::  generated .bin entry exits 13 on a broken signature')
} else {
  console.log('SKIP  npm bin: node_modules/.bin/conarium-countersign-verify is not generated here')
}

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
  function judge(body, policy, pqPin = pin) {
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
    return judgeCountersign(rec, policy, edKey, pqPin, 'incapable')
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
  const classic = judge(base, 'legacy', { publicKey: null, keyId: null })
  assert.equal(classic.ok, true, classic.refusal)
  assert.equal(classic.pq.status, 'missing')
}
console.log('PASS  ::  pinned PQ key under legacy does not refuse an unchecked signature')

// The block above calls judgeCountersign and never loads a key. This one runs the
// CLI, including --pubkey-pq, with the same probe fault the anchor service uses.
{
  const der = Buffer.from('00112233445566778899aabbccddeeff', 'hex')
  const pqId = createHash('sha256').update(der).digest().subarray(0, 8).toString('hex')
  const pqPath = join(dir, 'unparsed-pq.pub.pem')
  writeFileSync(pqPath, `-----BEGIN PUBLIC KEY-----\n${der.toString('base64')}\n-----END PUBLIC KEY-----\n`)
  writeFileSync(pqPath + '.keyid', `${pqId}\n`)
  const body = {
    type: 'submit',
    id: 'fault-load',
    digest: 'sha256:' + 'ab'.repeat(32),
    hash: '11'.repeat(32),
    seq: 1,
    prevHash: '00'.repeat(32),
    owner: 'acme',
    edKeyId: 'c4-test-key',
    pqKeyId: pqId,
    role: 'countersign-submit',
  }
  const digest = countersignDigest(body)
  const rec = {
    ...body,
    sig: {
      alg: 'Ed25519',
      keyId: 'c4-test-key',
      value: cryptoSign(null, Buffer.from(digest, 'utf8'), pair.privateKey).toString('base64'),
    },
    pqSig: { alg: 'ML-DSA-87', keyId: pqId, value: Buffer.from('pq').toString('base64') },
  }
  const faultRec = join(dir, 'fault-load.json')
  writeFileSync(faultRec, JSON.stringify(rec) + '\n')
  const loaded = [faultRec, '--pubkey', pubPath, '--pubkey-pq', pqPath]
  const fault = { CONARIUM_PQ_PROBE_FAULT: 'both' }

  // With no probe fault the outcome depends on the runtime: one that can check
  // ML-DSA refuses the unparseable key; one that cannot (Node 20/22) never
  // loads it, and legacy accepts with the PQ signature unsupported-runtime.
  const strict = run([...loaded, '--policy', 'legacy'])
  if (capability === 'capable') {
    assert.equal(strict.code, 13, strict.stderr)
    assert.match(strict.stderr, /invalid public PEM/)
  } else {
    assert.equal(strict.code, 0, `legacy on an incapable runtime expected 0, got ${strict.code}: ${strict.stderr}\n${strict.stdout}`)
    assert.equal(statuses(strict.stdout).ed, 'ok')
    assert.equal(statuses(strict.stdout).pq, 'unsupported-runtime')
  }

  const pinnedClassic = run([recPath, '--pubkey', pubPath, '--pubkey-pq', pqPath, '--policy', 'legacy'], fault)
  assert.equal(pinnedClassic.code, 13, `a pinned PQ key with no pqSig must be refused: ${pinnedClassic.stdout}\n${pinnedClassic.stderr}`)
  assert.equal(statuses(pinnedClassic.stdout).ed, 'ok')
  assert.equal(statuses(pinnedClassic.stdout).pq, 'missing')
  assert.match(pinnedClassic.stderr, /pq signature missing/)

  const legacy = run([...loaded, '--policy', 'legacy'], fault)
  assert.equal(legacy.code, 0, `legacy with the probe fault expected 0, got ${legacy.code}: ${legacy.stderr}\n${legacy.stdout}`)
  assert.equal(statuses(legacy.stdout).ed, 'ok')
  assert.equal(statuses(legacy.stdout).pq, 'unsupported-runtime')

  const optional = run([...loaded, '--policy', 'hybrid-optional'], { CONARIUM_PQ_PROBE_FAULT: 'verify' })
  assert.equal(optional.code, 13, optional.stderr)
  assert.equal(statuses(optional.stdout).ed, 'ok')
  assert.equal(statuses(optional.stdout).pq, 'unsupported-runtime')

  const required = run([...loaded, '--policy', 'hybrid-required'], { CONARIUM_PQ_PROBE_FAULT: 'sign' })
  assert.equal(required.code, 13, required.stderr)
  assert.equal(statuses(required.stdout).pq, 'unsupported-runtime')

  const emptyPath = join(dir, 'unparsed-empty.pub.pem')
  writeFileSync(emptyPath, readFileSync(pqPath))
  writeFileSync(emptyPath + '.keyid', '\n')
  const empty = run([faultRec, '--pubkey', pubPath, '--pubkey-pq', emptyPath, '--policy', 'legacy'], fault)
  assert.equal(empty.code, 13, empty.stderr)
  assert.match(empty.stderr, /empty keyId sidecar/)

  const mismatchPath = join(dir, 'unparsed-mismatch.pub.pem')
  writeFileSync(mismatchPath, readFileSync(pqPath))
  writeFileSync(mismatchPath + '.keyid', 'ffffeeeeddddcccc\n')
  const mismatch = run([faultRec, '--pubkey', pubPath, '--pubkey-pq', mismatchPath, '--policy', 'legacy'], fault)
  assert.equal(mismatch.code, 13, mismatch.stderr)
  assert.match(mismatch.stderr, /does not match/)

  const wrongAlg = run([faultRec, '--pubkey', pubPath, '--pubkey-pq', pubPath, '--policy', 'legacy'], fault)
  assert.equal(wrongAlg.code, 13, wrongAlg.stderr)
  assert.match(wrongAlg.stderr, /expected ML-DSA-87/)

  const privPath = join(dir, 'pq-private.pem')
  writeFileSync(privPath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }))
  const priv = run([faultRec, '--pubkey', pubPath, '--pubkey-pq', privPath, '--policy', 'legacy'], fault)
  assert.equal(priv.code, 13, priv.stderr)
  assert.match(priv.stderr, /private PEM/)

  const brokenEd = { ...rec, sig: { ...rec.sig, value: rec.sig.value.replace(/A/g, 'B').replace(/B/g, 'A') } }
  if (brokenEd.sig.value === rec.sig.value) brokenEd.sig.value = 'AAAA'
  const brokenEdPath = join(dir, 'fault-broken-ed.json')
  writeFileSync(brokenEdPath, JSON.stringify(brokenEd) + '\n')
  const edBad = run([brokenEdPath, '--pubkey', pubPath, '--pubkey-pq', pqPath, '--policy', 'legacy'], fault)
  assert.equal(edBad.code, 13, `${edBad.stdout}\n${edBad.stderr}`)
  assert.match(edBad.stderr, /signature invalid/)

  const forced = run(['--pq-capability'], fault)
  assert.equal(forced.code, 0, forced.stderr)
  assert.equal(forced.stdout.trim(), 'incapable')
  const ignored = run(['--pq-capability'], { CONARIUM_PQ_PROBE_FAULT: 'capable' })
  assert.equal(ignored.code, 0, ignored.stderr)
  assert.equal(ignored.stdout.trim(), capability)
  console.log('PASS  ::  CLI legacy accepts an unparsed PQ key when the probe fault is set')
}

if (capability === 'capable') {
  const pq = generateKeyPairSync('ml-dsa-87')
  const pqPath = join(dir, 'empty-pq.pub.pem')
  writeFileSync(pqPath, pq.publicKey.export({ type: 'spki', format: 'pem' }))
  writeFileSync(pqPath + '.keyid', '\n')
  const emptySidecar = run([recPath, '--pubkey', pubPath, '--pubkey-pq', pqPath])
  assert.equal(emptySidecar.code, 13, emptySidecar.stderr)
  assert.match(emptySidecar.stderr, /empty keyId sidecar/)
  const emptyFault = run([recPath, '--pubkey', pubPath, '--pubkey-pq', pqPath], { CONARIUM_PQ_PROBE_FAULT: 'both' })
  assert.equal(emptyFault.code, 13, emptyFault.stderr)
  assert.match(emptyFault.stderr, /empty keyId sidecar/)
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

if (!vectors.hybridSkipped) {
  const pinned = vectors.cases.find((c) => c.name === 'pinned pq key under legacy')
  assert.ok(pinned, 'pinned legacy vector missing')
  const pinnedArgs = [pinned.file, '--pubkey', vectors.edPub, '--pubkey-pq', vectors.pqPub, '--policy', 'legacy']
  const faulted = run(pinnedArgs, { CONARIUM_PQ_PROBE_FAULT: 'verify' })
  assert.equal(faulted.code, 0, `${faulted.stderr}\n${faulted.stdout}`)
  assert.equal(statuses(faulted.stdout).ed, 'ok')
  assert.equal(
    statuses(faulted.stdout).pq,
    'unsupported-runtime',
    `a faulted probe must not report the PQ signature as checked: ${faulted.stdout}`,
  )
  const optional = run(
    [pinned.file, '--pubkey', vectors.edPub, '--pubkey-pq', vectors.pqPub, '--policy', 'hybrid-optional'],
    { CONARIUM_PQ_PROBE_FAULT: 'both' },
  )
  assert.equal(optional.code, 13, optional.stderr)
  assert.equal(statuses(optional.stdout).pq, 'unsupported-runtime')
  const flipped = vectors.cases.find((c) => c.name === 'pq signature byte flipped')
  const flippedLegacy = run(
    [flipped.file, '--pubkey', vectors.edPub, '--pubkey-pq', vectors.pqPub, '--policy', 'legacy'],
    { CONARIUM_PQ_PROBE_FAULT: 'both' },
  )
  assert.equal(flippedLegacy.code, 0, `${flippedLegacy.stderr}\n${flippedLegacy.stdout}`)
  assert.equal(statuses(flippedLegacy.stdout).pq, 'unsupported-runtime')
  if (capability === 'capable') {
    const checked = run(pinnedArgs)
    assert.equal(checked.code, 0, checked.stderr)
    assert.equal(statuses(checked.stdout).pq, 'ok')
  }
  console.log('PASS  ::  CLI loads a real PQ key and does not treat a faulted probe as verified')
}

console.log('PASS  ::  conarium-countersign-verify exit codes 0 / 13 / 15 / 20')
if (vectors.hybridSkipped) {
  console.log(`SKIP  ::  hybrid countersign vectors (${vectors.reason})`)
} else {
  console.log(`PASS  ::  hybrid countersign vectors (${capability})`)
}
process.exit(0)
