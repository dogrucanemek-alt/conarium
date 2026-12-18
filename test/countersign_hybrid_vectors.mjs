/**
 * Hybrid countersign records shared by the Node CLI test and the Go diff.
 * Built from the service so the signed bytes are the ones a caller would save.
 */
import { createHash, generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import request from 'supertest'
import { createAnchorService } from '../dist/anchor-service.js'

const HASH = 'sha256:' + 'ab'.repeat(32)
const HASH2 = 'sha256:' + 'cd'.repeat(32)

function derivePqKeyId(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(der).digest().subarray(0, 8).toString('hex')
}

function flipB64(value) {
  const buf = Buffer.from(value, 'base64')
  buf[0] ^= 0xff
  return buf.toString('base64')
}

function writeRecord(dir, name, record) {
  const file = join(dir, name)
  writeFileSync(file, JSON.stringify(record) + '\n')
  return file
}

/**
 * @returns {Promise<{dir: string, edPub: string, pqPub: string, cases: object[]}>}
 */
export async function buildHybridVectors() {
  const dir = mkdtempSync(join(tmpdir(), 'cnr-hybrid-vec-'))
  const ed = generateKeyPairSync('ed25519')
  const pq = generateKeyPairSync('ml-dsa-87')
  const edId = 'hybrid-ed'
  const pqId = derivePqKeyId(pq.publicKey)
  const edPub = join(dir, 'ed.pub.pem')
  const pqPub = join(dir, 'pq.pub.pem')
  writeFileSync(edPub, ed.publicKey.export({ type: 'spki', format: 'pem' }))
  writeFileSync(edPub + '.keyid', edId + '\n')
  writeFileSync(pqPub, pq.publicKey.export({ type: 'spki', format: 'pem' }))
  writeFileSync(pqPub + '.keyid', pqId + '\n')

  const stamp = async () => Buffer.from('ots').toString('base64')
  const upgrade = async () => ({ upgraded: true, block: 1, ots: Buffer.from('up').toString('base64') })
  const hybrid = createAnchorService({
    storePath: join(dir, 'hybrid.jsonl'),
    tokens: new Map([['tok', 'acme']]),
    publicBaseUrl: 'https://anchor.example/',
    signingKey: { keyId: edId, privateKey: ed.privateKey },
    pqSigningKey: { keyId: pqId, privateKey: pq.privateKey },
    stamp,
    upgrade,
  })
  const created = await request(hybrid.app).post('/anchor').set('authorization', 'Bearer tok').send({ hash: HASH })
  if (created.status !== 201) throw new Error(`hybrid submit ${created.status}`)
  if ((await hybrid.runStamp()).stamped !== 1) throw new Error('hybrid stamp failed')
  if ((await hybrid.runUpgrade()).upgraded !== 1) throw new Error('hybrid upgrade failed')
  const rows = hybrid.readStore()
  const byType = Object.fromEntries(rows.map((row) => [row.type, row]))

  const classic = createAnchorService({
    storePath: join(dir, 'classic.jsonl'),
    tokens: new Map([['tok', 'acme']]),
    publicBaseUrl: 'https://anchor.example/',
    signingKey: { keyId: edId, privateKey: ed.privateKey },
    stamp,
    upgrade,
  })
  const classicCreated = await request(classic.app).post('/anchor').set('authorization', 'Bearer tok').send({ hash: HASH2 })
  if (classicCreated.status !== 201) throw new Error(`classic submit ${classicCreated.status}`)
  if ((await classic.runStamp()).stamped !== 1) throw new Error('classic stamp failed')
  const classicRows = classic.readStore()
  const classicSubmit = classicRows.find((row) => row.type === 'submit')
  const classicStamp = classicRows.find((row) => row.type === 'stamp')

  const stripped = structuredClone(byType.submit)
  delete stripped.pqSig
  const wrongId = structuredClone(byType.upgrade)
  wrongId.pqSig.keyId = 'ffffeeeeddddcccc'
  const flippedEd = structuredClone(byType.stamp)
  flippedEd.sig.value = flipB64(flippedEd.sig.value)
  const flippedPq = structuredClone(byType.submit)
  flippedPq.pqSig.value = flipB64(flippedPq.pqSig.value)

  const bothOk = { exitCode: 0, ed: 'ok', pq: 'ok' }
  const unsupported = { exitCode: 13, ed: 'ok', pq: 'unsupported-runtime' }
  const cases = [
    {
      name: 'valid hybrid submit',
      file: writeRecord(dir, 'submit.json', byType.submit),
      policy: 'hybrid-optional',
      pinPq: true,
      expect: { capable: bothOk, incapable: unsupported },
    },
    {
      name: 'valid hybrid stamp',
      file: writeRecord(dir, 'stamp.json', byType.stamp),
      policy: 'hybrid-optional',
      pinPq: true,
      expect: { capable: bothOk, incapable: unsupported },
    },
    {
      name: 'valid hybrid upgrade',
      file: writeRecord(dir, 'upgrade.json', byType.upgrade),
      policy: 'hybrid-optional',
      pinPq: true,
      expect: { capable: bothOk, incapable: unsupported },
    },
    {
      name: 'pq signature removed',
      file: writeRecord(dir, 'stripped.json', stripped),
      policy: 'hybrid-optional',
      pinPq: true,
      expect: {
        capable: { exitCode: 13, ed: 'ok', pq: 'missing' },
        incapable: { exitCode: 13, ed: 'ok', pq: 'missing' },
      },
    },
    {
      name: 'wrong pq key id',
      file: writeRecord(dir, 'wrong-id.json', wrongId),
      policy: 'hybrid-optional',
      pinPq: true,
      expect: {
        capable: { exitCode: 13, ed: 'ok', pq: 'invalid' },
        incapable: { exitCode: 13, ed: 'ok', pq: 'invalid' },
      },
    },
    {
      name: 'ed25519 signature byte flipped',
      file: writeRecord(dir, 'flip-ed.json', flippedEd),
      policy: 'hybrid-optional',
      pinPq: true,
      expect: {
        capable: { exitCode: 13, ed: 'invalid', pq: 'ok' },
        incapable: { exitCode: 13, ed: 'invalid', pq: 'unsupported-runtime' },
      },
    },
    {
      name: 'pq signature byte flipped',
      file: writeRecord(dir, 'flip-pq.json', flippedPq),
      policy: 'hybrid-optional',
      pinPq: true,
      expect: {
        capable: { exitCode: 13, ed: 'ok', pq: 'invalid' },
        incapable: { exitCode: 13, ed: 'ok', pq: 'unsupported-runtime' },
      },
    },
    {
      name: 'classic record under hybrid-required',
      file: writeRecord(dir, 'classic-required.json', classicSubmit),
      policy: 'hybrid-required',
      pinPq: false,
      expect: {
        capable: { exitCode: 13, ed: 'ok', pq: 'missing' },
        incapable: { exitCode: 13, ed: 'ok', pq: 'missing' },
      },
    },
    {
      name: 'classic stamp under legacy',
      file: writeRecord(dir, 'classic-stamp.json', classicStamp),
      policy: 'legacy',
      pinPq: false,
      expect: {
        capable: { exitCode: 0, ed: 'ok', pq: 'missing' },
        incapable: { exitCode: 0, ed: 'ok', pq: 'missing' },
      },
    },
  ]
  return { dir, edPub, pqPub, cases }
}
