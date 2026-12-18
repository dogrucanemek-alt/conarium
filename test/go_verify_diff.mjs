#!/usr/bin/env node
/**
 * Differential run: every frozen vector through Node and Go.
 * One exit-code mismatch is a failure. The vectors are the contract.
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildHybridVectors } from './countersign_hybrid_vectors.mjs'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const manifest = JSON.parse(readFileSync(join(root, 'test-vectors', 'manifest.json'), 'utf8'))
const nodeBin = join(root, 'bin', 'conarium-verify.mjs')
const countersignBin = join(root, 'bin', 'conarium-countersign-verify.mjs')
const goDir = join(root, 'verifiers', 'go')

function goBin() {
  if (process.env.GO_BIN && existsSync(process.env.GO_BIN)) return process.env.GO_BIN
  return 'go'
}

function builtVerifier() {
  const name = process.platform === 'win32' ? 'conarium-verify.exe' : 'conarium-verify'
  return join(goDir, name)
}

function runNode(file, args) {
  return runNodeArgs([file, ...args])
}

function runNodeArgs(args) {
  const r = spawnSync(process.execPath, [nodeBin, ...args], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return r.status ?? 1
}

function runGo(file, args) {
  return runGoArgs([file, ...args])
}

function runGoArgs(args) {
  const r = spawnSync(builtVerifier(), args, {
    cwd: goDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return r.status ?? 1
}

function runCaptured(bin, args) {
  const r = spawnSync(bin, args, {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return { code: r.status ?? 1, stdout: r.stdout || '', stderr: r.stderr || '' }
}

function statuses(stdout) {
  const ed = stdout.match(/^ed25519: (\S+)/m)
  const pq = stdout.match(/^pq: (\S+)/m)
  return { ed: ed?.[1], pq: pq?.[1] }
}

const built = builtVerifier()
const compile = spawnSync(goBin(), ['build', '-o', built, '.'], {
  cwd: goDir,
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'pipe'],
})
if (compile.status !== 0) {
  console.error('FAIL  go build')
  console.error(compile.stderr || compile.stdout)
  process.exit(1)
}

const nodeCap = runCaptured(process.execPath, [countersignBin, '--pq-capability'])
const goCap = runCaptured(builtVerifier(), ['--pq-capability'])
if (nodeCap.code !== 0 || goCap.code !== 0) {
  console.error('FAIL  pq capability probe')
  console.error(nodeCap.stderr || nodeCap.stdout)
  console.error(goCap.stderr || goCap.stdout)
  process.exit(1)
}
const nodeCapability = nodeCap.stdout.trim()
const goCapability = goCap.stdout.trim()
console.log(`capability  node ${nodeCapability}  go ${goCapability}`)

let failed = 0
for (const c of manifest.cases) {
  const file = join(root, 'test-vectors', c.name, 'receipts.jsonl')
  const args = c.args.map((a) => a.replace('KEYS/', join(root, 'test-vectors', 'keys') + '/'))
  const node = runNode(file, args)
  const go = runGo(file, args)
  const nodeExpected = c.expect?.[nodeCapability]?.exitCode ?? c.exitCode
  const goExpected = c.expect?.[goCapability]?.exitCode ?? c.exitCode
  const ok = node === nodeExpected && go === goExpected
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${c.name}  node ${node}/${nodeExpected}  go ${go}/${goExpected}`)
  if (!ok) failed++
}

const tmp = mkdtempSync(join(tmpdir(), 'cnr-go-diff-'))
const pretty = join(tmp, 'pretty.json')
writeFileSync(pretty, '{\n  "a": 1\n}\n')
const mixed = join(tmp, 'mixed')
mkdirSync(mixed)
copyFileSync(join(root, 'test-vectors', '001-single-receipt', 'receipts.jsonl'), join(mixed, 'receipts.jsonl'))
writeFileSync(join(mixed, 'expected-hashes.json'), '{\n  "note": "not a receipt"\n}\n')
const key = join(root, 'test-vectors', 'keys', 'vector-key.pub.pem')
const invocationCases = [
  ['help', ['--help'], 0],
  ['no arguments', [], 2],
  ['unknown flag', ['--not-a-real-flag'], 2],
  ['missing target', [join(tmp, 'missing.jsonl'), '--pubkey', key], 2],
  ['missing target without unrelated key flag', [join(tmp, 'missing.jsonl')], 2],
  ['valid JSON that is not JSONL', [pretty, '--pubkey', key], 2],
  ['directory skips named non-receipt JSON', [mixed, '--pubkey', key], 0],
]
for (const [name, args, expected] of invocationCases) {
  const node = runNodeArgs(args)
  const go = runGoArgs(args)
  const ok = node === expected && go === expected && node === go
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}  expected ${expected}  node ${node}  go ${go}`)
  if (!ok) failed++
}

const hybrid = await buildHybridVectors()
for (const c of hybrid.cases) {
  const args = ['--countersign', c.file, '--pubkey', hybrid.edPub, '--policy', c.policy]
  if (c.pinPq) args.push('--pubkey-pq', hybrid.pqPub)
  const node = runCaptured(process.execPath, [countersignBin, ...args.filter((a) => a !== '--countersign')])
  const go = runCaptured(builtVerifier(), args)
  const wantNode = c.expect[nodeCapability]
  const wantGo = c.expect[goCapability]
  const seenNode = statuses(node.stdout)
  const seenGo = statuses(go.stdout)
  const ok = node.code === wantNode.exitCode && go.code === wantGo.exitCode
    && seenNode.ed === wantNode.ed && seenNode.pq === wantNode.pq
    && seenGo.ed === wantGo.ed && seenGo.pq === wantGo.pq
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${c.name}  node ${node.code} ${seenNode.ed}/${seenNode.pq}  go ${go.code} ${seenGo.ed}/${seenGo.pq}`)
  if (!ok) {
    console.error(node.stderr)
    console.error(go.stderr)
    failed++
  }
}

try {
  execFileSync(goBin(), ['vet', '.'], { cwd: goDir, stdio: 'pipe' })
  console.log('PASS  go vet')
} catch (err) {
  console.log('FAIL  go vet')
  console.error(err.stderr?.toString() || err.message)
  failed++
}

process.exit(failed === 0 ? 0 : 1)
