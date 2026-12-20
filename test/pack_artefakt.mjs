#!/usr/bin/env node
/**
 * Demoyu kosturmus bir makinede `npm publish` calisirsa ne gider?
 *
 * 08-13'te olculdu: `files` izin listesinde "examples" oldugu icin
 * examples/demo-bank/_keys/audit-ed25519.pem (OZEL IMZA ANAHTARI) ve
 * conarium-receipts.jsonl tarball'a giriyordu. .gitignore npm'i baglamaz;
 * git temiz gorunurken paket kirliydi. README de "not in the npm tarball"
 * diyordu, yani beyan da yanlisti.
 *
 * Bu test artefaktlari GERCEKTEN uretip `npm pack --dry-run --json` ciktisina
 * bakar. test-vectors/ altindaki receipts.jsonl ve .pub.pem ise girmek
 * ZORUNDA: elemenin fazla genis olmadigi da burada kilitlenir.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const demo = join(root, 'examples', 'demo-bank')
const identity = join(root, 'examples', 'per-user-identity')
const keysDir = join(demo, '_keys')
const artefacts = [
  join(keysDir, 'audit-ed25519.pem'),
  join(keysDir, 'audit-ed25519.pub.pem'),
  join(keysDir, 'audit-ed25519.pub.pem.keyid'),
  join(demo, 'conarium-receipts.jsonl'),
  join(demo, 'conarium-audit.jsonl'),
  // mint-token.mjs bunu uretiyor: operatorun token kaydi. gitignore'da var,
  // npm'de YOKTU — 08-13'te olculdu, pakete giriyordu.
  join(identity, 'conarium.tokens.json'),
]

let failed = 0
const pass = (m) => console.log(`PASS  ${m}`)
const fail = (m) => {
  console.error(`FAIL  ${m}`)
  failed++
}

const preexisting = artefacts.filter((p) => existsSync(p))
if (preexisting.length) {
  console.error(`refusing to run: ${preexisting[0]} already exists — bu test kendi urettigini siler`)
  process.exit(2)
}

mkdirSync(keysDir, { recursive: true })
for (const p of artefacts) writeFileSync(p, 'SAHTE-ARTEFAKT-TEST\n')

try {
  // Node 20+ Windows'ta .cmd dosyasini shell olmadan calistirmiyor (EINVAL/ENOENT).
  const win = process.platform === 'win32'
  const res = spawnSync(win ? 'npm.cmd' : 'npm', ['pack', '--dry-run', '--json'], {
    cwd: root,
    encoding: 'utf8',
    shell: win,
  })
  // ⛔ Burada process.exit() YOK: finally'yi atlar ve uretilen OZEL ANAHTARI
  // repoda birakir. Anahtar birakmaya karsi yazilmis test, anahtar birakamaz.
  if (res.status !== 0) {
    console.error(res.stderr || res.stdout || '(cikti yok)')
    throw new Error('npm pack --dry-run basarisiz')
  }
  // npm 10: `[{ files }]`. Newer npm: `{ "@scope/name": { files } }`.
  const parsed = JSON.parse(res.stdout.trim())
  const listing = Array.isArray(parsed) ? parsed[0] : parsed[Object.keys(parsed)[0]]
  if (!listing?.files) throw new Error('npm pack --json: files list missing')
  const files = listing.files.map((f) => f.path.replace(/\\/g, '/'))

  const leaked = files.filter((f) => f.startsWith('examples/') && /_keys\/|\.jsonl$|\.pem$|\.keyid$/.test(f))
  if (leaked.length) fail(`uretilmis artefakt tarball'da: ${leaked.join(', ')}`)
  else pass('examples/ altindaki anahtar ve JSONL artefaktlari tarball disinda')

  // Sinif kontrolu, ornek kontrolu DEGIL. 08-13'te examples/ altindaki sizinti
  // kapatildi ama ayni delik test-vectors/ altinda duruyordu: git .gitignore ile
  // ozel anahtari diskaridi tutuyor, npm ise `files` izin listesi yuzunden onu
  // pakete koyuyordu. 0.2.0 YAYINLANDI ve icinde bir BEGIN PRIVATE KEY vardi —
  // ustelik ayni pakette giden test-vectors/README.md "ozel yarisi yayinlanmadi
  // ve yayinlanmayacak" diyordu. Paket kendi belgesini yalanlamayacak.
  const privateKeys = files.filter((f) => f.endsWith('.pem') && !f.endsWith('.pub.pem'))
  if (privateKeys.length) fail(`pakette OZEL ANAHTAR var: ${privateKeys.join(', ')}`)
  else pass('pakette tek bir ozel anahtar yok (yalnizca *.pub.pem)')

  const publicKey = files.filter((f) =>
    f === 'test-vectors/keys/vector-key.pub.pem' ||
    f === 'test-vectors/keys/vector-key.pub.pem.keyid' ||
    f === 'test-vectors/keys/receipt-vector-key.pub.pem' ||
    f === 'test-vectors/keys/receipt-vector-key.pub.pem.keyid' ||
    f === 'test-vectors/keys/audit-boundary-key.pub.pem' ||
    f === 'test-vectors/keys/audit-boundary-key.pub.pem.keyid' ||
    f === 'test-vectors/keys/receipt-boundary-key.pub.pem' ||
    f === 'test-vectors/keys/receipt-boundary-key.pub.pem.keyid',
  )
  if (publicKey.length !== 8) {
    fail(`vektor ACIK anahtarlari ve keyid yan dosyalari pakette olmali (bulunan: ${publicKey.length}) — yoksa dogrulayici her vektore 13 der`)
  } else pass('vektorlerin acik anahtarlari + keyid yan dosyalari yerinde')

  // ⛔ KARA LISTE DEGIL, BEYAZ LISTE. Ayni sinif hata bugun UC kez cikti:
  // examples/_keys (ozel anahtar) → kapatildi · test-vectors ozel anahtari →
  // kapatildi · examples/per-user-identity/conarium.tokens.json (operatorun token
  // kaydi) → yine girdi. Her seferinde .gitignore temiz gorunuyordu, cunku
  // gitignore npm'i BAGLAMAZ. Desen eklemekle bitmiyor: burada examples/ altindan
  // pakete girmesine IZIN VERILEN dosyalarin tam listesi duruyor. Yeni bir ornek
  // dosyasi eklendiginde bu liste BILEREK guncellenecek; uretilmis hicbir dosya
  // sessizce gecemeyecek.
  const EXAMPLES_ALLOWLIST = [
    'examples/claude-desktop-config.json',
    'examples/cursor-mcp-settings.json',
    'examples/custom-sql/README.md',
    'examples/custom-sql/conarium.config.json',
    'examples/custom-sql/memory-executor.mjs',
    'examples/demo-bank/README.md',
    'examples/demo-bank/conarium.config.json',
    'examples/demo-bank/docker-compose.yml',
    'examples/demo-bank/prove-mask.mjs',
    'examples/demo-bank/prove-receipt.mjs',
    'examples/demo-bank/seed.sql',
    'examples/per-user-identity/README.md',
    'examples/per-user-identity/mint-token.mjs',
    'examples/per-user-identity/policy.overlay.json',
    'examples/per-user-identity/prove-identity.mjs',
    'examples/per-user-identity/rollback.sh',
    'examples/proof-service/README.md',
  ].sort()
  const packedExamples = files.filter((f) => f.startsWith('examples/')).sort()
  const unexpected = packedExamples.filter((f) => !EXAMPLES_ALLOWLIST.includes(f))
  const absent = EXAMPLES_ALLOWLIST.filter((f) => !packedExamples.includes(f))
  if (unexpected.length) fail(`examples/ altindan IZINSIZ dosya paketlendi: ${unexpected.join(', ')}`)
  else if (absent.length) fail(`beklenen ornek dosyasi pakete girmedi: ${absent.join(', ')}`)
  else pass(`examples/ tam olarak izin verilen ${EXAMPLES_ALLOWLIST.length} dosyayi tasiyor`)

  // A script that names one machine's home directory is an operator's own tool,
  // not part of the package.
  const machineBound = files.filter(
    (f) => f.startsWith('scripts/') && /[A-Za-z]:[\\/]+Users[\\/]/.test(readFileSync(join(root, f), 'utf8')),
  )
  if (machineBound.length) fail(`scripts carrying one machine's paths were packed: ${machineBound.join(', ')}`)
  else pass('no packed script names a machine-specific home directory')

  const vectorReceipts = files.filter((f) => f.startsWith('test-vectors/') && f.endsWith('.jsonl'))
  const vectorKeys = files.filter((f) => f.startsWith('test-vectors/') && (f.endsWith('.pub.pem') || f.endsWith('.keyid')))
  if (!vectorReceipts.length) fail('test-vectors/*.jsonl tarball\'dan dustu — ucuncu taraf vektorleri kosturamaz')
  else if (!vectorKeys.length) fail('test-vectors acik anahtari/keyid dustu — dogrulayici her makbuza 13 der')
  else pass(`konformans vektorleri etkilenmedi (${vectorReceipts.length} jsonl, ${vectorKeys.length} anahtar dosyasi)`)

  const teaching = files.filter((f) => f.startsWith('docs/teaching/'))
  if (teaching.length) fail(`docs/teaching/ in the tarball: ${teaching.join(', ')}`)
  else pass('docs/teaching/ is outside the tarball')

  const hetzner = files.filter((f) => f.startsWith('deploy/hetzner/'))
  if (hetzner.length) fail(`Hetzner ops scripts tarball'da (elemeli): ${hetzner.join(', ')}`)
  else pass('Hetzner ops scripts tarball disinda')

  const limitations = ['LIMITATIONS.md', 'LIMITATIONS.tr.md'].filter((f) => files.includes(f))
  if (limitations.length !== 2) fail(`LIMITATIONS.md / LIMITATIONS.tr.md pakette yok (bulunan: ${limitations.join(', ') || 'hiç'})`)
  else pass('LIMITATIONS.md ve LIMITATIONS.tr.md tarballda')

  if (!files.includes('docs/COUNTERSIGN.md')) fail('docs/COUNTERSIGN.md tarballda yok — karşı-imza iddiası paketten düşmüş')
  else pass('docs/COUNTERSIGN.md tarballda')

  const envFiles = files.filter((f) => /(^|\/)\.env($|\.)/.test(f))
  if (envFiles.length) fail(`pakette .env var: ${envFiles.join(', ')}`)
  else pass('pakette .env yok')

  const pkgJson = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  const installHooks = ['preinstall', 'install', 'postinstall', 'prepare'].filter((k) => pkgJson.scripts?.[k])
  if (installHooks.length) fail(`package.json kurulum kancası var: ${installHooks.join(', ')}`)
  else pass('package.json preinstall/install/postinstall/prepare yok (prepublishOnly = build, kurulumda çalışmaz)')
} catch (e) {
  fail(e.message)
} finally {
  // Listeden tek tek: yeni bir artefakt eklendiginde temizligi unutmak,
  // repoda anahtar/token birakmak demek.
  for (const p of artefacts) rmSync(p, { force: true })
  rmSync(keysDir, { recursive: true, force: true })
  const left = artefacts.filter((p) => existsSync(p))
  if (left.length) fail(`temizlik eksik, artefakt kaldi: ${left.join(', ')}`)
}

console.log(`\npack artefakt testleri: ${failed === 0 ? 'hepsi gecti' : `${failed} basarisiz`}`)
process.exit(failed === 0 ? 0 : 1)
