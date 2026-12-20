# Conarium Receipt Spec

Public specification for **verifiable access receipts**. Schema version
**`conarium-receipt/0.4`** is canonical. The verifier also accepts `0.1`, `0.2`,
and `0.3` forever — published receipts keep their original `v` string; this
document does not change it. A 0.3 receipt is not rewritten, re-hashed, or
re-signed when 0.4 fields appear.

Implements the portable side of EU AI Act Articles 12 (logging) and 19 (content
of logs) for Conarium's governed MCP gateway.

Design source: [`2026-07-29-conarium-receipt-design.md`](https://github.com/dogrucanemek-alt/conarium/blob/main/docs/superpowers/specs/2026-07-29-conarium-receipt-design.md),
in the repository only — it is written in Turkish and the npm package does not
carry it. This document is the normative one either way.

## Official claim (do not widen)

> A Conarium Receipt proves that the records **still in the file** have not been
> altered, reordered, or backdated after they were created, and that none were
> **removed from the middle** of the chain (`prevHash` / `seq`). It does **not**
> prove they were correct at the moment of creation. It cannot, by itself, prove
> that records were not **dropped from the end**: a shorter leftover chain is
> still internally consistent. Catching tail truncation needs a pin from outside
> the file (`--expect-count`, `--expect-last-hash`, an OpenTimestamps anchor, or
> `conarium-reconcile`).

*(TR)* Conarium Makbuzu, dosyada **hâlâ duran** kayıtların oluşturulduktan sonra
değiştirilmediğini, **ortadan** silinmediğini, yeniden sıralanmadığını ve geriye
dönük tarihlenmediğini kanıtlar. **Oluşturma anında doğru olduğunu kanıtlamaz.**
Sondan kesmeyi tek başına göremez.
*(/TR)*

## Media type

| | |
|---|---|
| Media type | `application/vnd.conarium.receipt+json` |
| Single receipt | `.json` — one JSON object, schema `conarium-receipt/0.4` (verifiers also accept `0.1`–`0.3`) |
| Chain (append-only) | `.jsonl` — one receipt object per line, same schema, `chain.seq` contiguous |

The vendor tree is the stable identifier for tools that switch on type rather
than filename. A `.jsonl` file is still `application/vnd.conarium.receipt+json`
with an outer sequence; there is no separate chain media type.

## Schema

Version string: `conarium-receipt/0.4` (verifier also accepts `0.1`, `0.2`, and `0.3` — forever)

| Field | Art. 19 role | Notes |
|---|---|---|
| `ts`, `period` | timestamp / usage period | ISO-8601 |
| `model` | model identification | `source` + provider / name / version — see **Meta provenance** below |
| `client` | calling client | `source` + name / version |
| `destination` | where the result was sent | `value` + `source` — **0.4**. Operator declaration; Conarium does not verify it. Not a policy input. |
| `dataRefs` | reference databases consulted | source + object + field *names* only |
| `policy` | applied governance | decision + rule ids |
| `flags` | triggered policy flags | strings (`denied`, `protected-column-denied`, …) — free list; schema string unchanged |
| `masking` | counts by class | never raw values |
| `disclosure` | bytes that left | **0.4**. Hash of the masked, row-capped payload that was sent — see **Disclosure** below |
| `request.argsHash` | request fingerprint | `sha256:…` of args — not the query text |
| `consentRef` | reserved | always `null` in `conarium-receipt/0.4` (and in 0.1/0.2/0.3). The field exists so a later schema can fill it without renaming. |
| `chain.seq` | coverage backbone | contiguous integer; required even before v0.2 coverage proofs |
| `chain.prevHash` / `chain.hash` | integrity | JCS (RFC 8785 subset) → SHA-256 |
| `sig` | Ed25519 over `chain.hash` | `{ alg, keyId, value }` |
| `anchor` | transparency-log head | `null` when written; filled only after `conarium-stamp` or `conarium-anchor-service` |

`hash = sha256(canonicalize(receipt \ {hash, sig, anchor}))` with `chain.hash`
stripped before hashing. Prefix: `sha256:` + hex.

Raw data **never** enters a field — only numbers, class names, and hashes.

`flags` is a free string array in `conarium-receipt/0.4` (and in 0.3). A query refused
because a `protectedColumns` pattern appeared in a predicate carries
`protected-column-denied` (and `denied`). The flag is a class name — it does
not carry the column value.

`destination` and `disclosure` are **required on 0.4** and **not required on
0.1/0.2/0.3**. An old receipt is not invalid because those fields are absent.

### Meta provenance (one vocabulary)

`model`, `client`, `destination`, and `disclosure` share **one** `source`
vocabulary. There is no second set (`DECLARED` / `OBSERVED` / `VERIFIED` /
`DERIVED`). There is no `verified` value. If attestation arrives later, the
new value will be `attested` — not a boolean flag left empty today.

A receipt never says *"the model was X"* — it says *"X was declared"* or
*"not declared"*.

| `source` | meaning | Who uses it |
|---|---|---|
| `protocol` | measured during the connection (MCP `initialize` → `clientInfo`) | `model`, `client` |
| `measured` | Conarium computed it (a hash of bytes it held) | `disclosure` |
| `operator-declared` | the operator declared it in config; **Conarium did not verify it** | `model`, `client`, `destination` |
| `undeclared` | not declared — value fields are `null`, nothing was invented | all of the above |

### Disclosure (v0.4)

`request.argsHash` binds the request. It does not bind what left. `disclosure`
binds the **exact UTF-8 bytes** sent to the client as the MCP tool
`content[0].text` after masking and the row cap.

```json
"disclosure": {
  "hash": "sha256:…",
  "bytes": 4821,
  "source": "measured"
}
```

Reproduce the hash:

1. Take the string that was returned (for `query`: `JSON.stringify({ rowCount, fields, rows: rows.slice(0, cap), truncated }, null, 2)`).
2. Encode that string as UTF-8. Do **not** re-canonicalise with JCS — the wire bytes are the fact.
3. `hash = "sha256:" + hex(SHA-256(bytes))`.
4. `bytes` is the UTF-8 length.

Same payload → same hash in any process. The raw payload is **not** stored on
the receipt or in the audit JSONL.

On deny or error, or when no payload was serialised:

```json
"disclosure": { "hash": null, "bytes": null, "source": "undeclared" }
```

Which tools write `measured`, and which do not:

| Tool | `disclosure.source` | Why |
|---|---|---|
| `query` | `measured` | The receipt binds the masked, row-capped JSON that left as `content[0].text`. |
| `search` | `measured` | Same: the serialised search result that left. |
| `describe_table` | `measured` | Same: the serialised table description that left. |
| `list_tables` | always `undeclared` | The receipt is cut **per connector**. The response the client sees is the **combined** JSON of every connector that was listed. Hashing that union into one connector's receipt would commit that receipt to bytes it does not cover. |

`undeclared` here is not a fault. A second implementation that sees it on `list_tables` should not treat the receipt as broken.

Nothing is invented. A low-entropy payload (yes/no, a single row) makes the
hash a **verification oracle** — anyone with the receipt can test a guess.
That is a property of the hash, not a bug. It is written in LIMITATIONS. A
nonce does not fix it: the nonce would sit on the receipt next to the hash.

### Destination (v0.4)

```json
"destination": { "value": "openai/gpt-x", "source": "operator-declared" }
```

The value comes from operator config (`audit.receiptDestination`). Conarium
does not verify it. MCP does not carry model identity. Absent:

```json
"destination": { "value": null, "source": "undeclared" }
```

Policy decisions are **not** bound to `destination` in this version.
Binding access to an unverifiable field would present a declaration as
enforcement. Destination-aware policy is a later job; it needs a verification
path first.

Why this exists: **model identity does not exist in the MCP protocol.** A connecting
client never tells the server which model it is using. Writing a fixed value into config
and signing it would mean Conarium attesting to something it never observed — precisely
the claim this whole artifact is supposed to make impossible. Rather than invent a value
or refuse to emit receipts at all, the receipt records the gap.

`undeclared` is a **valid receipt**, not a broken or incomplete one. The verifier counts
them and reports them (`3 receipt(s) verified (2 with undeclared model)`), so a reader is
never left thinking the signature covers a fact it does not. `source` is inside the hash,
so promoting `undeclared` to `operator-declared` after the fact breaks the chain.

This mirrors `actor.assurance`, which answers *how* an identity is known rather than
merely *who* it is, and the coverage declaration's rule that absence is reported as
*"access NOT RECORDED"*, never *"no access occurred"*.

## Verifier

```
conarium-verify <file|dir> --pubkey <path> [--pubkey <path2>] [--legacy-pubkey <path>] [--anchor-check] [--require-head-anchor] [--expect-seq-from N] [--expect-count N] [--expect-last-hash sha256:…] [--strict] [--json]
```

`--expect-count` / `--expect-last-hash` are **opt-in tail pins**. Without them,
a chain that had its last receipts deleted still exits 0 — the remainder is a
valid shorter chain. An unpinned run prints one stderr note and, with `--json`,
`"tailPinned": false`. With a pin, a count or last-hash miss is exit **11** (same
code as a `prevHash` break: the chain as presented is not the chain you pinned).
`--strict` requires a tail pin (else exit 11) and, if `--expect-seq-from` is
omitted, pins the first receipt at seq 1. Default exit codes without `--strict`
are unchanged.

| Exit | Meaning |
|---|---|
| 0 | Chain intact, signatures valid |
| 1 | The tool failed unexpectedly — no verdict was reached |
| 2 | No verdict was reached because the run could not begin — a flag that does not exist, a required argument that was not given, a target that is not there, or an input that could not be read as receipts. No receipt was judged. |
| 10 | Hash mismatch — record altered |
| 11 | `prevHash` break — deleted or inserted; also `--expect-count` / `--expect-last-hash` mismatch |
| 12 | `seq` gap / non-increasing — missing or reordered |
| 13 | Signature invalid / pubkey missing (fail-closed) |
| 14 | Claimed anchor invalid under `--anchor-check`, or `--require-head-anchor` when the head is unanchored. An individual `anchor:null` receipt is skipped, not failed — periodic anchoring leaves most of them null. |
| 15 | Anchor **could not be checked** — calendar unreachable, the OpenTimestamps verifier is not installed, or `--anchor-check` reached no anchor at all because every receipt in the chain is unanchored. Deliberately distinct from 14: "I could not verify this" is not "this is invalid". The digest comparison is performed offline and still holds; only the timestamp attestation is unconfirmed. A verifier that collapsed the two would be asserting something it did not measure. |
| 20 | The input was read as receipts and rejected — a receipt that failed the schema, or a file that is not valid JSON. A one-byte mutation of a signed chain lands here rather than on 2: the bytes were examined. |

Fail-closed: if the verifier is unsure, it does not exit 0.

⚠️ `--anchor-check` over a chain where **no** receipt carries an anchor is exit
**15**, not 0. Each null is still skipped rather than failed, which is right —
but skipping all of them and then reporting success answers the caller's question
from a path that never reached an anchor. The summary line always printed
`0/N anchored`; the exit code was the part that claimed more than was examined,
and the exit code is what a machine reads. `--require-head-anchor` stays 14: the
caller asserted an anchor must be there, and its absence is a failed assertion
rather than an unread one. *Changed in 0.2.40; it was 0 before, and a test had
written the old answer down.*

⚠️ Under `--anchor-check`, an OpenTimestamps **calendar** that cannot be
reached is exit **15** (`anchor could not be checked`) — not 14. Digest
comparison is offline and still holds. A `verify()` error that is *not*
classified as unreachable still falls through to 14. There is no separate
block-explorer client in this repository; `ignoreBitcoinNode: true` is set.
Tracked remainder: unclassified network-shaped errors still share 14 with
"proof does not hold".

## Wire format for a second implementation

An independent implementer built a verifier from the published vectors and the
IETF draft alone. They reached 13/13 — but only after opening this repository's
source, because four things were nowhere in the documents: what the signature
actually covers, that `seq` must advance by exactly one, which absent fields are
schema errors rather than hash mismatches, and in what order the checks run.
A specification that has to be read alongside its own implementation is not
finished. What they had to guess is written down below.

Parts of this section are asserted against the shipped verifier by
`test/spec_wire_contract.mjs` and are marked **measured** where they appear:
the signed payload and its byte length, the order the checks run in, the
required-field table row by row, and the vector counts quoted in prose. If the
code moves and one of those sentences does not, the check fails.

The rest of this section is prose. It describes behaviour the verifier has, and
nothing in the test suite compares it to the code — the same gap the
Implementation Status guard was written to close one document over. Read it as
accurate on the revision that shipped it, not as pinned.

### What the signature covers — measured

`sig.value` is base64 of an Ed25519 signature over the **UTF-8 bytes of the
`chain.hash` string, `sha256:` prefix included** — 71 bytes for a SHA-256
digest (`sha256:` plus 64 hex characters).

It is not the raw 32-byte digest, not the hex without the prefix, and not the
canonical JSON of the receipt. Those are the three natural guesses, and the
guard verifies that a correct signature fails against all three: an
implementation that picks one of them produces receipts nobody else can check,
and discovers this only when a second party tries.

```
payload = utf8("sha256:" + hex(SHA-256(canonical bytes)))     # 71 bytes
sig.value = base64(Ed25519-sign(payload))
```

The three paragraphs that follow are prose, not measured. `sig.alg` is
`Ed25519` — any other value is rejected before the key is loaded.
`sig.keyId` selects the public key from the caller's trust set; an unknown
`keyId` is a signature failure, not a "skip". `sig.value` must be canonical
base64: a re-encodable variant is refused rather than normalised.

The signature covers the hash, and the hash covers the receipt. `hash`, `sig`
and `anchor` are excluded from the bytes that are hashed — which is what lets a
transparency-log anchor be attached after signing, and is also the limit
recorded under **Known gaps**.

### `seq` advances by exactly one

**Measured:** that a gap yields exit 12, and that it is diagnosed before the
signature check. **Not measured:** the non-increasing case and
`--expect-seq-from`, which no vector exercises — stated here rather than left
to be discovered.

`chain.seq` is an integer that increases by **exactly one** between consecutive
receipts. Both failure shapes are exit **12**:

- `seq` not greater than its predecessor — reordered or duplicated;
- `seq` greater by more than one — a receipt is missing.

`prevHash` alone does not catch the second case. A chain with a deleted receipt
can still link correctly if the deletion happened before the successors were
written; only the counter reveals the hole. That is what vector
`005-seq-gap` is for, and a verifier that checks hashes but not `seq` passes it
and is wrong.

`--expect-seq-from N` pins the first receipt of the file to `N`. Without it, a
file whose first receipt is `seq: 7` verifies as a valid *suffix* — the
verifier reports what it can prove, and where a chain starts is not something a
single file can prove.

### Fields whose absence is a schema error (exit 20) — measured

A receipt missing one of these is not a tampered receipt — it is not a receipt.
The distinction matters because the exit code is a diagnosis: reporting exit 10
("record altered") for a document that never had the field would name the wrong
event.

Each row is checked by removing exactly that path from the named vector and
requiring exit 20.

| Path | Checked against |
|---|---|
| `v` | 001-single-receipt |
| `id` | 001-single-receipt |
| `ts` | 001-single-receipt |
| `period` | 001-single-receipt |
| `request` | 001-single-receipt |
| `dataRefs` | 001-single-receipt |
| `policy` | 001-single-receipt |
| `policy.decision` | 001-single-receipt |
| `flags` | 001-single-receipt |
| `masking` | 001-single-receipt |
| `outcome` | 001-single-receipt |
| `actor` | 001-single-receipt |
| `actor.type` | 001-single-receipt |
| `actor.assurance` | 001-single-receipt |
| `chain` | 001-single-receipt |
| `chain.seq` | 001-single-receipt |
| `chain.prevHash` | 001-single-receipt |
| `chain.hash` | 001-single-receipt |
| `consentRef` | 001-single-receipt |
| `anchor` | 001-single-receipt |
| `model` | 001-single-receipt |
| `model.source` | 001-single-receipt |
| `client` | 001-single-receipt |
| `client.source` | 001-single-receipt |
| `disclosure` | 010-disclosure-commitment |
| `disclosure.source` | 010-disclosure-commitment |
| `disclosure.hash` | 010-disclosure-commitment |
| `disclosure.bytes` | 010-disclosure-commitment |
| `destination` | 010-disclosure-commitment |
| `destination.source` | 010-disclosure-commitment |
| `destination.value` | 010-disclosure-commitment |

`consentRef` and `anchor` must be **present and null**, not absent: the two
carry different meanings, and a reader who cannot tell "declared empty" from
"never written" is guessing. The same rule governs `disclosure` and
`destination` under `source: "undeclared"` — the value keys stay, holding
`null`. Vector `013-disclosure-keys-omitted` locks that case.

`model` and `client` are required from v0.3 onward; `disclosure` and
`destination` from v0.4. An older receipt that lacks them is valid at its own
version — the version field decides which rows apply, which is why a v0.3
receipt in a v0.4 chain still verifies (`012-mixed-chain`). A chain that starts
with receipts signed by the audit key and continues with receipts signed by the
receipt key verifies when the verifier is given the receipt key as `--pubkey`
and the audit key as `--legacy-pubkey` (`014-receipt-key-chain`). After the first
receipt signed by the receipt key, a later receipt signed by the audit key is
refused when the audit key is given as `--legacy-pubkey`
(`015-audit-key-after-transition`). A key given as `--pubkey` is current at every
position.

`sig` is deliberately not in this table. A receipt without a signature is a
well-formed receipt that cannot be trusted — exit **13**, not 20.

### Check order — measured

The order is part of the contract, because the exit code is a diagnosis and the
wrong order produces a true verdict with a false reason.

| Order | Check | Exit on failure |
|---|---|---|
| 1st | Schema | 20 |
| 2nd | Recomputed content hash | 10 |
| 3rd | `prevHash` link to the previous receipt | 11 |
| 4th | `seq` advances by exactly one | 12 |
| 5th | Ed25519 signature | 13 |
| 6th | Anchor, only under `--anchor-check` | 14 / 15 |

Receipts are processed in file order, and the first failure ends the run — so
the exit code names the first defective receipt, not the worst one.

Put the signature check first and a deleted receipt (`004`) or a sequence gap
(`005`) reports as a bad signature whenever the offending receipt is also
unsigned. The verdict "do not trust this chain" is unchanged; the operator is
sent to look at the wrong thing. The guard builds exactly that case — it
removes the signature from the one receipt that already breaks the chain — and
requires 11 and 12 rather than 13.

### Canonical form, and where JCS is actually reachable — measured

Content bytes are canonicalised with **JCS (RFC 8785)** and digested with
SHA-256, prefixed `sha256:`. `hash`, `sig` and `anchor` are removed first,
including the nested `chain.hash`.

`expected-hashes.json` publishes those digests, so a second implementation can
compare canonical bytes without holding our private key. Matching them is what
interoperability actually requires; signing is RFC 8032 and none of it is ours.

⚠️ **Correction to an earlier statement.** Up to 0.2.40 this section said the
limit would first bite on "a receipt carrying a float, a large integer, or a
non-ASCII key". No such receipt exists. The receipt body is a fixed shape: its
only numbers are `chain.seq`, `masking.pii` and `outcome.rows`, all small
integers, and every key in it is ASCII. `test/spec_jcs_class.mjs` measures that
across every shipped receipt rather than asserting it here. The limit was real;
it was announced in the wrong place.

Caller-shaped JSON reaches JCS at one point: `hashArgs()`, whose argument is
typed `any` and whose digest becomes `request.argsHash`. It is the only surface
whose *shape* is unbounded — arbitrary keys, arbitrary numbers — and until
0.2.41 its preimages were published nowhere: vector 001 carries
`sha256:abab...`, a placeholder standing in for a hash of nothing.

It is not, however, the only place two implementations can part company.
`canonicalize` also digests countersign records, coverage rows and licence
payloads, and a receipt's string *values* — `actor.id`, `model.name`,
`policy.rules[]` — are free text that nothing constrains to ASCII. Keys are
fixed by the format; values are not. No shipped vector carries a non-ASCII
value today, which `test/spec_jcs_class.mjs` counts rather than asserts,
because the format permits one tomorrow.

A countersign record is one of those bodies. The digest drops `sig` and,
when present, `pqSig`. Optional members that stay inside the signed body
are `edKeyId`, `pqKeyId` and `role`. `pqSig`, when present, is
`{ alg: "ML-DSA-87", keyId, value }` and the value is 4627 bytes. The
Ed25519 `sig.value` is 64 bytes. A verifier that drops only `sig` and
then recomputes the digest will not accept a record that still carries
`pqSig`. The refusals and the three policies (`legacy`,
`hybrid-optional`, `hybrid-required`) are in
[COUNTERSIGN.md](COUNTERSIGN.md).

**What is published now.** [`test-vectors/jcs/`](../test-vectors/jcs/) carries
the preimages, and `test/spec_jcs_class.mjs` measures all of it on every run:

| Evidence | Scope |
|---|---|
| The reference's own six input/expected pairs, compared over bytes | complete |
| 3,000 published IEEE-754 doubles from the reference's number vectors | **sampled** |
| Eight `argsHash` preimages: floats, integers past 2^53, non-ASCII keys, a surrogate-pair sort, escapes, the raw-string branch | complete |
| Eight mutants that must each be caught | complete |

**What is still a limit.** The number vectors are a sample: 3,000 lines of the
reference's 100,000,000, of which the first 2,168 are its deliberate
edge-case block and the rest are drawn from its pseudorandom stream. The space
of IEEE-754 doubles is not covered and cannot be. Separately, the fifteen
*receipt* vectors still exercise none of this — matching
their hashes demonstrates what it always did, no more.

⚠️ One consequence worth stating plainly, because it is the case most likely to
break a second implementation: `hashArgs` does **not** canonicalise a string
argument. It digests the bytes it was handed. An implementation that parses and
re-canonicalises a string argument produces a different `argsHash` for input
both sides consider identical. Vector `008-raw-string` is that case.

### Which document is normative for what — prose

The IETF draft (`standards/`) defines Transformation Evidence and Coverage
Reconciliation, and states that signature and chain verification are **out of
scope** for it. That is deliberate: those belong to the receipt format, not to
the evidence structures layered on top.

So the draft is normative for the evidence structures; **this document is
normative for the receipt wire format** — signature payload, canonical form,
sequence rule, schema requirements and check order. An implementer who reads
only the draft has not been told how to verify a receipt, and should not
conclude the format leaves it open.

## Conformance vectors

A specification that cannot be implemented from the document alone is a blog
post. [`test-vectors/`](../test-vectors/) is the difference: fifteen frozen cases,
the public keys, and a machine-readable manifest.

```
npm run test:vectors
```

Feed each case's `receipts.jsonl` to your verifier with the arguments in
`manifest.json` and compare the exit code. No network, no server, no account.

Two of the cases exist because they are easy to get wrong:

- **005** — the chain still links across a deleted receipt; only `seq` reveals
  the gap. A verifier that checks hashes but not sequence passes it and is wrong.
- **008** — an unsigned receipt with no `--pubkey` still fails. There is no mode
  in which the verifier reports success on a signature it did not check.

The private key is deliberately absent. `expected-hashes.json` publishes the
canonical hashes instead: JCS (RFC 8785) → SHA-256. Match those and your
canonical bytes match ours, which is all interoperability requires — sign with
your own key.

## Coverage declaration (one-sided)

```
conarium-coverage <declaration.json> --pubkey <path> [--receipts <receipts.jsonl>] [--receipt-pubkey <path>] [--legacy-receipt-pubkey <path>] [--expect-seq-from N] [--allow-gaps] [--json]
```

`--pubkey` is the trust set for the coverage declaration itself.
`--receipt-pubkey` is the trust set for current receipt signatures when
`--receipts` is given; if it is omitted, those receipts are checked against
`--pubkey`, so an older invocation keeps working. `--legacy-receipt-pubkey` is
the trust set for receipts signed with the audit key before the first receipt
signed with a current receipt key.

A signed declaration over a period and the declared scope (`policy.allowTables`):
is the receipt chain contiguous, which declared objects have recorded access and
which do not. The declaration says **"access NOT RECORDED", never "no access
occurred"** — an absent record is ambiguous by nature.

| Exit | Meaning |
|---|---|
| 0 | Declaration signature valid (+ consistent with receipts if given), chain contiguous. Unpinned window start is printed, not a silent complete. |
| 1 | The tool failed unexpectedly — no verdict was reached |
| 2 | No verdict was reached because the run could not begin — a flag that does not exist, a required argument that was not given, or a declaration or receipts file that is not there. Nothing was judged. |
| 12 | Chain has gaps — coverage incomplete (`--allow-gaps` verifies authenticity only); also `--expect-seq-from` miss |
| 13 | Signature invalid / pubkey missing (fail-closed); also a receipt Ed25519 failure under `--receipts` |
| 20 | Schema invalid — the declaration was read and failed the schema |
| 30 | Inconsistent with the receipts file |

## Reconciliation (two-sided, v0.1)

```
conarium-reconcile --before <snapshot.json> --after <snapshot.json> --receipts <receipts.jsonl> [--skew <duration>] [--profile <path>] [--json] [--json-v2] [--result-v2 <path>]
```

The coverage declaration is one-sided: it reports what the receipt chain says
about itself. Reconciliation adds the other side — **the database's own query
counters** — and answers the question receipts alone cannot:

> *The database recorded query activity in this window. Is every bit of it
> receipted — or did something reach the data without passing through the
> gateway?*

Snapshots are taken from the data source's counters (reference implementation:
PostgreSQL `pg_stat_statements`, per role — see `scripts/pg-snapshot.sql`),
once at window start and once at window end, as
`conarium-dbsnapshot/0.1` documents:

```json
{ "v": "conarium-dbsnapshot/0.1", "ts": "…", "role": "conarium_c2",
  "source": "pg_stat_statements",
  "entries": [ { "queryid": "…", "query": "…", "calls": 76 } ] }
```

A query pattern whose calls increased during the window, touching a user table
no in-window receipt covers, is reported as **UNRECONCILED**: access was
**recorded by the database but not receipted**. The gateway may have been
bypassed, or the receipt sink failed — the tool states that fact and does not
claim intent.

Rules that keep the verdict honest:

- **Per pattern and per table, never per call count.** One REST request can
  produce more than one SQL statement (PostgREST does), so call counts and
  receipt counts are not compared 1:1.
- **A clean run means object attribution, not coverage.** Exit 0 says every
  counted pattern names a table for which a receipt exists in the same window.
  One receipt naming a table clears any number of further statements against
  that table inside that window, so the result establishes pattern and object
  overlap — not that each recorded statement was itself receipted. The limit is
  stated in `LIMITATIONS.md` and printed by the tool on a clean run.
- **Nothing is silently cleared.** A pattern whose target table cannot be
  determined is reported UNATTRIBUTED and fails the run. Session/catalog
  housekeeping (`SET`, `pg_catalog`, `information_schema`) is listed as
  infrastructure, visibly.
- **Unreliable windows are refused.** If a counter went backwards or a pattern
  disappeared (stats reset / eviction mid-window), the run fails with exit 20
  instead of producing a verdict from bad data.
- **Receipts with no attributable object make findings non-definitive** and the
  tool says so — same rule as the coverage declaration.
- **A receipt that names an object the counters did not increment is
  UNOBSERVED**, listed separately from `unassigned` (no object named) and from
  UNRECONCILED (database recorded access, no covering receipt). It is
  reported. It does not change the exit code: a window-edge reset, a pooler,
  or a delayed count can produce the same shape, and treating every such
  receipt as a failure has not been shown to be the right rule.
- **A dedicated DB role is a prerequisite.** Reconciling a shared role's
  counters would blame the gateway for other clients' queries.
- **Signatures are not re-checked here.** Run `conarium-verify` first;
  reconciliation assumes an already-verified receipts file. And the counters
  belong to the database: reconciliation trusts the DB's own bookkeeping, so an
  attacker who can silently falsify `pg_stat_statements` is out of scope.

| Exit | Meaning |
|---|---|
| 0 | Every DB query pattern in the window is attributable to receipt(s) for the same table — object attribution, not per-statement coverage |
| 1 | The tool failed unexpectedly — no verdict was reached |
| 2 | No verdict was reached because the run could not begin — a flag that does not exist, a required argument that was not given, or a snapshot, receipts file or profile that is not there. Nothing was judged. |
| 20 | Input was read and is invalid, or the window is unreliable (schema error, counter regression) |
| 40 | Unreconciled DB activity — recorded by the database, not receipted |
| 41 | Indeterminate — a pattern is uncovered only by the window boundary, and two clocks decide that boundary |

`--json` is the `/1` body (`conarium-reconcile/0.1`) and the exit codes
above are its contract. `--json-v2` prints a separate
`coverage-reconciliation/2` object; `--result-v2 <path>` writes that object
to a file. The two must not share a body: a consumer MUST NOT read a `/1`
result as a `/2` result. `/2` does not change these exit codes. Signing and
SCITT registration of the `/2` object are out of scope for this version.

Without a Mapping Profile (`--profile`), `/2` sets `profile` to `null`.
Every item whose outcome depends on a multiplicity bound is then
`indeterminate`, an unattributed pattern is `indeterminate` rather than
`observed-without-receipt`, an infrastructure pattern is `indeterminate`
rather than `excluded` (`bounds.exclusion` is `undeclared` — an undeclared
bound does not decide), and `receipted-without-observation` makes
`outcome` `exceptions`. `bounds.exclusion` is `operator-declared` only
when the profile lists at least one exclusion rule.

A declared multiplicity bound is how many statements one Receipt may cover,
however many objects the Receipt names. A statement is covered by one in-window
Receipt that names all of its pattern's objects or by an in-window Receipt for
each object. The patterns whose
objects all have a Receipt in the Window draw on the in-window Receipts; a
pattern with an object no Receipt in the Window names takes its outcome from
that object and draws on none.

Of the patterns that draw, one whose call delta is more than bound × the
in-window Receipts that name one of its objects is `observed-without-receipt`
with reason `multiplicity-exceeded`; it still draws on the Receipts, because its statements
were observed. The statements of the patterns that draw are assigned to
Receipts as a maximum flow. Of the patterns not over the bound on their own,
one that some maximum assignment leaves with a statement uncovered is
`indeterminate` with reason `multiplicity-shared`: the evidence does not say
which statements the Receipts covered. Every other pattern is `matched`.

The assignment is exact except for a pattern that draws, over several objects,
where an in-window Receipt names one of its objects but not all of them. Such a
pattern
draws only on the Receipts that name it whole, where there are any. Where there
are none, it is drawn against each object's Receipts: objects named by exactly
the same Receipts share one draw, and a Receipt that names two of its objects
that do not share a draw is counted once for each. Either way the assignment
can show a pattern beside it covered when another maximum assignment would not.
So the patterns that draw and share an in-window Receipt with such a pattern,
directly or through other patterns that draw, are taken together; a pattern
that draws on none is not among them. When the assignment leaves any
of their statements uncovered, every one of them not over the bound on its own
is `indeterminate` with reason `multiplicity-shared`. When it covers them all,
the assignment is a real one, and they are `matched`. The comparison therefore
errs only toward `indeterminate`.

A `multiplicity-exceeded` item carries
`multiplicity: { bound, object, receipts, statements }`: `object` is the object
whose bound decided it, as Receipts are matched to it (the last name segment,
lower case), `receipts` the in-window Receipts naming it, and `statements` the
pattern's call delta. A `multiplicity-shared` item carries
`multiplicity: { bound, objects, receipts, statements }` for the patterns it
competes with for Receipts: `objects` are the objects they draw for, `receipts`
the in-window Receipts they can draw on, and `statements` their call deltas
added together. A pattern drawn one Receipt per object can compete in two such
groups; it reports the one whose statements are furthest over
`receipts × bound`. A pattern that is `indeterminate` only because it is taken
together with a pattern over several objects reports all the patterns taken
together: their objects, the in-window Receipts that name one of them, and
their call deltas added together.

A `/2` item whose `reason` is `window-boundary` carries `requiredSkewMs` and the
uncovered `objects`. When the profile declares a multiplicity bound it also
carries `multiplicity: { bound, object, receipts, statements, exceededIfAdmitted }`:
`statements` is the pattern's call delta in the window, `receipts` the number of
Receipts with a readable timestamp that name `object`, inside the Window or out,
and `object` the one of the pattern's objects with the fewest such Receipts.
`exceededIfAdmitted` is `statements > receipts × bound`: the count exceeds the
bound even with every Receipt naming the object admitted. When it is `true`,
both readings of the clock give the same answer, and the item is
`observed-without-receipt` with reason `multiplicity-exceeded` instead of
`window-boundary`, carrying the same `requiredSkewMs`, `objects` and
`multiplicity` (draft-08). When it is `false`, the item stays `indeterminate`,
and `false` is not a pass. Without a declared bound no item leaves
`indeterminate` this way.

### Mapping Profile (`conarium-mapping-profile/0.1`)

A Mapping Profile is an operator declaration. It is versioned, serialized as
JSON, and digested as raw file bytes (`sha256:` + hex). The result binds that
digest. The profile is not a measurement: a declared bound is
`operator-declared` on the result, never `measured`.

```json
{
  "v": "conarium-mapping-profile/0.1",
  "version": "1",
  "multiplicity": { "maxStatementsPerReceipt": 8 },
  "exclusions": [ { "id": "infra-query", "version": "1" } ],
  "clocks": {
    "observation": "pg_stat_statements",
    "receipt": "gateway",
    "skew": "5s"
  }
}
```

`v` is the object type. `version` is the operator's identifier for this
profile (a string). Every other member is optional. Omitted members are
undeclared, not defaulted.

| Field | Type | Encoding | What it declares |
|---|---|---|---|
| `multiplicity.maxStatementsPerReceipt` | integer ≥ 1 | JSON number | how many source statements one receipt may cover, however many objects it names. The patterns whose objects all have a receipt in the window draw on the in-window receipts together |
| `exclusions[]` | array | `{ "id": string, "version": string }` | rules that remove items before comparison |
| `clocks.observation` | string | clock identifier | the clock that stamps the observation window (the Data Source). This implementation writes it on `/1` as `clocks.window`. Typical value here: `pg_stat_statements`. |
| `clocks.receipt` | string | clock identifier | the clock that stamps receipts (the Gateway). This implementation writes it on `/1` as `clocks.receipts`. Typical value here: `gateway`. |
| `clocks.skew` | string | duration | how far those two clocks may differ |

`clocks` accepts only those three keys. A declaration that both sides read
one clock still writes both identifiers (they may be the same string) and
still writes `skew` — including `0ms`. Zero is a declaration, not a default.

**Duration encoding** (the same grammar as `--skew`; there is not a second
one): a number, optional fraction, optional unit `ms` / `s` / `m` / `h`.
The number is scaled by `ms` = 1, `s` = 1000, `m` = 60 000, `h` = 3 600 000,
then rounded to an integer millisecond. A bare number is milliseconds.
Examples: `500ms`, `5s`, `2m`, `1h`, `5000`. An unreadable duration is an
error, not a default.

`--skew` and `clocks.skew` are both operator declarations. If both are
present and they do not parse to the same number of milliseconds, the run
fails (exit 20). This tool will not pick one: which bound won would be
invisible on the result. Equal values (`5s` and `5000`) are the same
declaration. If either is present, `/2` reports `bounds.skew` as
`operator-declared` and the comparison uses that bound. If neither is
present, `bounds.skew` is `undeclared` and a pattern uncovered only by the
window boundary stays `indeterminate`.

### The window straddles two clocks

The window is `[before.ts, after.ts]` and both timestamps come from the database.
A receipt's `ts` comes from the gateway. Admitting receipts on an exact comparison
across those two clocks makes the failure **asymmetric**: a gateway trailing the
database turns a receipt that genuinely covers a table into an out-of-window
receipt, and the table into an accusation of bypass. Skew then manufactures the
accusation rather than any real gap, and the sub-second version is the dangerous
one, because it is believed.

A pattern whose uncovered tables **all** have a receipt outside the window is
reported as `indeterminate` and exits 41. It is not a pass — 41 is a failure —
but it is not the bypass sentence either, because this tool cannot tell a trailing
clock from a late receipt.

**Distance is reported, and only the boundary reading is bounded.** Without
`--skew`, *any* covering receipt outside the window puts its pattern at 41 — the
tool still cannot say which access that receipt belongs to. What the distance
decides is whether the boundary can be *offered as the explanation*:

| Offset vs the window's own length | Class | What the report says |
|---|---|---|
| within | `indeterminate`, boundary-plausible | two clocks, cannot tell them apart, **not** reported as unreceipted access |
| beyond | `indeterminate`, **not** boundary-plausible | a boundary artefact cannot explain an offset larger than the window itself; **not excused as a timing effect** |

The threshold is the window's own length (`after.ts − before.ts`), derived from
the input rather than chosen. It exists because the exculpation was attacked and
went through: a legitimate receipt from the previous day, naming the same table,
turned a real in-window bypass from 40 into 41 and the run then said the access
was *"NOT reported as unreceipted access"* — a sentence twenty-three hours of
offset cannot support. 41 was never a silent pass, and is not one now; what
changed is that the tool stops offering an excuse it cannot back.

A declared skew bound (`--skew` or Mapping Profile `clocks.skew`) is the
operator's own statement about their clocks and
outranks the window rule. A window shorter than a clock correction is possible —
a five-second window and a six-second step would read as beyond the boundary
while being exactly the case the class exists for — and the operator is the one
who knows whether that is their deployment. We have not measured how often it
happens; the flag exists so the answer does not have to come from us:

```
INDETERMINATE: 1 pattern(s) are uncovered only by the window boundary — no skew bound was declared…
  ~ (+5) table(s) [public.customers] have a receipt 3000ms outside the window: SELECT …
```

`--skew <duration>` or Mapping Profile `clocks.skew` declares the bound
(`500ms`, `5s`, `2m`, `1h`). A receipt
further out than the bound is not skew, and its pattern goes back to unreconciled
at 40 with the bypass sentence. An unreadable duration is an error, not a default:
a tolerance nobody chose is the kind of number this tool exists to refuse.

A pattern with even one table that has no receipt anywhere is a real gap and stays
at 40 in either mode: a genuine finding is not made indeterminate by a neighbour's
clock.

Credit: raised by Walter Hawkins on the IETF SCITT list, 2026-08-17, against
`bin/conarium-reconcile.mjs` on main.

## Stamping a document (priority dates)

```
conarium-stamp <file> [--sidecar <path>] [--json]
```

| Exit | Meaning |
|---|---|
| 0 | Stamped; sidecar written (`pending` until upgraded) |
| 1 | The tool failed unexpectedly — no verdict was reached |
| 2 | No verdict was reached because the run could not begin — a flag that does not exist, a required argument that was not given, or a target that is not there or unreadable. Nothing was judged. |
| 50 | Stamping failed — calendars unreachable or timed out |

Receipts are not anchored by the write path. An operator stamps a document
with `conarium-stamp`, or submits a chain-head hash through
`conarium-anchor-service`. A git commit date is **not evidence** —
`git commit --date` accepts whatever you type. This stamps the
SHA-256 of a file to the OpenTimestamps calendars and writes the same sidecar shape
those tools use, so `conarium-anchor-upgrade` upgrades it to a Bitcoin block
height unchanged. Only the 32-byte digest leaves the machine.

**What a stamp proves, exactly:** this file existed, byte for byte in this form, no
later than the anchored time. It does **not** prove the file is correct, and it does
**not** prove nobody published something similar earlier. What it does is make our
own publication date checkable by someone who does not trust us — and put any
competing priority claim on the same footing: if an earlier one exists, it can be
demonstrated the same way, with the same kind of evidence.

This specification and [`PRIOR-ART.md`](PRIOR-ART.md) are stamped. Their sidecars sit
beside them (`*.anchors.jsonl`) and re-verify with
`conarium-verify --anchor-check --anchors <sidecar>` or against any OpenTimestamps
client. Because the digest covers the exact bytes, editing either document
invalidates its stamp — a new one is taken and the old sidecar entry stays, so the
revision history is itself timestamped.

## Known gaps (documented, not hidden)

1. **`actor` is a service identity unless per-user tokens are configured.** With a token file (`CONARIUM_TOKENS_FILE`, default `conarium.tokens.json`), the audit line and the receipt name the individual, set `assurance: "per-user-token"` and `type: "user"`. Without it the actor is the connecting service, with `assurance: "shared-token"` and `type: "service"`. `type` is derived from `assurance` rather than carried separately — `resolveActor` is the single place either is decided, so a second field would be the same fact asserted twice. This is an operator-managed token map — **not** OAuth or SSO; there is no identity-provider integration, so the assurance is only as good as the operator's token hygiene. For shared-token deployments, marketing must not claim "who accessed". *Until 0.2.29, `type` was hard-coded to `"service"` regardless: a person connecting with their own token produced a signed receipt naming them and calling them a service. The verifier already rejected `"user"` with `"shared-token"`, but the producing side never emitted `"user"`, so that rule had never fired.*
2. **`dataRefs[].fieldsRequested` and `policy.rulesApplied` are emitted empty.** Until 0.2.29 the first was filled from the masked-field list and the second from the set of SQL functions the query touched — in both cases a field whose name described something other than its contents. A reader takes `fieldsRequested` for the columns a query asked for, and `rulesApplied` for policy rule identifiers; neither was true, and both were signed. They are now empty, because in a signed document a field filled with the wrong thing is worse than a field left empty: empty says *unknown*, wrongly-filled says *known* and misleads. The correct contents are recoverable — selected columns from the SQL AST, rule identifiers from a policy engine that emits them — and neither is implemented; when it is, these fields carry it. **The conformance vectors under `test-vectors/` show both fields populated. Those vectors are hand-written to exercise the format and are not produced by this implementation; a populated value is valid, and an empty one is what this version emits.** Losing per-field masking detail from `dataRefs` is a regression and is stated here rather than absorbed silently — `masking.byClass` still carries the per-class counts.
3. **Bypass detection — addressed as of reconcile v0.1, with stated limits.** Disabling Conarium and reading the DB directly still produces no receipt — no gateway can prevent that from inside. What changed: absence is now *checkable from both sides*. One-sided: `conarium-coverage` emits a signed declaration (chain contiguity + which declared objects have recorded access). Two-sided: `conarium-reconcile` compares the database's own per-role query counters against the in-window receipts and reports any DB-recorded pattern no receipt covers (see §Reconciliation). Remaining limits, stated: reconciliation trusts the DB's own counters (an attacker who can falsify `pg_stat_statements` is out of scope), requires a dedicated DB role per gateway instance, and matches per pattern/table — never per call count. **The language rule stands: "access NOT RECORDED", never "no access occurred."**
4. **Creation-time truth is not proven.** Without hardware attestation, an operator can still write false-but-well-formed receipts *before* anchoring.
5. **In-file `sig` stripping + HMAC/`anchor` reduction.** Content `hash` is computed with `{hash, sig, anchor}` (and audit `signature`/`sig`) excluded, so an operator who controls the file can drop or thin those fields without invalidating the content hash itself. Contiguity and the trust store catch some boot-time cases, but full protection against in-file strip/reduce games is **not solvable in-file** — it needs an external transparency-log anchor and/or out-of-band key ceremony. **Opt-in strict boot (G3):** `CONARIUM_AUDIT_REQUIRE_SIG=1` rejects a chain with any unsigned line when a signing key is configured; the default stays the 08-05 compatibility open. **Mitigation available today, measured:** keep `CONARIUM_AUDIT_HMAC_KEY` enabled alongside Ed25519. HMAC is keyed, so an actor who strips `sig` and recomputes the unkeyed hashes still fails the HMAC check (`entry signature mismatch`). Verified by test: Ed25519 alone → strip-all passes the boot check; Ed25519 + HMAC → caught. `conarium-verify --pubkey` also catches it (exit 13, `missing sig`) because it is told to expect signatures. **Anchor client is available** (`conarium-stamp` / `conarium-anchor-service`; `CONARIUM_ANCHOR_SINK=opentimestamps` selects the calendars). Receipts start as `anchor: null`. After a stamp is submitted the sidecar is `pending` until Bitcoin finality (hours); see §Anchoring.
6. **`argsHash` hurts debugging.** Support cases need the customer's own logs to correlate.
7. **Tail truncation is invisible to `conarium-verify` unless pinned.** Deleting the last N receipts leaves a consistent leftover chain (exit 0). `--expect-count` / `--expect-last-hash` exist for operators who have an external length or last-hash; they are opt-in so a verifier that saw the same file yesterday still exits 0 today. Anchoring the head, or `conarium-reconcile` against the database's own counters, are the other pins.

## Anchoring (OpenTimestamps)

Receipts are not stamped by the write path. `Audit.writeReceipt` emits
`anchor: null`. An operator stamps a file with `conarium-stamp`, or submits
a chain-head hash through `conarium-anchor-service`. Those tools talk to the
**OpenTimestamps** calendars. `CONARIUM_ANCHOR_SINK=opentimestamps` selects
the in-tree calendar client they use; it does not stamp receipts as they
are written. Only the raw 32-byte digest is sent (our `sha256:<hex>` prefix
is stripped first). Proofs live in a sidecar `<sink>.anchors.jsonl`; after
a stamp is submitted, the receipt’s `anchor` field is a hash-exterior
reference: `{ "log": "opentimestamps", "ref": "sha256:…", "state": "pending"|"bitcoin" }`.

| State | Meaning |
|---|---|
| `pending` | Calendar attestation only — **not yet** Bitcoin-confirmed (hours). |
| `bitcoin` | Upgraded via `conarium-anchor-upgrade`; Bitcoin block height recorded. |

**Why not Sigstore Rekor?** `hashedrekord` does not accept plain Ed25519 the way
we sign (it digests internally / wants the original artifact); the `rekord` type
uploads content — which we refuse. Public Rekor is also aimed at software supply
chain, not hash calendars.

**RFC3161 TSA:** deferred. `AnchorSink` stays pluggable for a later TSA
implementation; institutional buyers may prefer it, but it requires trusting a TSA.

**Honest latency:** “not backdated” becomes Bitcoin-hard only after upgrade. Pending
is disclosed — `conarium-verify --anchor-check` skips `anchor:null` (nothing
has been submitted yet), exits 0 with a stderr warning while pending, and exits 14 if a
*claimed* anchor's proof is missing or does not match the hash. The run prints
`N/M anchored, head anchored: yes/no`. `--require-head-anchor` exits 14 when
the chain head is unanchored.

**Manual dogfood — done 31 July 2026.** A real stamp was submitted, not simulated.
The proof is committed at `docs/dogfood/2026-07-31-anchor.anchors.jsonl` so anyone can
re-verify it, or upgrade it themselves with `conarium-anchor-upgrade`.

| | |
|---|---|
| Submitted hash | `sha256:6b32ebdf4e6674b6187155a81c2b25fb71e93b5a2691d106f0cd7b5d01f2affd` |
| Calendars reached | `a.pool.opentimestamps.org`, `b.pool.opentimestamps.org`, `a.pool.eternitywall.com`, `ots.btc.catallaxy.com` |
| Submit latency | 2.08 s |
| `.ots` proof size | **980 bytes** |
| State | `bitcoin` |
| Upgraded block | **960327** (upgraded 2026-07-31T09:20:23Z) |

The stamp was born `pending` and stayed that way for about ten hours, which is the
honest part: Bitcoin finality takes hours, so a stamp cannot be born confirmed. During
that window backdating resistance was calendar-grade, not Bitcoin-hard — exactly what
§Anchoring says. `npx conarium-anchor-upgrade docs/dogfood/2026-07-31-anchor.anchors.jsonl`
then collected attestations from three of the four calendars (eternitywall timed out;
three are sufficient) and wrote the block height above. From this point the claim
"these records were not created after block 960327" is verifiable by anyone, against
Bitcoin, without trusting us.

What this dogfood does and does not establish: it establishes that the anchoring path
works end to end against the real OpenTimestamps network and that the sidecar carries
only `{seq, hash, log, ots, state, submittedAt, upgradedAt, bitcoinBlock}` — no query,
no rows, no PII. It does not establish Bitcoin finality yet.

Known gap #4 note: an external OTS anchor is the out-of-file mitigation for
in-file `sig`/HMAC/`anchor` stripping; while `state` is `pending`, backdating
resistance is calendar-grade, not Bitcoin-final.

## Key material

- Algorithm: Ed25519 (Node `crypto`, no extra dependency)
- Audit private key path: `CONARIUM_AUDIT_SIGNING_KEY`
- Audit `keyId` sidecar: `<pem-path>.keyid` (UTF-8 single line), or `CONARIUM_AUDIT_KEY_ID`
- Audit trust store (rotation): `CONARIUM_AUDIT_TRUST_PUBKEYS` — comma/semicolon-separated
  public PEM paths (each with `.keyid`). The loader adds the current audit signing
  pubkey and the listed keys. It does not add the receipt key itself, and it does
  not check the role of a listed key. A listed key whose `keyId` equals the current
  audit key replaces that entry in the map; a different key under that `keyId`
  then fails the check of existing audit signatures.
- Receipt private key path: `CONARIUM_RECEIPT_SIGNING_KEY` (optional). When unset,
  receipts are signed with the audit key, byte for byte as before. When
  `audit.receiptSink` is configured, `conarium-doctor` warns naming
  `CONARIUM_RECEIPT_SIGNING_KEY`, or reports a failure if
  `CONARIUM_AUDIT_SIGNING_KEY` is not set either.
- Receipt `keyId` sidecar: `<pem-path>.keyid`, or `CONARIUM_RECEIPT_KEY_ID`
- Receipt trust store: `CONARIUM_RECEIPT_TRUST_PUBKEYS` is read by the console,
  which adds those prior receipt keys to the printed verify command. The verifiers
  take the key sets as flags: in `conarium-verify`, `--pubkey` and `--legacy-pubkey`
  for receipts; in `conarium-coverage`, `--pubkey` for the declaration,
  `--receipt-pubkey` for current receipt keys (only when it is omitted are receipts
  checked against `--pubkey`) and `--legacy-receipt-pubkey` for the audit-key
  receipts before the transition, given separately.
- A configured receipt key whose SPKI DER equals the audit key is refused at start.
  Two different keys that share a `keyId` are refused at start only for the two
  signing keys (receipt and audit).
- Transition: receipts signed with the audit key remain valid until the first
  receipt signed with a current receipt key. After that position, an audit-key
  receipt is refused when the audit key is given as `--legacy-pubkey`. A key given
  as `--pubkey` is current at every position. The transition point is read from
  the file itself: a file that ends before the first receipt signed with a receipt
  key, or holds only audit-key receipts, verifies under `--legacy-pubkey`. Pin such
  a chain with `--expect-count` and `--expect-last-hash`, which the console adds to
  the command it prints when it has a pin; a receipt count or last-hash mismatch
  is then refused (exit 11).
- Contiguity: after the first audit line that carries `sig`, every later line must
  also carry `sig` (absence → corrupt). Foreign `keyId` OK if in the trust store.
- HMAC (`CONARIUM_AUDIT_HMAC_KEY` → audit `signature` field) remains for backwards compatibility with `scripts/audit-chain-check.mjs`
- No signing key and no `CONARIUM_AUDIT_UNSIGNED=1` → production refuses to write (fail-closed)
- HMAC may sign audit entries. Receipts still require an Ed25519 key: the receipt
  key if configured, otherwise the audit Ed25519 key. The receipt key alone does
  not satisfy the audit signing requirement.
