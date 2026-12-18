# Countersign

What a VERAX countersign is, and what it is not. Measured. No dates.

The service code is MIT and public. The secret is the Ed25519 key, not
the code. A customer can read every line of what we do with their hash.
What is sold is that we run that code under our name and keep the log.

## What it proves

Given a countersign record, our published public key, and (optionally)
an inclusion proof:

1. **We saw this hash.** The record's `digest` is bound by our signature.
2. **We wrote it at this place in our log.** `seq` / `prevHash` / `hash`
   are in the signed body. A later hand-edit fails the chain check
   (`validateAnchorLog`) and the service refuses to serve the file.
3. **The log was not rewritten in place.** A `pending → bitcoin` change
   is a new `type: 'upgrade'` row. The original line stays.
4. **A third party can check without our help.**
   `conarium-countersign-verify` imports nothing from `src/`.
   `GET /anchor/:id` carries an inclusion path to the current head.
   `GET /anchor/key.pem` is the public half of the current key.

The OpenTimestamps stamp on the **log head** (not on every submit) is a
calendar promise until a Bitcoin block confirms it. Conarium is not the
time source. The calendars and Bitcoin are.

## What it does not prove

- That the customer's own records are true.
- That VERAX is honest. A key holder can countersign anything. The
  signature proves *who signed*, not *that the signer told the truth*.
- That a hash existed at a wall-clock time. Until the head stamp
  confirms on Bitcoin, time is a calendar promise. See
  [LIMITATIONS.md](../LIMITATIONS.md) — "Anchors may stay pending".
- That the operator's process was not skipped. The same limitation as
  the gateway: code that holds the key can sign without going through
  this HTTP service.

This is the same class of claim as a notary stamp on a photocopy: it
says we held this digest, in this order, under this key. It does not
say the photocopy is of a true original.

## Key custody

| | |
|---|---|
| Private key | `CONARIUM_ANCHOR_SIGNING_KEY` — a file path. The process **refuses to start** without it (exit 2). |
| Key id | `CONARIUM_ANCHOR_KEY_ID`, or the `<pem>.keyid` sidecar. |
| Public key | Derived and served at `GET /anchor/key.pem`. A body that looks like a private PEM is refused with 403. |

The private key does not leave the host that runs
`bin/conarium-anchor-service.mjs`. It is not in the store, not in the
public view, not in the npm package.

**If the private key leaks, every countersign under that keyId is
worthless.** An attacker can mint records that verify. There is no
recall. Rotate (below). Treat the leak as a compromise of the product,
not an operational inconvenience.

There is no HSM integration in this tree. Custody is "the file on that
box, mode 0600 on POSIX". That is a limitation, not a plan.

## Rotation

Old records keep their `sig.keyId`. Verification loads the public key
that matches that id (`--pubkey` + `.keyid` sidecar), not "whatever is
current".

To rotate:

1. Generate a new Ed25519 pair (`keyId` must be new).
2. Keep the old public PEM + `.keyid` where verifiers can find them.
3. Point `CONARIUM_ANCHOR_SIGNING_KEY` at the new private key.
4. Restart. New rows sign with the new id. Old rows still verify with
   the old public key.

Do not delete an old public key while any record that names it must
still be checked.

## Outage

Submit does not talk to a calendar. A calendar outage is not a 5xx on
`POST /anchor`. The record is accepted and countersigned; the head
stamp runs on the next maintenance tick (`CONARIUM_ANCHOR_UPGRADE_MINUTES`).

A missed tick is retried. Inclusion through the next stamped head is
how a record becomes timestamped. Until that stamp exists,
`GET /anchor/:id/ots` is 404 — "not yet stamped" — not a fake proof.

If the process itself is down, nothing is countersigned. That gap is
visible as a seq hole only if a later operator forges one; a honest
restart continues from the last line on disk.

## How to check

Save the `countersign` object from `POST /anchor` (the signed row, not
the public projection). Then:

```
curl -fsS https://<origin>/anchor/key.pem -o key.pem
curl -fsS https://<origin>/anchor/key.pem.keyid -o key.pem.keyid
node bin/conarium-countersign-verify.mjs record.json --pubkey key.pem
```

Optional inclusion (file, or a live read):

```
node bin/conarium-countersign-verify.mjs record.json --pubkey key.pem --inclusion proof.json
node bin/conarium-countersign-verify.mjs record.json --pubkey key.pem --log-url https://<origin>/anchor/<id>
```

Exit codes (same class as `conarium-verify`):

| | |
|---|---|
| 0 | signature valid; inclusion valid if one was given |
| 13 | signature invalid / no pubkey / unknown keyId |
| 14 | inclusion proof present and false |
| 15 | log could not be checked (unreachable) — not the same as 14 |
| 20 | schema invalid |

## Two hashes, on purpose

The countersign signature is over the record with `sig` and `pqSig`
removed. The bytes signed are the UTF-8 string `sha256:` followed by the
lowercase hex SHA-256 of that body's RFC 8785 JCS (`src/receipt.ts`
`canonicalize`, `countersignDigest` in `src/anchor-sign.ts`). `edKeyId`,
`pqKeyId` and `role` stay in that body, so both signatures cover them.
The log chain hash for an anchor row is `computeAnchorEntryHash` in
`src/audit-hash.ts`: the same `JSON.stringify` of insertion order as
`computeEntryHash`, and it also drops `pqSig`. `computeEntryHash`
itself is unchanged and is still what an audit row uses. A classic
anchor row has no `pqSig`, so deleting that absent field does not
change its chain hash. Independent re-hash of a chain row must use
`JSON.stringify`, not JCS. See LIMITATIONS.md — "Audit sink hash is
not JCS".

The customer digest lives in `digest`. The field `hash` on a stored
row is the entry hash, the same name audit uses; it stays that way
because the signature covers the field names, so renaming it would
change the signed bytes of every record.

Public JSON does not reuse either name loosely: the submitted value is
`digest` and the row's own link is `chainHash`. It used to expose the
customer digest as `hash` while the inclusion proof beside it used the
same word for the entry hash — one word, two values, in a document
whose only job is to be unambiguous to a reader who does not trust us.

## Optional ML-DSA-87 signature

A record may carry a second signature beside Ed25519. It is absent
unless the service was started with `CONARIUM_ANCHOR_PQ_SIGNING_KEY`
pointing at an ML-DSA-87 private PEM. `CONARIUM_ANCHOR_PQ_KEY_ID`, if
set to a non-empty value, must equal the id derived from that public key
or the process refuses the key; an empty value is ignored. If
`CONARIUM_ANCHOR_PQ_SIGNING_KEY` is set and this runtime cannot sign and
verify ML-DSA-87, the process exits 2 before it listens. If it is unset,
records are the Ed25519 records they were before.

| Member | Where | Meaning |
|---|---|---|
| `edKeyId` | signed body | The Ed25519 key id already published at `/anchor/key.pem.keyid`. |
| `pqKeyId` | signed body | First 8 bytes of SHA-256 of the ML-DSA-87 SPKI DER, lowercase hex, 16 characters. |
| `role` | signed body | `countersign-submit`, `countersign-stamp`, or `countersign-upgrade`, matching `type`. |
| `pqSig` | outside the signed body | `{ alg: "ML-DSA-87", keyId, value }`. `value` is standard base64 of 4627 bytes. |

`sig.value` stays the Ed25519 signature, 64 bytes. Both signatures are
over the same bytes: the `sha256:` digest string above, computed with
`sig` and `pqSig` removed. Neither signature covers the other's
signature bytes.

That is a different choice from binding the classic signature bytes
into the post-quantum signature. Binding those bytes means a break of
Ed25519 cannot be papered over by keeping the PQ signature and swapping
the classic one: the PQ signature would no longer match. Signing one
shared body means each signature stands on the same statement. A break
of one algorithm does not let an attacker rewrite the body while the
other signature still verifies, because the body is what both of them
cover. It does let an attacker who can forge one algorithm produce a
second signature over a body the surviving algorithm already accepted,
if a verifier is willing to ignore the broken one. The policy below is
what decides whether a missing or unchecked PQ signature is tolerated.
The key id only selects a key. Trust is the pinned public key, the
whole SPKI, not the id and not a sidecar file by itself.

The public half is served at `GET /anchor/key-pq.pem` and the id at
`GET /anchor/key-pq.pem.keyid`. A `.keyid` file beside an ML-DSA-87
PEM must be that derived id. A missing file means the id is derived
from the key. An empty file is refused by the key loader and by the
verifiers. `GET /anchor` lists `pqKeyId`,
`pqPublicKey` and `pqKeyIdSidecar` when a PQ key is configured. The
HTML record page shows `ML-DSA-87` and that key id on a hybrid row.
A private PEM is not served.

### Policy

The caller names the policy. A record cannot lower it.

| Policy | Ed25519 | PQ signature |
|---|---|---|
| `legacy` | required, today's check | reported, and a present signature that cannot be checked does not by itself fail the record |
| `hybrid-optional` | required | if `pqSig` is present it is checked; a broken or unchecked one is a refusal; a classic record with no PQ material and no pinned PQ key passes |
| `hybrid-required` | required | no `pqSig` is a refusal |

A record that carries `pqKeyId` or `pqSig` is a hybrid record. It must
also carry `role` and `edKeyId`. `role` must match `type`. Each
signature's `keyId` must match the body: `sig.keyId` is `edKeyId`, and
`pqSig.keyId` is `pqKeyId`. A classic record, with neither `pqKeyId`
nor `pqSig`, may omit `role`, `edKeyId`, and `pqKeyId`. If it names a
`role` or an `edKeyId`, that value still has to match.

These are refused under every policy, including `legacy`: a body that
names `pqKeyId` and has no `pqSig`; a `pqSig` with no `pqKeyId`; a
`pqSig` whose `keyId` is not the body's `pqKeyId`; an Ed25519
`sig.keyId` that is not the body's `edKeyId`; a hybrid record with no
`role` or no `edKeyId`; a `role` that does not match `type`; an
algorithm other than `Ed25519` or `ML-DSA-87` by name.

Pinning a PQ public key means the record must carry a `pqSig` under
every policy, including `legacy`. When this runtime can verify
ML-DSA-87, that signature must verify under the pinned key, including
under `legacy`. When it cannot, the PQ half is `unsupported-runtime`.
`legacy` reports that status and does not refuse the record for it.
`hybrid-optional` and `hybrid-required` refuse. The table above is
this rule: a present signature that cannot be checked does not by
itself fail a `legacy` record, and it does fail the other two.
`stamp` is a record type the verifiers accept, with `submit` and
`upgrade`.

`verifyAnchorRecord` stays the Ed25519 boolean. It does not require
`pqSig`. The structured result is `verifyCountersignRecord`.

Each signature is reported as `ok`, `missing`, `invalid`, or
`unsupported-runtime`. The CLIs print those two lines before the
existing `ok` line:

```
node bin/conarium-countersign-verify.mjs record.json --pubkey key.pem --pubkey-pq key-pq.pem --policy hybrid-optional
node bin/conarium-countersign-verify.mjs --pq-capability
```

`--pq-capability` prints `capable` or `incapable` and exits 0. The
default policy is `legacy`, so a classic record checked the old way
still exits 0. An unknown policy exits 20. A policy or signature
refusal exits 13.

`verifiers/go` stays `go 1.22` and takes no dependency. The ML-DSA-87
check is built only with Go 1.27 or newer (`//go:build go1.27`,
`crypto/mldsa`). An older build still verifies Ed25519 over the new
body, reports a present PQ signature as `unsupported-runtime`, and
refuses that record under `hybrid-optional` and `hybrid-required`.
`verify --pq-capability` prints which build it is. Receipt verification
is unchanged.

### Rollout and rollback

Ship the verifiers before any service starts writing hybrid records.
An older verifier drops only `sig`. A full hybrid `submit` or `upgrade`
record then fails its Ed25519 check, because `pqSig` is still inside the
digest; a `stamp` record is refused earlier, by the older schema. A record
with `pqSig` removed can still pass that older Ed25519 check: the body
that names `pqKeyId` was what the classic signature covered. The new
verifier is what refuses the removed signature.

An older service cannot read a log that already holds hybrid records.
`computeEntryHash` does not remove `pqSig`, so `validateAnchorLog` on
that build fails and the service answers 503. Rolling back the process
does not roll back a log that has a hybrid line in it. Keep the new
build for as long as that log must be served. A service with no PQ key
configured still writes classic records and still reads a classic log.
