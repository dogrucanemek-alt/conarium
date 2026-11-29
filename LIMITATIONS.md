# Limitations

What Conarium has not done. Measured. No dates.

## No certification
<!-- s: no-certification -->

No SOC 2. No ISO/IEC 27001. Neither is planned: at this stage the priority is
independent penetration testing and implementation-level assurance rather than
organisational certification. No independent penetration test yet — that one is
on the roadmap.

## Not 1.0
<!-- s: not-1.0 -->

Version is 0.3.x. The API can break.

## Node 20 is the floor, and Node 20 is past end-of-life
<!-- s: node-20-floor -->

`engines` requires Node >=20 and CI runs the full suite on 20, 22 and 24. It said
>=18 until 2026-08-17, and that was wrong rather than merely unverified: the MCP
SDK's HTTP transport uses the global `crypto`, which is available without a flag
only from Node 19, so on Node 18 the gateway fails at `initialize` with
`ReferenceError: crypto is not defined`.

Both Node 18 (2025-04-30) and Node 20 (2026-04-30) are past end-of-life in the
nodejs/Release schedule, so a Node 20 install is running a runtime that no longer
receives security patches. Node 20 is kept as the floor because it is verified to
work and removing it would break installations for a reason their operators did not
ask for. Node 22 or later is the version to run; if you are on 20, that choice is
yours to make with this stated rather than hidden.

## SQL is Postgres, Microsoft SQL Server, and Oracle
<!-- s: sql-dialects -->

MySQL is not implemented.
A dialect is listed here only when the shared SQL-gate vector set is green against that dialect, unparseable input is denied, and a live engine run applied the row cap.
This is a second parser layer, not a shipped database client. The shipped `query` tool selects the gate from `policy.dialect` (`postgres` when omitted, or `mssql`, or `oracle`). The dialect is the operator's declaration — it is not inferred from the SQL. An unknown dialect rejects the config; it does not fall back to postgres.
Oracle does not resolve synonyms: an allow-listed name is the name the parser sees, not the base table. Database links (`table@dblink`) are denied. `ROWNUM` is denied (it is not a row cap).
There is no MSSQL or Oracle connector. An operator can attach their own executor (`connectors[].type: custom-sql`) that receives only gated SQL. That path requires an explicit `policy.dialect` — the omitted-dialect postgres default does not apply. The gate speaks three dialects; the connection is the operator's.
Parsers: Postgres `pgsql-ast-parser` · MSSQL `node-sql-parser` (transactsql) · Oracle `@guanmingchiu/sqlparser-ts`.
The Postgres gate parses a statement of at most 8,192 characters (UTF-16 code units) and denies a longer one before any other check reads it. The parse runs on a thread of its own with a budget of 1 s and 256 MB of heap; a statement it does not finish within that budget is denied. The gate waits for the parse, so one statement can hold it for up to 1 s. Before it runs the gate's output, the Postgres connector parses that text again under the same budget, as a check that it is one read-only statement, so one query can wait for up to 2 s. Its parser's time and memory grow faster than the text. Near the length bound, statements made of long lists (columns, IN values, OR or AND terms, CASE branches, joins, UNION arms) took 40–180 ms, 4,000 nested parentheses about 0.25 s and 180 MB, and `SELECT * FROM t,t,t,…` 0.5–0.9 s depending on the machine's load; `SELECT 1;;;…` at the bound did not finish within the budget and was denied. These are measurements on one machine, not a bound on other shapes.
The Postgres gate denies, before the parser reads it, a statement in which a string, an escape string (`E'…'`), a `$$` block or a quoted identifier cannot close the way that parser's lexer reads it. The lexer reads inside block comments, so an apostrophe in a `/* … */` comment opens a string as it does outside one, and the statement is denied unless a later quote closes that string; a `--` comment is not read.
The MSSQL and Oracle gates have no length bound.

## Bare 9-digit US SSN is not a content detector
<!-- s: bare-ssn -->

`XXX-XX-XXXX` (hyphenated) is masked. A bare 9-digit run is not: it
collides with order IDs and other identifiers. This is a measured
limitation, not an oversight.

## Names in free text are not guaranteed
<!-- s: names-free-text -->

Structured columns: deterministic (`maskColumns`).
Free text: best effort (carry-over of values this policy already masks; labelled names).
A bare name in running prose is not detected.

## A labelled secret is masked to its first delimiter
<!-- s: labelled-secret-first-delimiter -->

After a label such as `password:` or `pwd:` the value is masked up to the first
space, comma, semicolon, quote or brace. The rest is masked only if another
detector recognises it. `pwd: 4111 1111 1111 1112` leaves `1111 1111 1112`
readable, because that card number fails its checksum. 0.2.54 did the same.

## A number joined to its neighbours is found only when it proves itself
<!-- s: joined-number-windows -->

When a number is joined to the words or numbers around it by single separators,
a part of it is masked only when that part passes a checksum (card, Turkish ID
number) or is a Turkish mobile number. A joined landline (`siparis 2024
02321234567`) and a number with no separator before it
(`siparis 202410000000146`) stay readable. A long
run of groups can be masked although it is not one number, when some of its
groups happen to pass a checksum.

## Each field also runs the 0.2.54 masking steps
<!-- s: legacy-belt -->

Every field is also masked by a frozen copy of the 0.2.54 steps, and every span
that copy masked is masked again. That costs time: on the comparison inputs,
masking took up to about four times as long as 0.2.54 (a one-megabyte field of
dense e-mail addresses, about 170 ms), and up to about three times on the
others. Where the copy's output cannot be lined up with the text, the whole
field is masked. Some text next to a masked value can then be hidden although it
is not personal: a title without a dot (`Bay`, `Bayan`) next to a masked number,
or a custom rule's label written literally in the source text. On the model
path, when the same title without a dot starts line after line (`Sayin Ahmet`,
`Sayin Mehmet`, …), the copy's output can fit the text in more than one way,
and the masks over those lines can then merge into one.

## Custom patterns: what is refused, and the engine they run on
<!-- s: custom-pattern-shapes -->

Custom patterns run on a linear-time regular expression engine (re2js), so no
accepted pattern can hold a field's masking for minutes; in 0.2.54 some could.
The patterns refused when the policy loads are the ones 0.2.54 refused
(lookaround, backreferences, `+`, `*`, an open-ended `{n,}`, and the older group
rules), plus four forms where the engine would match differently from
JavaScript:

- a modifier group that turns on the multiline flag (`(?m:…)`; JavaScript's
  multiline `^` and `$` also stop at a carriage return, U+2028 and U+2029);
- a pattern with a case-insensitive modifier group (`(?i:…)`) that also uses
  `\w`, `\W`, `\b` or `\B` anywhere (on Node 24 such a group makes `\w` take the
  Kelvin sign and the long s, outside the group as well);
- an optional or repeated group that lists an empty choice before a non-empty
  one, such as `(?:|a)?` or `(?:a??)?` (JavaScript skips the empty choice in
  that position, the engine takes it). The rule is structural, so it also
  refuses some groups both engines would match the same way, such as
  `(?:$|a)?`;
- a surrogate escape that is not half of a `\uHHHH\uLLLL` pair, such as
  `\u{D83D}`, or a lone surrogate typed as a raw character.

The 0.2.54 quantifier cap also reads a braced escape written with decimal
digits only as a quantifier: `\u{100}`, `\u{65}` and `\u{2028}` are refused as
unbounded or nested quantifiers, in 0.2.54 as now; `\u0100`, `\u0065` and
`\u2028` are accepted.

One more refusal comes from the engine itself: repeats nested so that their
largest counts multiply past 1000, such as `(?:(?:a{32})){32}`, are refused as
unbounded or nested quantifiers. 0.2.54 accepted them. Up to 1000, such as
`(?:(?:a{25})){40}`, they are accepted.

Modifier groups compile only on Node versions that support them, in 0.2.54 as
now. Unicode property classes (`\p{…}`, `\P{…}`) take their code points from
the JavaScript engine Conarium runs on, so they match what 0.2.54 matched on
the same Node; the first use of each property costs about 25 to 45 ms when the
policy loads, once per process. Matches are meant to equal JavaScript's with the
`u` flag. That was tested on generated patterns over letters, digits, classes
and negated classes (with `\s`, `\S` and `\b` inside them), `[^]`, `.`, `\s`,
`\d`, `\w`, `\b`, `^`, `$`, `\u` escapes, bounded and lazy quantifiers,
alternation with empty choices and `i`/`s` modifier groups, with line breaks,
no-break and other Unicode spaces, the Kelvin sign and the long s in the text;
on listed surrogate-pair and class corners; and on every Unicode property name
JavaScript accepts on Node 24: all general categories by short and long name,
every binary property in the ECMAScript table with its alias, and 175 scripts
with 169 four-letter aliases under `Script=`, `sc=`, `Script_Extensions=` and
`scx=`. Two differences stay:

- a match of nothing (for example `\B`) between the two halves of an emoji,
  which JavaScript reports and the engine does not; it hides no text either way;
- inside a case-insensitive modifier group and outside a class, seven letters
  beyond Latin-1, typed or escaped (Ÿ, ſ, Μ, μ, ẞ, the Kelvin sign `\u212A` and
  the Angstrom sign `\u212B`), match their Latin-1 case partners (ÿ; s and S;
  µ; µ; ß; k and K; å and Å) in the engine on every text. On Node 24,
  JavaScript matches them only when the text also holds a character beyond
  Latin-1. The engine masks more there; it shows nothing JavaScript would hide.
  Inside a class (`(?i:[\u212A])`) both match the partners.

## One production install
<!-- s: one-prod-install -->

The only production deployment is the author's own company.
There is no external reference customer.
The figure 121,366 identities masked comes from that company's ERP. It cannot be verified from outside.

## One-person team
<!-- s: one-person-team -->

Bus factor 1.

## Anchors may stay pending
<!-- s: anchors-pending -->

An OpenTimestamps stamp can take hours to confirm on Bitcoin. A receipt is
born with `anchor: null`. `pending` appears only after an operator has
submitted a stamp (`conarium-stamp` or `conarium-anchor-service`).

## Masking hides values; it does not make them unlearnable
<!-- s: masking-unlearnable -->

Masking is applied to result rows. A query's WHERE clause is checked for table
permission, not rewritten: `WHERE email LIKE 'a%'` on an allowed table reaches
the database, and a row count of one versus zero answers a question about a
masked value without ever displaying it. An assistant with a valid token can
learn masked values bit by bit this way. If a column must be unlearnable rather
than merely hidden, do not allow the table that carries it.

A column listed in `policy.protectedColumns` is the narrower exception: the
same glob syntax as `maskColumns`, and the value is still masked in the result.
In addition, the column may not appear in `WHERE`, `HAVING`, `JOIN … ON`,
`ORDER BY`, `GROUP BY`, or a derived `SELECT` expression. The query is refused
before it reaches the database. Columns that are not on that list are unchanged
— the paragraph above still applies to them in full. This is not a claim that
masked values in general have become unlearnable.

## The row cap is per query, not per session
<!-- s: row-cap-per-query -->

`maxRows` caps a single query. `OFFSET` is preserved, so an allowed, unmasked
table can be read in full, cap-sized pages at a time. That is what allowing a
table means; the cap exists to stop single-query bulk exfiltration and to keep
result sets small, not to ration total access.

## A countersignature is not a statement about the data
<!-- s: countersign-not-data -->

The countersigning service says that a signer other than you saw this chain head
at this time and put it at this position in a log that is appended to, never
rewritten. It says nothing about whether the records were correct, and it is not
a claim that the countersigner is honest — only that the log's own history
cannot be quietly rearranged afterwards. If the signing key leaks, every
signature it ever made is worth what the key is worth: nothing.

## The countersigning service is one key on one server
<!-- s: countersign-one-key -->

Since 2026-08-15 a Conarium-operated endpoint exists (`demo.conarium.dev/anchor`,
keyId `verax-cs-20260815`). The signing key lives on one server, on disk, with
no HSM. An encrypted copy is escrowed off that server, so losing the machine
does not end the keyId — but escrow is recovery, not protection: if the key
leaks, every countersignature under that keyId is void, as the section above
says. The endpoint still ships in this package and you can operate it yourself;
a countersigner you operate proves ordering to you, not to a third party who
does not trust you.

## The operator is inside the boundary
<!-- s: operator-inside -->

The product defends the assistant-to-gateway path. Code that imports the
library can skip the gate the same way it can open the database with the
operator's credential. The operator's own process is not an audit subject
of this gateway.

## Two processes, one audit file
<!-- s: two-processes -->

`Audit.log()` is synchronous. One process can write many concurrent queries
without breaking `prevHash`. A second OS process that opens the same sink
is rejected (`<sink>.lock`, advisory `wx`). The lock does not stop a writer
outside Conarium that ignores the lock file.

## Strict signature mode is opt-in
<!-- s: strict-sig-opt-in -->

`CONARIUM_AUDIT_REQUIRE_SIG=1` refuses boot if a signing key is set and
any audit line is unsigned. The default still accepts a fully unsigned
legacy chain when an HMAC key is later added (08-05 compatibility).

## Audit sink hash is not JCS
<!-- s: audit-hash-not-jcs -->

Receipts hash with RFC 8785 JCS (`canonicalize`). The audit JSONL hasher
(`src/audit-hash.ts`) uses `JSON.stringify` of insertion order. The two
disagree when keys are unsorted (`{"b":1,"a":2}` vs `{"a":2,"b":1}`).
Switching the sink to JCS would invalidate every existing audit file.
Independent re-hash of an old sink must use `JSON.stringify`, not JCS.

## Cryptography is not independently audited
<!-- s: crypto-unaudited -->

The Ed25519 implementation has not had a formal audit.

## Masking cost grows with distinct masked values
<!-- s: masking-cost -->

Carry-over builds one matcher per unique value this policy already
masked. `maxRows` bounds that set. When the policy leaves it unset the code falls
back to 100; the `conarium.config.json` shipped with the package sets 50, so a
fresh install runs at 50. The figures below use 100 as the conservative case.

Measured (same SELECT, same row count, Postgres 16.15, win32/Node 24, see
[`docs/BENCHMARK.md`](docs/BENCHMARK.md)):

| maxRows | overhead p50 (masked) |
|---|---|
| 100 (default) | 2.7 ms |
| 500 | 8.8 ms |
| 5 000 | 93 ms |

Raising the cap is allowed. The doctor and boot log warn above 500.
The query is not rejected.

## A disclosure hash is a verification oracle on low-entropy payloads
<!-- s: disclosure-oracle -->

`disclosure.hash` is SHA-256 of the exact bytes that left the gateway after
masking and the row cap. Anyone who holds the receipt can try a guess
("was the answer `yes`?") and see if the hash matches. That is the nature
of a hash, not a hidden property. A nonce does not close it: the nonce
would be written on the same receipt. High-entropy results are not
practically guessable this way. A one-row yes/no result is.

## Destination is a declaration, not a verification
<!-- s: destination-declaration -->

`destination` is what the operator wrote in config. Conarium does not
check that the result went there. MCP does not carry model identity, so
the field cannot be measured. Policy does not read it. A receipt that
says `openai/gpt-x` is not proof that OpenAI saw the bytes.

## Reconciliation establishes object attribution, not per-statement coverage
<!-- s: reconcile-object-attribution -->

`conarium-reconcile` exits 0 when every query pattern the database counted
names a table for which a receipt exists in the same window. One receipt
naming a table clears any number of further statements against that table
inside that window. `test/reconcile_cli.test.mjs` is a deliberate positive
case: the counter delta is five calls on one pattern, one receipt names the
table, and the run exits 0. Counts are not compared 1:1 on purpose — one
client request can produce several source statements (PostgREST, a connection
pooler, an ORM), and a 1:1 rule would report false uncovered activity on any
such deployment. The consequence is that a clean run establishes pattern and
object overlap within the window. It does not establish that each recorded
statement was itself receipted. `--json-v2` prints a separate
`coverage-reconciliation/2` object; a consumer MUST NOT read the `/1` result
as `/2`. Without a Mapping Profile the `/2` object leaves multiplicity-bound
items `indeterminate` rather than treating one receipt as a bound of one.

A declared multiplicity bound is how many statements one receipt may cover,
however many objects the receipt names. A statement is covered by one receipt
in the window that names all of its pattern's objects or, when none names them
all, by a receipt for each object. The patterns whose objects all have a
receipt in the window draw on those receipts together; a pattern with an
object no receipt in the window names takes its outcome from that object and
draws on none. Of the patterns that draw, one whose statements are more than
bound × the receipts in the window that name one of its objects is
`observed-without-receipt` with reason `multiplicity-exceeded`. Any other
pattern that draws, whose statements the receipts cannot be shown to cover
beside the patterns that draw on the same receipts, is `indeterminate` with reason `multiplicity-shared`, because the
evidence does not say which statements the receipts covered. The comparison
is approximate for a pattern that draws, over several objects, when a receipt
in the window names one of its objects but not all of them. If some receipt in the window
names the pattern whole, it draws only on the receipts that name it whole, even
when the others would cover the rest. If none does, it counts a receipt that
names two of its objects once for each, unless every receipt that names one of
the two names the other. Either way, a pattern beside it could look covered
when another assignment would leave it short. So every pattern that draws and
shares a receipt in the window with such a pattern, directly or through other
patterns that draw, is decided together with it: if any of their statements is left uncovered,
each of them not over the bound on its own is `indeterminate`, even one that a
closer count would show covered. The comparison errs only toward
`indeterminate`. Receipts outside the window do not count toward this comparison, even
when one of them would cover the shortfall: such an item is decided by the
in-window receipts alone, not reported as a boundary item. `/2` does not change the exit
codes, so a run whose `/2` outcome is `exceptions` can still exit 0. A check on
this channel reads `outcome`, not only the exit code.

## Reconciliation cannot tell a trailing clock from a late receipt
<!-- s: reconcile-trailing-clock -->

The window comes from the database's snapshot timestamps and a receipt's
timestamp comes from the gateway, so the boundary is decided by two clocks.
A receipt that would have covered a pattern but falls outside the window is
reported as `indeterminate` (exit 41) rather than as unreceipted access,
because this tool has no way to know which of the two happened. That is a
limit, not a verdict: 41 is a failure and the run does not pass, but nothing
is proven either way. Under a declared bound the `/2` item says whether the
statement count exceeds it even if every receipt naming its objects were
admitted (`multiplicity.exceededIfAdmitted`). When it does, both readings of the
clock give the same answer, so the clock does not decide the item: `/2` reports
it as `observed-without-receipt` with reason `multiplicity-exceeded`, the offset
and the bound (draft-08). The `/1` result and exit 41 do not change. When it
does not, the item stays `indeterminate`, and `false` is not a pass.

The exculpation is bounded by the window's own length — an offset larger than
the window cannot be a boundary artefact, and the report says so instead of
excusing it. `--skew` lets an operator declare what their clocks can do, and
that declaration outranks the inference. Neither mode establishes that the
receipt belongs to the access the counters recorded. This limit was found by
attack after the class shipped, not by reading it.

A receipt that names an object while the database counters show no increase
for that object is listed as UNOBSERVED. It is not a failure. The same
shape appears when a counter was reset at the window edge, when a pooler
collapses statements, or when the increment lands outside the snapshot
pair. The category is counted and printed so the gap is visible; it does
not change the exit code. `unassigned` is a different gap (the receipt
named no object at all).

## OpenTimestamps client
<!-- s: ots-client -->

Stamping uses a built-in calendar client (Node `crypto` + HTTPS to the public calendars).
`javascript-opentimestamps` is not a dependency. The `web3` / `elliptic` / `crypto-js` / `request` / `lodash` tree is not installed.
Bitcoin confirmation still takes hours; a submitted stamp stays `pending` until upgrade.
Bitcoin-block verification talks to `blockstream.info`. If that host is unreachable the verifier reports "could not check", not "valid".

## Demo mode uses sample rows
<!-- s: demo-mode -->

`conarium --demo` serves in-memory sample rows. It does not open a database
and it does not exercise any shipped connector. `type: "demo"` in a
configuration file is refused; that connector is started from the `--demo`
flag. The sample connector answers `SELECT <columns | *> FROM <sample table>`
and returns the columns the statement named and no others; `WHERE`, `JOIN`,
expressions and aliases are refused rather than ignored.
