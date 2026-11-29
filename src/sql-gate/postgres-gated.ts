/**
 * Texts the Postgres gate emitted in this process.
 *
 * The connector checks a text it is handed before it runs it, and that check
 * parses. On the `query` path the text is the gate's own output, which the
 * gate built from a statement it had just parsed and checked, so a second
 * parse adds nothing but a second wait of up to the parse budget. The gate
 * records each text it returns here, and the connector skips its parse for a
 * text it finds. A direct caller's text is not here and is parsed as before.
 *
 * Only `Governance.guardQuery` adds to this set, after every check passed. The
 * newest 256 texts are kept.
 */
const KEEP = 256
const emitted = new Set<string>()

export function rememberGatedPostgresSql(sql: string): void {
  emitted.delete(sql)
  emitted.add(sql)
  if (emitted.size > KEEP) {
    const oldest = emitted.values().next().value
    if (oldest !== undefined) emitted.delete(oldest)
  }
}

export function isGatedPostgresSql(sql: string): boolean {
  return emitted.has(sql)
}
