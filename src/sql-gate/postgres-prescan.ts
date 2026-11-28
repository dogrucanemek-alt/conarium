/**
 * What the Postgres gate refuses before pgsql-ast-parser sees the text.
 *
 * pgsql-ast-parser 12.0.2 reads tokens with one sticky regular expression per
 * token start. Two of its token patterns have alternatives that match the same
 * character:
 *
 *   escape string  E'(?:[^'\\]|[\r\n\s]|\\\s|\\\n|\\.|'')+'
 *   dollar block   \$\$(?:.|[\s\t\n\v\f\r])*?\$\$
 *
 * A whitespace character fits two alternatives in each. While the literal
 * closes, the first fit is kept and the match is linear. When it does not
 * close, the regular expression engine tries every combination before it gives
 * up: each whitespace character after the opener about doubles the work.
 * Measured after an unclosed `E'`: 22 spaces 38 ms, 24 spaces 104 ms, 26 spaces
 * 441 ms. The parse is synchronous, so the process answers nobody meanwhile.
 *
 * `postgresLexRefusal` walks the text once, the way that lexer walks it, and
 * refuses a text in which a literal cannot close. It mirrors the parser's
 * lexer, not Postgres:
 *
 *   - a block comment hides nothing: the lexer reads the tokens between the
 *     comment marks and drops them afterwards, so an opener inside a comment
 *     costs the same as one outside;
 *   - a line comment runs to the end of the line and hides its content;
 *   - `#-` is one operator, so the `-` after it does not start a line comment;
 *   - `E'` opens an escape string only at a token start. After a letter the `E`
 *     belongs to the word before it (`'JOE'`, `nameE'x'`);
 *   - a dollar block is `$$ … $$` only. The lexer has no `$tag$` form.
 *
 * The second refusal is a length. The parser's work also grows faster than the
 * text on well-formed input: `SELECT * FROM t,t,t,…` took 0.3 s at 4,000
 * characters, 1.3 s at 8,000, 3.4 s at 16,000 and 17 s with 1 GB of heap at
 * 32,000. Nothing in the text marks that, so the bound is the length itself.
 */

/** Longest text handed to the Postgres parser. */
export const MAX_POSTGRES_SQL_CHARS = 8192

const QUOTE = 39
const DOUBLE_QUOTE = 34
const BACKSLASH = 92
const DOLLAR = 36
const MINUS = 45
const HASH = 35
const STAR = 42

/** `[A-Za-z0-9_]`, the characters the lexer's `\b` and its word pattern use. */
function isWordChar(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || c === 95 || (c >= 97 && c <= 122)
}

function isDigit(c: number): boolean {
  return c >= 48 && c <= 57
}

/** The characters `.` does not match and `$` stops before, in a regex without `s`. */
function isLineEnd(c: number): boolean {
  return c === 10 || c === 13 || c === 0x2028 || c === 0x2029
}

/** `'(?:[^']|'')*'` from the opening quote at `open`. Returns the index after it, or -1. */
function endOfString(sql: string, open: number): number {
  let from = open + 1
  for (;;) {
    const quote = sql.indexOf("'", from)
    if (quote < 0) return -1
    if (sql.charCodeAt(quote + 1) !== QUOTE) return quote + 1
    from = quote + 2
  }
}

/** `"(?:[^"*]|"")+"` from the opening quote at `open`. Returns the index after it, or -1. */
function endOfQuotedWord(sql: string, open: number): number {
  let i = open + 1
  let items = 0
  for (; i < sql.length; items += 1) {
    const c = sql.charCodeAt(i)
    if (c === STAR) return -1
    if (c !== DOUBLE_QUOTE) {
      i += 1
    } else if (sql.charCodeAt(i + 1) === DOUBLE_QUOTE) {
      i += 2
    } else {
      return items > 0 ? i + 1 : -1
    }
  }
  return -1
}

/**
 * The escape string pattern from the `E` at `open`, taking the first fit at
 * every character as the regular expression does while it succeeds. Returns the
 * index after the closing quote, or -1 when that first reading does not close.
 */
function endOfEscapeString(sql: string, open: number): number {
  let i = open + 2
  let items = 0
  for (; i < sql.length; items += 1) {
    const c = sql.charCodeAt(i)
    if (c === BACKSLASH) {
      if (i + 1 >= sql.length) return -1
      i += 2
    } else if (c !== QUOTE) {
      i += 1
    } else if (sql.charCodeAt(i + 1) === QUOTE) {
      i += 2
    } else {
      return items > 0 ? i + 1 : -1
    }
  }
  return -1
}

/**
 * Why the parser's lexer must not be given this text, or `undefined`.
 * One pass, no backtracking: the cost is linear in the length of the text.
 */
export function postgresLexRefusal(sql: string): string | undefined {
  const n = sql.length
  let i = 0
  while (i < n) {
    const c = sql.charCodeAt(i)
    const next = sql.charCodeAt(i + 1)

    if (c === QUOTE) {
      const end = endOfString(sql, i)
      if (end < 0) return `unterminated string literal at offset ${i}`
      i = end
    } else if (c === DOUBLE_QUOTE) {
      const end = endOfQuotedWord(sql, i)
      if (end < 0) return `unterminated or unsupported quoted identifier at offset ${i}`
      i = end
    } else if ((c === 69 || c === 101) && next === QUOTE) {
      // A word consumed whole never leaves us on its last letter, so this `E`
      // starts a token. After a digit the lexer has no token for it at all.
      if (i > 0 && isWordChar(sql.charCodeAt(i - 1))) {
        return `escape string directly after a number at offset ${i}`
      }
      const end = endOfEscapeString(sql, i)
      if (end < 0) return `unterminated or empty escape string (E'...') at offset ${i}`
      i = end
    } else if (c === DOLLAR && next === DOLLAR) {
      const close = sql.indexOf('$$', i + 2)
      if (close < 0) return `unterminated dollar-quoted string at offset ${i}`
      i = close + 2
    } else if (c === MINUS && next === MINUS) {
      i += 2
      while (i < n && !isLineEnd(sql.charCodeAt(i))) i += 1
    } else if (c === HASH && next === MINUS) {
      i += 2
    } else if (c === DOLLAR && isDigit(next)) {
      i += 2
    } else if (isWordChar(c) && !isDigit(c)) {
      i += 1
      while (i < n && isWordChar(sql.charCodeAt(i))) i += 1
    } else {
      i += 1
    }
  }
  return undefined
}

/** Why this text is not handed to the Postgres parser, or `undefined`. */
export function postgresPreParseRefusal(sql: string): string | undefined {
  if (sql.length > MAX_POSTGRES_SQL_CHARS) {
    return `the statement is ${sql.length} characters; the Postgres gate parses at most ${MAX_POSTGRES_SQL_CHARS}`
  }
  return postgresLexRefusal(sql)
}
