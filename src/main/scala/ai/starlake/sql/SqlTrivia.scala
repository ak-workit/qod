package ai.starlake.sql

/** Scans past leading SQL trivia -- whitespace, unicode space separators, invisible format
  * characters, `--` line comments and (nested) `/* ... */` block comments -- so none of it can hide
  * the statement's real first token from a keyword-based check.
  *
  * Lives in the shared `ai.starlake.sql` package beside `SqlCommentStripper` so
  * `ai.starlake.quack.route.StatementClassifier` and the gateway's statement splitter reuse the
  * exact same scanner instead of growing sibling hand-rolled ones that would drift from it.
  */
object SqlTrivia:

  /** Skips leading whitespace (including BOM, zero-width space and unicode space separators), `--`
    * line comments, and (nested) block comments. An unterminated block comment consumes the rest of
    * the statement (nothing executable remains, so the empty remainder screens clean).
    */
  def stripLeading(s: String): String =
    var i     = 0
    var moved = true
    while moved do
      moved = false
      while i < s.length && isTriviaSpace(s(i)) do
        i += 1
        moved = true
      if i + 1 < s.length && s(i) == '-' && s(i + 1) == '-' then
        // A `--` comment ends at a line feed OR at a bare carriage return: DuckDB accepts both as
        // terminators (verified against a real DuckDB 1.5.4 -- `-- x\rINSERT INTO t VALUES (1)`
        // writes the row, and the `\r` form of a DROP drops the table). Scanning to `\n` alone
        // swallowed the whole statement, so the verb behind the `\r` never reached the first-token
        // read and the write classified `Other`: routed to a reader node, no ProtectedWriteGuard,
        // no author stamp, no write audit record. The terminator is left in place for the trivia
        // arm above to consume on the next pass.
        while i < s.length && s(i) != '\n' && s(i) != '\r' do i += 1
        moved = true
      else if i + 1 < s.length && s(i) == '/' && s(i + 1) == '*' then
        var depth = 1
        i += 2
        while i < s.length && depth > 0 do
          if i + 1 < s.length && s(i) == '/' && s(i + 1) == '*' then
            depth += 1
            i += 2
          else if i + 1 < s.length && s(i) == '*' && s(i + 1) == '/' then
            depth -= 1
            i += 2
          else i += 1
        if depth > 0 then i = s.length
        moved = true
    s.substring(i)

  // `Character.FORMAT` (Unicode category Cf) is the general class BOM (U+FEFF) and zero-width
  // space (U+200B) belong to, along with other invisible-but-not-whitespace characters such as the
  // word joiner (U+2060) -- confirmed separately against a real DuckDB to still execute with one
  // prepended, unlike Java's `isWhitespace`/`SPACE_SEPARATOR`, which both say no to it. Matching
  // the whole category rather than naming characters one at a time closes that gap and any sibling
  // Cf character, not just the ones already found.
  def isTriviaSpace(c: Char): Boolean =
    c.isWhitespace ||
      Character.getType(c) == Character.SPACE_SEPARATOR ||
      Character.getType(c) == Character.FORMAT

  /** Every trivia character (see `isTriviaSpace`) replaced by an ASCII space, across the WHOLE
    * string, not just its head. Mirrors DuckDB's own parser front end, which substitutes its
    * Unicode space and format set with ASCII spaces before parsing -- which is why a non-breaking
    * space or a zero-width space BETWEEN two keywords is executable SQL, not just one sitting
    * before the first keyword. `stripLeading` only fixes the leading position; a scan that
    * terminates on `Character.isWhitespace` still misses an interior occurrence, so the same
    * hidden-verb bypass reappears one word to the right.
    *
    * SAFETY: the returned string is for CLASSIFICATION ONLY. The original `sql` string passed in
    * remains what is sent to the node and what every other consumer (audit, ACL, rewriters) sees --
    * never thread this normalized copy anywhere except into a classification scan.
    */
  def normalize(s: String): String =
    val chars = s.toCharArray
    var i     = 0
    while i < chars.length do
      if isTriviaSpace(chars(i)) then chars(i) = ' '
      i += 1
    new String(chars)

  /** A statement's verb as DuckDB reads it, in the statement's own case (empty when the statement
    * begins with something else, a quoted name or an operator), and whether a parenthesis encloses
    * it.
    */
  final case class Verb(text: String, enclosed: Boolean)

  /** The verb of `sql` as the ENGINE sees it: past blanks, comments, opening parentheses (DuckDB
    * runs `( /* c */ (WITH ...` as it runs `WITH ...`) and semicolons (it runs nothing for an empty
    * statement), the run of characters DuckDB's lexer reads as one name. So a quote, a parenthesis
    * or an operator ends it (`UPDATE"t"SET a=9`, `COPY(SELECT 1)TO 'f'`, `SELECT*FROM t`), while
    * `DELETE5` and `UPDATE$1` are names of their own. Every decision made on a statement's first
    * word in the manager -- the router's classifier, the protected-write guard, the
    * prepare-strategy chooser -- must go through this one primitive, so the manager and DuckDB can
    * never disagree about where a statement's verb is. It does NOT change case.
    *
    * Composed as `stripLeading -> stripComments -> normalize`. Each pass covers something the other
    * two do not, which is why all three are here:
    *
    *   - `stripLeading` is the only one that DELETES leading Unicode trivia, and must see index 0
    *     untouched; `stripComments` does not touch it at all.
    *   - `stripComments` is the only one that removes an INTERIOR comment, and the only one that
    *     knows DuckDB's quoting forms. It tracks block-comment nesting depth as `stripLeading`
    *     does, so the leading position is covered by two independent scanners rather than one.
    *   - `normalize` runs LAST because `stripComments` can re-expose an interior trivia character
    *     that was sitting next to a comment body.
    *
    * DuckDB nests block comments to arbitrary depth (verified against a real DuckDB 1.5.4:
    * `/* a /* b */ c */ INSERT INTO t VALUES (1)` executes and writes the row, and so does three
    * levels deep). A scanner that closes on the first closing marker exposes the text between the
    * inner and outer close (`c` in the example) where the next keyword should be -- not merely "no
    * discrimination" but a MISCLASSIFICATION, since `c` is not a keyword and lands in `Other`, the
    * bucket every gate treats as read-shaped / not-proven-a-write.
    */
  def verb(sql: String): Verb =
    val text = normalize(SqlCommentStripper.stripComments(stripLeading(sql)))
    def past(from: Int, skip: Char => Boolean) =
      var i = from
      while i < text.length && skip(text.charAt(i)) do i += 1
      i
    val at  = past(0, c => c == '(' || c == ';' || c.isWhitespace)
    val end = past(at, SqlLexer.isNameChar)
    Verb(text.substring(at, end), enclosed = text.substring(0, at).contains('('))

  /** [[verb]], its text alone. */
  def firstVerb(sql: String): String = verb(sql).text
