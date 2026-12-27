package ai.starlake.quack.edge.policy

import ai.starlake.quack.ondemand.rbac.EffectiveSet

import java.util.regex.{Matcher, Pattern}

/** DuckDB's excerpt of a failed statement, withheld from principals with column or row policies.
  *
  * DuckDB appends to a parse, bind or execution error the line of the statement around the error
  * position (`QueryErrorContext::Format`): a blank line, `LINE <n>: ` and up to 60 columns of the
  * statement on each side of the position, then a line of blanks and carets under it. The statement
  * a node runs for a principal holding column or row policies is the gateway's rewrite, which holds
  * the policies' mask expressions and row predicates, so the excerpt would show them (owner ruling
  * D30). Every node error the manager answers such a principal, on every door, goes through
  * [[shownTo]] first: the client's answer, the statement history and the audit detail read the text
  * without the excerpt. Principals without policies, superusers and the system principal keep it.
  */
object StatementExcerpt:

  /** Whether node errors answered for `effectiveSet`'s principal lose their excerpt: a principal
    * that is neither the system principal nor a superuser and holds at least one column or row
    * policy, whatever table it names.
    */
  def withheldFor(effectiveSet: Option[EffectiveSet]): Boolean =
    effectiveSet.exists(e =>
      !e.system && !e.user.isSuperuser && (e.columnPolicies.nonEmpty || e.rowPolicies.nonEmpty)
    )

  /** `message` without any statement excerpt: from the blanks before each `LINE <n>:` (at the start
    * of the message or after a blank, as `NodeHandles.refusalText` matches it) to the end of that
    * line, and the caret line after it when there is one. A JSON error (`errors_as_json`, which
    * DuckDB writes as `{"exception_type":...,"position":"<n>","location":"[<n>,<m>]",...}`) also
    * loses its `position` and `location` members, offsets into the statement the node ran. Text
    * before and after is kept as is. Read forward once.
    */
  def strip(message: String): String =
    val shown = without(message, Excerpt.matcher(message))((_, end) => end)
    val more  = NextOffset.matcher(shown)
    without(shown, Offset.matcher(shown)) { (from, end) =>
      var until = end
      // a run of members opens the object
      if shown.charAt(from) != ',' then
        while more.region(until, shown.length).lookingAt() do until = more.end
      until
    }

  /** The keys of an error's extra info that hold offsets into the statement the node ran
    * (`Exception::SetQueryLocation`), left out of what a policy holder is answered, as [[strip]]
    * leaves them out of a JSON message.
    */
  val OffsetKeys: Set[String] = Set("position", "location")

  /** The fixed text a policy holder is answered with in place of a node error the manager cannot
    * read; the error itself goes to the manager's log.
    */
  val Unreadable: String = "the node's error could not be read (see the manager log)"

  /** `message` as a principal is shown it: [[strip]]ped when `withheld`, untouched otherwise. */
  def shownTo(withheld: Boolean, message: String): String =
    if withheld then strip(message) else message

  /** `text` without each part `found` finds and the blanks before it; `endOf` gives where a part
    * ends from where the match starts and ends. The blanks are walked back from the part, not read
    * by the pattern, which would try every blank of a run as the start of one.
    */
  private def without(text: String, found: Matcher)(endOf: (Int, Int) => Int): String =
    val out  = new java.lang.StringBuilder(text.length)
    var kept = 0
    while found.find(kept) do
      var from = found.start
      while from > kept && Blanks.indexOf(text.charAt(from - 1).toInt) >= 0 do from -= 1
      out.append(text, kept, from)
      kept = endOf(found.start, found.end)
    out.append(text, kept, text.length).toString

  /** What `\s` matches. */
  private val Blanks = " \t\n\u000b\f\r"

  private val Excerpt = Pattern.compile("""(?<!\S)LINE \d+:[^\n]*(?:\n[ \t]*\^+[^\n]*)?""")

  private val Member =
    """"(?:position|location)"\s*:\s*(?:"\d+"|\d+|"\[\d+,\s*\d+\]"|\[\d+,\s*\d+\])"""

  /** A JSON error's `position` or `location` member with the comma before it, or the first of a run
    * of them that opens the object, with the comma after it. Inside a JSON string every quote is
    * escaped, so a member can only start after an unescaped `{` or `,`.
    */
  private val Offset = Pattern.compile(raw""",\s*$Member|(?<=\{)\s*$Member\s*,?""")

  /** The next member of a run that opens the object, with the comma after it. */
  private val NextOffset = Pattern.compile(raw"""\s*$Member\s*,?""")
