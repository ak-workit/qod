package ai.starlake.quack.mcp.oauth

import scala.util.Try

/** A client ID as the MCP authorization spec's Client ID Metadata Documents define it: the https
  * URL of the client's own metadata document. The one rule of the authorization endpoint, the token
  * endpoint and the boot's allow-list (issue #496). Client IDs are compared as exact strings and
  * fetched, so a value outside the form below is refused, never normalized into it. A client ID is
  * admitted when it is at most [[MaxChars]] characters of printable ASCII (no space, no control
  * character and nothing outside ASCII, so no look-alike letter and no bidirectional control),
  * holds no `%` (so no escape spells a letter, a `/`, a `.` or a NUL for a later reader to decode),
  * java.net.URI parses it, and:
  *   - its scheme is `https`, in lowercase;
  *   - its authority passes [[UrlAuthority.isCanonical]] (a lowercase host not ending in `.`, no
  *     user info, no `:` without a port, a port in 1..65535 other than 443 with no leading zero);
  *   - its host is a DNS name of at least two labels, each 1 to 63 of `a-z`, `0-9` and `-`, not
  *     starting or ending with `-`, the last not all digits: never an IP address, bracketed or not,
  *     and never a single label such as `localhost`;
  *   - it has no query and no fragment, not even an empty one;
  *   - its path is neither empty nor `/`, and none of its `/`-separated segments is `.` or `..`;
  *   - no segment is empty but the one before the path's first `/` and a single last one, so `/a/`
  *     is admitted and `//` and `/a//b` are not.
  */
object ClientIdUrl:

  /** The longest client ID admitted: one travels in signed blobs, an OIDC state and a cookie. */
  val MaxChars = 512

  def valid(s: String): Boolean =
    s.length <= MaxChars && s.forall(c => c > ' ' && c < '\u007f') && !s.contains('%') &&
      Try(new java.net.URI(s)).toOption.exists { u =>
        val path     = Option(u.getRawPath).getOrElse("")
        val segments = path.split("/", -1).toList
        u.isAbsolute && u.getScheme == "https" && UrlAuthority.isCanonical(u) &&
        Option(u.getHost).exists(isDnsName) && u.getRawQuery == null &&
        u.getRawFragment == null && path.length > 1 &&
        !segments.exists(seg => seg == "." || seg == "..") &&
        !segments.drop(1).dropRight(1).exists(_.isEmpty)
      }

  /** The authority of a [[valid]] client ID as written (`claude.ai`, `clients.example.com:8443`):
    * what the consent page shows first and a grant records as its client host.
    */
  def hostOf(clientId: String): String = new java.net.URI(clientId).getRawAuthority

  private val Label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?".r

  private def isDnsName(host: String): Boolean =
    val labels = host.split("\\.", -1).toList
    host.length <= 253 && labels.length >= 2 && labels.forall(l => Label.matches(l)) &&
    !labels.last.forall(_.isDigit)
