package ai.starlake.quack.mcp.oauth

import scala.util.Try

/** A client ID as the MCP authorization spec's Client ID Metadata Documents define it: the https
  * URL of the client's own metadata document. Client IDs are compared later as exact strings, so a
  * value outside the form below is refused, never normalized into it. A client ID is admitted when
  * java.net.URI parses it and:
  *   - its scheme is `https`, in lowercase;
  *   - its authority passes [[UrlAuthority.isCanonical]] (a lowercase host not ending in `.`, no
  *     user info, no `:` without a port, a port in 1..65535 other than 443 with no leading zero);
  *   - it has no query and no fragment, not even an empty one;
  *   - its path is neither empty nor `/`, and none of its `/`-separated segments is `.` or `..`,
  *     with `%2e` and `%2E` read as `.` (so `%2e%2e` and `.%2E` count);
  *   - no segment is empty but the one before the path's first `/` and a single last one, so `/a/`
  *     is admitted and `//` and `/a//b` are not.
  */
object ClientIdUrl:

  def valid(s: String): Boolean =
    Try(new java.net.URI(s)).toOption.exists { u =>
      val path     = Option(u.getRawPath).getOrElse("")
      val segments = path.split("/", -1).toList
      u.isAbsolute && u.getScheme == "https" && UrlAuthority.isCanonical(u) &&
      u.getRawQuery == null && u.getRawFragment == null && path.length > 1 &&
      !segments.exists(isDotSegment) && !segments.drop(1).dropRight(1).exists(_.isEmpty)
    }

  /** `.` or `..` once each `%2e` / `%2E` reads as `.`. */
  private def isDotSegment(segment: String): Boolean =
    val decoded = segment.replaceAll("%2[eE]", ".")
    decoded == "." || decoded == ".."
