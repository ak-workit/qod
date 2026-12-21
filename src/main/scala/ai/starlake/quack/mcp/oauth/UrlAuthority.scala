package ai.starlake.quack.mcp.oauth

import java.net.URI
import java.util.Locale

/** The authority rule the issuer and client IDs share (issue #496). Clients compare both as exact
  * strings, so an authority is admitted only in its one spelling and never rewritten into it.
  */
private[oauth] object UrlAuthority:

  private val DefaultPorts = Map("https" -> 443, "http" -> 80)

  /** Whether `u`'s authority is written exactly as `<host>` or `<host>:<port>`: a host java.net.URI
    * reads as one, all lowercase and not ending in `.`; no user info; no `:` without a port; and a
    * port, when there is one, in 1..65535, other than the scheme's default (443 for https, 80 for
    * http) and with no leading zero. Any scheme other than `https` or `http`, in lowercase, is
    * refused. The host's own spelling is checked for case and a trailing dot only: an IP address
    * literal has several spellings (`[::1]`, `[0:0:0:0:0:0:0:1]`) and passes in any of them, so
    * this is no one-spelling rule for addresses. The issuer is the operator's own text;
    * [[ClientIdUrl]] admits DNS names only.
    */
  def isCanonical(u: URI): Boolean =
    val host = u.getHost
    DefaultPorts.get(u.getScheme).exists { defaultPort =>
      host != null && host == host.toLowerCase(Locale.ROOT) && !host.endsWith(".") &&
      u.getRawUserInfo == null && {
        val port = u.getPort
        if port == -1 then u.getRawAuthority == host
        else
          port >= 1 && port <= 65535 && port != defaultPort && u.getRawAuthority == s"$host:$port"
      }
    }
