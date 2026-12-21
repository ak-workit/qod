package ai.starlake.quack.mcp.oauth

import java.net.{URI, URLEncoder}
import java.nio.charset.StandardCharsets.UTF_8
import scala.util.Try

/** Redirect URIs of the authorization endpoint (issue #496, Q23). */
object RedirectUris:

  /** The longest redirect URI admitted: one travels in signed blobs, an OIDC state and a cookie. */
  val MaxChars = 512

  private val Loopback = Set("127.0.0.1", "[::1]", "localhost")

  /** Schemes a browser runs itself, never a client's. */
  private val BrowserSchemes =
    Set("javascript", "data", "file", "blob", "about", "vbscript", "filesystem")

  /** Whether `s` may be redirected to at all: at most [[MaxChars]] characters of printable ASCII,
    * absolute, no fragment, a lowercase scheme that is none of the browser's own, no user info, and
    * for `https` a host; plain `http` only on a loopback host (`127.0.0.1`, `[::1]`, `localhost`,
    * OAuth 2.1 section 2.3.1). An app's own scheme (`cursor://...`) is taken as written. A usable
    * URI also has a [[cspSource]].
    */
  def usable(s: String): Boolean =
    s.length <= MaxChars && s.forall(c => c > ' ' && c < '\u007f') &&
      Try(new URI(s)).toOption.exists { u =>
        val scheme = Option(u.getScheme).getOrElse("")
        u.isAbsolute && u.getRawFragment == null && u.getRawUserInfo == null &&
        scheme.matches("[a-z][a-z0-9+.-]*") && !BrowserSchemes(scheme) && (scheme match
          case "https" => Option(u.getHost).exists(_.nonEmpty)
          case "http"  => Option(u.getHost).exists(Loopback)
          case _       => true)
      }

  /** Whether request URI `requested` names registered URI `registered`: the same string, or, when
    * both are `http` on the same loopback host as written (`127.0.0.1`, `[::1]` or `localhost`,
    * never one for another) with the same path and query, any port (RFC 8252 section 7.3).
    */
  def matches(requested: String, registered: String): Boolean =
    requested == registered || (for
      a <- Try(new URI(requested)).toOption
      b <- Try(new URI(registered)).toOption
    yield a.getScheme == "http" && b.getScheme == "http" &&
      Option(a.getHost).exists(Loopback) && a.getHost == b.getHost &&
      a.getRawUserInfo == null && b.getRawUserInfo == null &&
      a.getRawPath == b.getRawPath && a.getRawQuery == b.getRawQuery &&
      a.getRawFragment == null && b.getRawFragment == null).getOrElse(false)

  /** Whether `requested` names one of a document's `redirect_uris`. */
  def registered(requested: String, uris: List[String]): Boolean =
    uris.exists(matches(requested, _))

  /** The CSP source naming `uri`'s origin: `<scheme>://<authority>` for http and https, `<scheme>:`
    * for an app's own scheme. Only for a [[usable]] URI, whose host and scheme hold nothing a CSP
    * reads as a separator. A page's `form-action` takes [[formActionSource]], as a CSP cannot name
    * every origin.
    */
  def cspSource(uri: String): String =
    val u = new URI(uri)
    if u.getScheme == "https" || u.getScheme == "http" then s"${u.getScheme}://${u.getRawAuthority}"
    else s"${u.getScheme}:"

  /** Whether a CSP source can name `uri`'s origin so that a browser matches it, for a [[usable]]
    * URI: an app's own scheme, and an http or https host that is a DNS name or exactly `127.0.0.1`.
    * CSP3's host-source grammar has no form for an IPv6 literal (`host-char` is a letter, a digit
    * or `-`), and its matching reads no IP address but `127.0.0.1`, so a source naming `[::1]`, or
    * any host the URL Standard reads as IPv4 (its last label all digits, or `0x` and hex digits),
    * matches nothing. A host ending in `.` is refused too: its redirect then goes through the page
    * [[formActionSource]] describes, which works for every origin.
    */
  def cspNameable(uri: String): Boolean =
    Try(new URI(uri)).toOption.exists { u =>
      u.getScheme match
        case "https" | "http" =>
          Option(u.getHost).exists(h => h == "127.0.0.1" || isCspDomain(h))
        case scheme => scheme != null
    }

  /** The source a page's `form-action` names for redirect URI `uri`: its [[cspSource]] when
    * [[cspNameable]], else None. A browser applies `form-action` to the redirect that follows a
    * form POST, so a source it cannot match would block that redirect; one to such a URI goes
    * through a page that refreshes to it, which `form-action` does not govern.
    */
  def formActionSource(uri: String): Option[String] =
    Option.when(cspNameable(uri))(cspSource(uri))

  /** A host CSP3 names and matches as a domain: labels of letters, digits and `-`, none empty, the
    * last not a number the URL Standard reads as part of an IPv4 address.
    */
  private def isCspDomain(host: String): Boolean =
    val labels = host.split("\\.", -1).toList
    labels.forall(_.matches("[A-Za-z0-9-]+")) && !labels.last.matches("[0-9]+|0[xX][0-9a-fA-F]*")

  /** `uri` with `params` added to its query, each name and value percent-encoded. */
  def withParams(uri: String, params: List[(String, String)]): String =
    val query = params.map((k, v) => s"${encoded(k)}=${encoded(v)}").mkString("&")
    if query.isEmpty then uri else uri + (if uri.contains('?') then "&" else "?") + query

  /** `s` percent-encoded for a query, a space as `%20` (never `+`, which a URL parser keeps). */
  def encoded(s: String): String = URLEncoder.encode(s, UTF_8).replace("+", "%20")
