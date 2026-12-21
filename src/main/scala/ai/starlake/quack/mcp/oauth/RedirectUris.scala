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
    * reads as a separator. The consent page shows it as the redirect host; a page's `form-action`
    * names it only for an app's own scheme ([[formActionSource]]).
    */
  def cspSource(uri: String): String =
    val u = new URI(uri)
    if u.getScheme == "https" || u.getScheme == "http" then s"${u.getScheme}://${u.getRawAuthority}"
    else s"${u.getScheme}:"

  /** The source a page's `form-action` names for redirect URI `uri`: its [[cspSource]] for an app's
    * own scheme (`cursor:`), None for `http` and `https` whatever the host. A browser applies
    * `form-action` to every hop of the redirect chain a form POST starts (Chrome does), the
    * client's own later redirects included, so a 303 to an http(s) redirect URI whose endpoint
    * redirects to another origin would be blocked there, the user left on the consent page; such a
    * redirect goes through the return page ([[McpOAuthPages.returnTo]]), whose refresh is a fresh
    * navigation that `form-action` does not govern. An app's scheme keeps its 303, so the click
    * that posted the form still opens the app.
    */
  def formActionSource(uri: String): Option[String] =
    Try(new URI(uri)).toOption
      .flatMap(u => Option(u.getScheme))
      .filter(scheme => scheme != "http" && scheme != "https")
      .map(_ => cspSource(uri))

  /** `uri` with `params` added to its query, each name and value percent-encoded. */
  def withParams(uri: String, params: List[(String, String)]): String =
    val query = params.map((k, v) => s"${encoded(k)}=${encoded(v)}").mkString("&")
    if query.isEmpty then uri else uri + (if uri.contains('?') then "&" else "?") + query

  /** `s` percent-encoded for a query, a space as `%20` (never `+`, which a URL parser keeps). */
  def encoded(s: String): String = URLEncoder.encode(s, UTF_8).replace("+", "%20")
