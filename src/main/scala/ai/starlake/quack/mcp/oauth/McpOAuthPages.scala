package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.mcp.oauth.McpOAuthRequestCodec.BlobError
import cats.effect.IO
import org.http4s.headers.`Content-Type`
import org.http4s.{Charset, Header, MediaType, Response, Status}
import org.typelevel.ci.CIString

import scala.io.{Codec, Source}
import scala.util.Using

/** The server-rendered pages of OAuth on MCP (issue #496, Q15): no JavaScript, the console's CSS
  * tokens from [[StylesheetPath]], and on every page `Cache-Control: no-store, no-transform`,
  * `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and a
  * CSP whose `form-action` names this server and, once it is trusted, a redirect URI on an app's
  * own scheme (browsers apply `form-action` to the redirects that follow a form POST; an http(s)
  * redirect URI is reached through [[returnTo]] instead). Every value a page shows is escaped; no
  * page shows a client ID, a token or a blob but as the form field that carries it, save the return
  * page, whose refresh and link carry the code or the error to the client's redirect URI.
  * `no-transform` keeps a proxy from rewriting a page: Cloudflare's Email Address Obfuscation, on
  * by default, replaced the consent page's user name with "[email protected]", whose decoding
  * script the CSP refuses, so the user could not see which account they approved for.
  */
object McpOAuthPages:

  val StylesheetPath = "/oauth/static/oauth.css"
  val ErrorPath      = "/oauth/error"
  val ConsentPath    = "/oauth/consent"

  val ExpiredText      = "This sign-in has expired. Start again from the application."
  val InvalidText      = "This sign-in request cannot be read. Start again from the application."
  val NotServedText    = "Sign-in for MCP clients is not available on this server."
  val OtherBrowserText =
    "This consent page belongs to the browser that signed in. Start again from the " +
      "application in this browser."
  val OtherBrowserSignInText =
    "This sign-in cannot be matched to this browser: it was started in another browser, or a " +
      "sign-in started since replaced it. Start again from the application."
  val ForeignPostText =
    "This request did not come from this sign-in's own pages. Start again from the application."
  val UnavailableText = "Sign-in is unavailable right now. Try again."
  val NoSuchTenant    = "No tenant has this id."
  val WrongPassword   = "The user name or password is wrong."
  val EnterBoth       = "Enter a user name and a password."
  val Locked          =
    "This account is locked. Reset its password from the console's Forgot password link."
  val TooMany    = "Too many attempts. Wait a moment, then try again."
  val MustChange =
    "This account must change its password first. Sign in to the console to change it, then " +
      "start again from the application."
  val NotFormText     = "The request is not a form this page sends."
  val NeedsLengthText = "The request must give its length."
  val TooLargeText    = "The request is too large."
  val TimedOutText    = "The request took too long to arrive."

  /** The pages' CSP. `formTo` is the redirect URI's [[RedirectUris.formActionSource]], None when
    * the page has no form or the redirect URI is http(s).
    */
  def csp(formTo: Option[String]): String =
    "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; " +
      s"form-action 'self'${formTo.fold("")(" " + _)}"

  def escape(s: String): String =
    s.flatMap {
      case '&'  => "&amp;"
      case '<'  => "&lt;"
      case '>'  => "&gt;"
      case '"'  => "&quot;"
      case '\'' => "&#39;"
      case c    => c.toString
    }

  private def page(
      status: Status,
      title: String,
      content: String,
      formTo: Option[String],
      head: String = ""
  ): Response[IO] =
    val html =
      s"""<!DOCTYPE html>
         |<html lang="en">
         |<head>
         |<meta charset="utf-8">
         |<meta name="viewport" content="width=device-width, initial-scale=1">
         |$head<title>${escape(title)}</title>
         |<link rel="stylesheet" href="$StylesheetPath">
         |</head>
         |<body>
         |<main class="card">
         |<h1>${escape(title)}</h1>
         |$content
         |</main>
         |</body>
         |</html>
         |""".stripMargin
    Response[IO](status)
      .withEntity(html)
      .withContentType(`Content-Type`(MediaType.text.html, Charset.`UTF-8`))
      .putHeaders(
        Header.Raw(CIString("Cache-Control"), "no-store, no-transform"),
        Header.Raw(CIString("Pragma"), "no-cache"),
        Header.Raw(CIString("Referrer-Policy"), "no-referrer"),
        Header.Raw(CIString("X-Frame-Options"), "DENY"),
        Header.Raw(CIString("X-Content-Type-Options"), "nosniff"),
        Header.Raw(CIString("Content-Security-Policy"), csp(formTo))
      )

  private def notice(text: Option[String]): String =
    text.fold("")(t => s"""<p class="notice">${escape(t)}</p>""")

  private def hidden(blob: String): String =
    s"""<input type="hidden" name="request" value="${escape(blob)}">"""

  def error(status: Status, text: String): Response[IO] =
    page(status, "Sign-in stopped", s"<p>${escape(text)}</p>", None)

  def blobError(e: BlobError): Response[IO] = e match
    case BlobError.Expired => error(Status.BadRequest, ExpiredText)
    case BlobError.Invalid => error(Status.BadRequest, InvalidText)

  def errorLocation(e: BlobError): String = e match
    case BlobError.Expired => s"$ErrorPath?reason=expired"
    case BlobError.Invalid => s"$ErrorPath?reason=invalid"

  /** The error page's location for refusal `e` of a client the allow-list does not list
    * ([[McpOAuthSignIn.beforeConsent]]), read back by [[refusalOf]].
    */
  def refusalLocation(e: AuthorizeError): String = s"$ErrorPath?refusal=$e"

  /** The refusal a `refusal` parameter names, by its case name. */
  def refusalOf(name: String): Option[AuthorizeError] =
    AuthorizeError.values.find(_.toString == name)

  /** This server's page for refusal `e`: its fixed description, no `Location`, and the status its
    * code reads as (403 for `access_denied`, 503 for `temporarily_unavailable` and `server_error`,
    * else 400).
    */
  def refusal(e: AuthorizeError): Response[IO] =
    val status = e.code match
      case "access_denied"                            => Status.Forbidden
      case "temporarily_unavailable" | "server_error" => Status.ServiceUnavailable
      case _                                          => Status.BadRequest
    error(status, e.description)

  /** Where the OIDC callback sends a fresh sign-in whose state cookie is missing or another one:
    * started in another browser, or replaced by a later sign-in in this one (`qod_oidc_state` is
    * one cookie on `/api`, so a second sign-in in another tab overwrites it).
    */
  val OtherBrowserLocation = s"$ErrorPath?reason=other-browser"

  def errorText(reason: String): String = reason match
    case "expired"       => ExpiredText
    case "unavailable"   => NotServedText
    case "other-browser" => OtherBrowserSignInText
    case _               => InvalidText

  /** Bare `/mcp`: which tenant (Q31, empty). */
  def tenant(
      blob: String,
      clientHost: String,
      noticeText: Option[String],
      formTo: Option[String]
  ): Response[IO] =
    page(
      Status.Ok,
      "Sign in to QoD",
      s"""<p class="lead"><span class="host">${escape(
          clientHost
        )}</span> asks to use your QoD account.</p>
         |${notice(noticeText)}
         |<form method="post" action="/oauth/tenant">
         |${hidden(blob)}
         |<label for="tenant">Tenant</label>
         |<input id="tenant" name="tenant" type="text" autocomplete="organization" autocapitalize="none" spellcheck="false" required autofocus>
         |<button type="submit">Continue</button>
         |</form>""".stripMargin,
      formTo
    )

  /** A `db` tenant's password form; `consoleTenant` links the console for a password change. */
  def password(
      blob: String,
      clientHost: String,
      tenant: String,
      noticeText: Option[String],
      status: Status,
      formTo: Option[String],
      consoleTenant: Option[String]
  ): Response[IO] =
    val console = consoleTenant.fold("")(t =>
      s"""<p><a href="/ui/?tenant=${escape(RedirectUris.encoded(t))}">Open the console</a></p>"""
    )
    page(
      status,
      "Sign in to QoD",
      s"""<p class="lead"><span class="host">${escape(
          clientHost
        )}</span> asks to use your QoD account in tenant <strong>${escape(tenant)}</strong>.</p>
         |${notice(noticeText)}$console
         |<form method="post" action="/oauth/login">
         |${hidden(blob)}
         |<label for="username">User name</label>
         |<input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
         |<label for="password">Password</label>
         |<input id="password" name="password" type="password" autocomplete="current-password" required>
         |<button type="submit">Sign in</button>
         |</form>""".stripMargin,
      formTo
    )

  /** The consent page (Q30): the client ID's host first, the redirect host, the client's name as
    * secondary text, the tenant, the user, and Read only checked (Q9, Q27). No logo.
    */
  def consent(blob: String, s: SignedIn, formTo: Option[String]): Response[IO] =
    val p    = s.request
    val name = p.clientName.fold("")(n => s"""<span class="mute"> (${escape(n)})</span>""")
    page(
      Status.Ok,
      "Allow access?",
      s"""<p class="lead"><span class="host">${escape(
          p.clientHost
        )}</span> asks to use your QoD account.</p>
         |<dl>
         |<dt>Client</dt><dd><span class="host">${escape(p.clientHost)}</span>$name</dd>
         |<dt>Redirects to</dt><dd class="host">${escape(
          RedirectUris.cspSource(p.redirectUri)
        )}</dd>
         |<dt>Tenant</dt><dd>${escape(s.tenant)}</dd>
         |<dt>User</dt><dd>${escape(s.username)}</dd>
         |</dl>
         |<form method="post" action="$ConsentPath">
         |${hidden(blob)}
         |<fieldset>
         |<legend>Access</legend>
         |<label class="choice"><input type="radio" name="access" value="RO" checked> Read only</label>
         |<label class="choice"><input type="radio" name="access" value="RW"> Read and write (no CREATE, DROP or ALTER)</label>
         |</fieldset>
         |<div class="actions">
         |<button type="submit" name="decision" value="approve">Approve</button>
         |<button type="submit" name="decision" value="deny" class="secondary">Deny</button>
         |</div>
         |</form>
         |<p class="mute">The client can do what your own grants allow, at the level you choose, until you revoke it.</p>""".stripMargin,
      formTo
    )

  /** After the tenant page names a tenant that signs in through its identity provider: a page that
    * goes on to `location` by itself, as a redirect from the form's POST to the provider would be
    * refused by the page's `form-action`.
    */
  def continueTo(location: String): Response[IO] =
    refreshTo(
      location,
      "Continue to sign in",
      "Your tenant signs in through its identity provider."
    )

  /** The redirect back to the client after a form POST (the consent's approve or deny, an error
    * answered to a form), for every `http` or `https` redirect URI. A browser applies the page's
    * `form-action` to every hop of the redirect chain a POST starts (Chrome does), so a 303 would
    * reach the client's endpoint and then block its own redirect to another origin, the user left
    * on the consent page; and no CSP source can name some origins (`http://[::1]:<port>/cb`). This
    * page goes on to `location` by itself, a fresh navigation `form-action` does not govern. It
    * names `clientHost`, the client ID's host, and says nothing of signing in.
    */
  def returnTo(location: String, clientHost: String): Response[IO] =
    refreshTo(location, "Return to the application", s"Returning you to $clientHost.")

  /** A 200 page that goes on to `location` with a meta refresh, and a Continue link for a browser
    * that does not follow it. `text` is escaped here.
    */
  private def refreshTo(location: String, title: String, text: String): Response[IO] =
    page(
      Status.Ok,
      title,
      s"""<p>${escape(text)}</p>
         |<p><a href="${escape(location)}">Continue</a></p>""".stripMargin,
      None,
      head = s"""<meta http-equiv="refresh" content="0; url=${escape(location)}">
                |""".stripMargin
    )

  private val StylesheetText: String =
    Using.resource(Source.fromResource("mcp-oauth/oauth.css")(using Codec.UTF8))(_.mkString)

  def stylesheet: Response[IO] =
    Response[IO](Status.Ok)
      .withEntity(StylesheetText)
      .withContentType(`Content-Type`(MediaType.text.css, Charset.`UTF-8`))
      .putHeaders(
        Header.Raw(CIString("Cache-Control"), "public, max-age=3600"),
        Header.Raw(CIString("X-Content-Type-Options"), "nosniff")
      )
