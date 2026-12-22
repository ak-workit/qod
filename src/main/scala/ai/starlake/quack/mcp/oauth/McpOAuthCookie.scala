package ai.starlake.quack.mcp.oauth

import org.http4s.{ResponseCookie, SameSite}
import sttp.model.headers.{Cookie, CookieValueWithMeta}

import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.util.Base64

/** The `qod_oauth` cookie (spec step 6): set by the authenticated step with a fresh nonce, required
  * by the consent page and its POST, which binds consent to the browser that signed in and doubles
  * as the CSRF check. `Path=/oauth`, `HttpOnly`, `SameSite=Lax`, 10 minutes, `Secure` unless the
  * issuer is a plain-HTTP loopback one ([[McpOAuthSettings.secureCookies]]). The OIDC callback sets
  * it through Tapir ([[tapir]]), the password page through http4s ([[http4s]]).
  */
object McpOAuthCookie:

  val Name      = "qod_oauth"
  val Path      = "/oauth"
  val MaxAgeSec = 600L

  def http4s(value: String, secure: Boolean): ResponseCookie =
    ResponseCookie(
      Name,
      value,
      maxAge = Some(MaxAgeSec),
      path = Some(Path),
      sameSite = Some(SameSite.Lax),
      secure = secure,
      httpOnly = true
    )

  def cleared(secure: Boolean): ResponseCookie = http4s("", secure).copy(maxAge = Some(0L))

  def tapir(value: String, secure: Boolean): CookieValueWithMeta =
    CookieValueWithMeta.unsafeApply(
      value,
      maxAge = Some(MaxAgeSec),
      path = Some(Path),
      domain = None,
      secure = secure,
      httpOnly = true,
      sameSite = Some(Cookie.SameSite.Lax),
      expires = None,
      otherDirectives = Map.empty
    )

  /** A cookie a Tapir handler built, as an http4s answer sets it: how the authorization routes set
    * the OIDC state cookie as `/api/auth/oidc/start` sets it. It carries the value, `Max-Age`,
    * `Domain`, `Path`, `SameSite`, `Secure` and `HttpOnly`, and neither `Expires` nor any other
    * directive, which no QoD cookie sets (`AuthHandlers.cookie` builds every one without them).
    */
  def fromTapir(name: String, c: CookieValueWithMeta): ResponseCookie =
    ResponseCookie(
      name,
      c.value,
      maxAge = c.maxAge,
      domain = c.domain,
      path = c.path,
      sameSite = c.sameSite.map {
        case Cookie.SameSite.Lax    => SameSite.Lax
        case Cookie.SameSite.Strict => SameSite.Strict
        case Cookie.SameSite.None   => SameSite.None
      },
      secure = c.secure,
      httpOnly = c.httpOnly
    )

  /** The digest of a cookie nonce, what a signed-in blob carries in its place
    * ([[SignedIn.cookieDigest]]): the base64url (no padding) SHA-256 of its UTF-8 bytes.
    */
  def digestOf(nonce: String): String =
    Base64.getUrlEncoder
      .withoutPadding()
      .encodeToString(
        MessageDigest.getInstance("SHA-256").digest(nonce.getBytes(UTF_8))
      )

  /** Whether the request's cookie holds the nonce whose digest is `digest`: a non-empty cookie
    * whose [[digestOf]] equals it, compared in constant time. The digest itself never matches, so
    * reading a signed-in blob gives nothing to send as the cookie.
    */
  def matches(cookie: Option[String], digest: String): Boolean =
    cookie.exists(c =>
      c.nonEmpty && MessageDigest.isEqual(digestOf(c).getBytes(UTF_8), digest.getBytes(UTF_8))
    )
