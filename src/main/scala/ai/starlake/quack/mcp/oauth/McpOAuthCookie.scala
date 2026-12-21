package ai.starlake.quack.mcp.oauth

import org.http4s.{ResponseCookie, SameSite}
import sttp.model.headers.{Cookie, CookieValueWithMeta}

import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest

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

  /** A cookie a Tapir handler built, as an http4s answer sets it, every attribute kept: how the
    * authorization routes set the OIDC state cookie exactly as `/api/auth/oidc/start` sets it.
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

  /** Whether the request's cookie holds `nonce`, compared in constant time. */
  def matches(cookie: Option[String], nonce: String): Boolean =
    cookie.exists(c =>
      c.nonEmpty && MessageDigest.isEqual(c.getBytes(UTF_8), nonce.getBytes(UTF_8))
    )
