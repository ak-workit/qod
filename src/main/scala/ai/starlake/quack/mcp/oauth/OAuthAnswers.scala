package ai.starlake.quack.mcp.oauth

import cats.effect.IO
import io.circe.Json
import org.http4s.headers.{`Content-Type`, Connection}
import org.http4s.{Header, MediaType, Response, Status}
import org.typelevel.ci.CIString

/** An error of the token or revocation endpoint (RFC 6749 5.2): its status, its code and a fixed
  * description, which never quotes the request. `Missing` names a parameter from the endpoint's own
  * list, never one the request sent.
  */
enum OAuthError(val status: Status, val code: String, val description: String):
  case NotForm
      extends OAuthError(
        Status.BadRequest,
        "invalid_request",
        "the body must be application/x-www-form-urlencoded"
      )
  case Malformed
      extends OAuthError(Status.BadRequest, "invalid_request", "the body is not a well-formed form")
  case Repeated
      extends OAuthError(
        Status.BadRequest,
        "invalid_request",
        "a parameter is sent more than once"
      )
  case Missing(name: String)
      extends OAuthError(Status.BadRequest, "invalid_request", s"the request has no $name")
  case Chunked
      extends OAuthError(
        Status.LengthRequired,
        "invalid_request",
        "the body must come with a Content-Length, not chunked framing"
      )
  case TooLarge
      extends OAuthError(Status.PayloadTooLarge, "invalid_request", "the body is too large")
  case TimedOut
      extends OAuthError(
        Status.RequestTimeout,
        "invalid_request",
        "the body did not arrive in time"
      )
  case UnsupportedGrantType
      extends OAuthError(
        Status.BadRequest,
        "unsupported_grant_type",
        "grant_type must be authorization_code or refresh_token"
      )
  case InvalidClient
      extends OAuthError(Status.Unauthorized, "invalid_client", "this client is not accepted here")
  case InvalidGrant
      extends OAuthError(
        Status.BadRequest,
        "invalid_grant",
        "the authorization code or refresh token is invalid, expired or revoked"
      )

  /** Whether the body is left unread, so the connection must close after the answer. */
  def bodyUnread: Boolean = this match
    case NotForm | Chunked | TooLarge | TimedOut => true
    case _                                       => false

/** The answers of the token and revocation endpoints, every one `Cache-Control: no-store` and
  * `Pragma: no-cache` (RFC 6749 5.1).
  */
object OAuthAnswers:

  private def noStore(r: Response[IO]): Response[IO] =
    r.putHeaders(
      Header.Raw(CIString("Cache-Control"), "no-store"),
      Header.Raw(CIString("Pragma"), "no-cache")
    )

  private def json(status: Status, body: Json): Response[IO] =
    noStore(
      Response[IO](status)
        .withEntity(body.noSpaces)
        .withContentType(`Content-Type`(MediaType.application.json))
    )

  def error(e: OAuthError): Response[IO] =
    val r = json(
      e.status,
      Json.obj(
        "error"             -> Json.fromString(e.code),
        "error_description" -> Json.fromString(e.description)
      )
    )
    if e.bodyUnread then r.putHeaders(Connection.close) else r

  def tokens(t: IssuedTokens): Response[IO] =
    json(
      Status.Ok,
      Json.obj(
        "access_token"  -> Json.fromString(t.access),
        "token_type"    -> Json.fromString("Bearer"),
        "expires_in"    -> Json.fromLong(t.expiresInSec),
        "refresh_token" -> Json.fromString(t.refresh)
      )
    )

  /** The revocation endpoint's answer (RFC 7009 2.2): 200 with no body. */
  val revoked: Response[IO] = noStore(Response[IO](Status.Ok))
