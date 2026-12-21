package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.RestLimitsConfig
import ai.starlake.quack.edge.BoundedBody
import ai.starlake.quack.ondemand.state.OAuthGrantStore
import ai.starlake.quack.ondemand.state.OAuthGrantStore.{CodeRedemption, Redeemed, Revoked}
import cats.effect.IO
import com.typesafe.scalalogging.LazyLogging
import org.http4s.dsl.io.*
import org.http4s.{Header, HttpRoutes, MediaType, Request, Response, Status}
import org.typelevel.ci.CIString

import java.sql.SQLException
import scala.concurrent.duration.*

/** The token and revocation endpoints of OAuth on MCP (issue #496): `POST /oauth/token` (RFC 6749
  * 4.1.3 and 6, for public clients: `client_id` in the body, no client authentication) and
  * `POST /oauth/revoke` (RFC 7009). Mounted beside `/mcp`, outside the API guard, only while OAuth
  * is on, and anonymous: each reads its form under the limits of a core public route
  * (`restLimits.maxPublicBodyBytes` within `restLimits.bodyTimeoutSec`, no chunked framing), which
  * `ManagerServer`'s connection budget already counts, before [[OAuthForm.parse]] sees a byte.
  * Every answer is `Cache-Control: no-store`; an error is RFC 6749 5.2 JSON with a fixed
  * description ([[OAuthError]]), and one text answers every refused code or refresh token, so an
  * answer never says why.
  *
  * A deliberate departure from RFC 6749 5.2: the endpoints take no client authentication (discovery
  * says `none`) and ignore an `Authorization` header, so the `invalid_client` 401 carries no
  * `WWW-Authenticate`, even to a client that attempted to authenticate through that header, for
  * which the RFC requires one.
  *
  * A failure of the grant store (a lost control plane, a deadlock a user delete's cascade can cause
  * against a refresh) is answered 503 with no body, which RFC 7009 2.2.1 reads as "nothing was
  * revoked, retry", and logged by its class and SQL state only, as a driver's message can quote a
  * row.
  */
final class McpOAuthTokenRoutes(
    settings: McpOAuthSettings,
    store: OAuthGrantStore,
    limits: RestLimitsConfig,
    revocations: McpOAuthRevocations
) extends LazyLogging:

  def routes: HttpRoutes[IO] = HttpRoutes.of[IO] {
    case req @ POST -> Root / "oauth" / "token"  => withForm(req, "token")(token)
    case req @ POST -> Root / "oauth" / "revoke" => withForm(req, "revoke")(revoke)
  }

  private def withForm(req: Request[IO], endpoint: String)(
      serve: Map[String, String] => IO[Response[IO]]
  ): IO[Response[IO]] =
    if BoundedBody.asksChunked(req) then IO.pure(OAuthAnswers.error(OAuthError.Chunked))
    else if !req.contentType.exists(_.mediaType == MediaType.application.`x-www-form-urlencoded`)
    then IO.pure(OAuthAnswers.error(OAuthError.NotForm))
    else
      BoundedBody.read(req, limits.maxPublicBodyBytes, limits.bodyTimeoutSec.seconds).flatMap {
        case BoundedBody.Outcome.Read(bytes) =>
          OAuthForm.parse(bytes) match
            case Right(params) => serve(params).handleErrorWith(storeFailed(endpoint))
            case Left(refusal) => IO.pure(OAuthAnswers.error(refused(refusal)))
        case BoundedBody.Outcome.TooLarge => IO.pure(OAuthAnswers.error(OAuthError.TooLarge))
        case BoundedBody.Outcome.TimedOut => IO.pure(OAuthAnswers.error(OAuthError.TimedOut))
        case BoundedBody.Outcome.TooDeep  => IO.pure(OAuthAnswers.error(OAuthError.Malformed))
      }

  /** Each refusal of the form parser as the error it is answered with, named one by one so that a
    * new refusal does not compile unanswered. Too many parameters has no error of its own: no
    * request of these endpoints sends that many, so the body is not a form of theirs.
    */
  private def refused(r: OAuthForm.Refusal): OAuthError = r match
    case OAuthForm.Refusal.Duplicate => OAuthError.Repeated
    case OAuthForm.Refusal.Malformed => OAuthError.Malformed
    case OAuthForm.Refusal.TooMany   => OAuthError.Malformed

  /** The answer to a failure of the store: 503, no body, nothing of the failure in it. */
  private def storeFailed(endpoint: String)(e: Throwable): IO[Response[IO]] =
    val state = e match
      case s: SQLException => Option(s.getSQLState).fold("")(st => s" (SQL state $st)")
      case _               => ""
    IO(
      logger.error(
        s"mcp oauth: the $endpoint endpoint failed on the grant store: ${e.getClass.getName}$state"
      )
    ).as(StoreUnavailable)

  private val StoreUnavailable: Response[IO] =
    Response[IO](Status.ServiceUnavailable).putHeaders(
      Header.Raw(CIString("Cache-Control"), "no-store"),
      Header.Raw(CIString("Pragma"), "no-cache")
    )

  /** A client the token endpoint serves: a client ID URL, on the allow-list when there is one. */
  private def admitsClient(clientId: String): Boolean =
    ClientIdUrl.valid(clientId) &&
      (settings.allowedClients.isEmpty || settings.allowedClients.contains(clientId))

  private def token(p: Map[String, String]): IO[Response[IO]] =
    p.get("grant_type") match
      case None => IO.pure(OAuthAnswers.error(OAuthError.Missing("grant_type")))
      case Some("authorization_code") =>
        withParams(p, "code", "code_verifier", "redirect_uri", "client_id")(
          IO.blocking(
            store.redeemCode(
              CodeRedemption(
                p("code"),
                p("code_verifier"),
                p("redirect_uri"),
                p("client_id"),
                p.get("resource")
              )
            )
          ).flatMap(answer(_, "code"))
        )
      case Some("refresh_token") =>
        withParams(p, "refresh_token", "client_id")(
          IO.blocking(store.refresh(p("refresh_token"), p("client_id"), p.get("resource")))
            .flatMap(answer(_, "refresh"))
        )
      case Some(_) => IO.pure(OAuthAnswers.error(OAuthError.UnsupportedGrantType))

  /** `serve` once every named parameter is present and the client is admitted; else the error for
    * the first that fails. `names` are this endpoint's own literals, never a name the request sent:
    * [[OAuthError.Missing]] quotes the one it gets.
    */
  private def withParams(p: Map[String, String], names: String*)(
      serve: => IO[Response[IO]]
  ): IO[Response[IO]] =
    // Decision 5 (a code is spent by any presentation) holds for a presentation that reaches the
    // store: a request refused here spends nothing.
    names.find(n => !p.contains(n)) match
      case Some(missing) => IO.pure(OAuthAnswers.error(OAuthError.Missing(missing)))
      case None if !admitsClient(p("client_id")) =>
        IO.pure(OAuthAnswers.error(OAuthError.InvalidClient))
      case None => serve

  /** The token answer; a reuse (decision 6: a code's as a refresh token's) ends the grant's
    * statements and is audited, once its revocation has committed.
    */
  private def answer(r: Redeemed, kind: String): IO[Response[IO]] = r match
    case Redeemed.Issued(tokens, _) => IO.pure(OAuthAnswers.tokens(tokens))
    case Redeemed.Refused           => IO.pure(OAuthAnswers.error(OAuthError.InvalidGrant))
    case Redeemed.Reused(grant)     =>
      IO.blocking(revocations.reused(grant, kind)).as(OAuthAnswers.error(OAuthError.InvalidGrant))

  /** RFC 7009: a parsed request is answered 200 whatever it changed, unless the store fails, which
    * answers 503 (the class scaladoc): the client must then assume the token still holds.
    */
  private def revoke(p: Map[String, String]): IO[Response[IO]] =
    (p.get("token"), p.get("client_id")) match
      case (Some(token), Some(clientId)) =>
        IO.blocking(store.revoke(token, clientId))
          .flatMap {
            case Revoked.GrantRevoked(grant) =>
              IO.blocking(revocations.revoked(List(grant), by = "client", kill = true))
            case Revoked.AccessRevoked(_) | Revoked.Unchanged => IO.unit
          }
          .as(OAuthAnswers.revoked)
      case _ => IO.pure(OAuthAnswers.revoked)
