package ai.starlake.quack.mcp.oauth

import cats.effect.IO
import cats.implicits.*
import io.circe.Json
import org.http4s.{HttpRoutes, MediaType, Response, Status}
import org.http4s.dsl.io.*
import org.http4s.headers.`Content-Type`

/** The discovery documents of OAuth sign-in on MCP (issue #496), served at the root beside `/mcp`
  * and outside `/api`: the authorization server's metadata (RFC 8414, at the root since the issuer
  * has no path) and one protected resource document per MCP URL (RFC 9728, path inserted after the
  * well-known prefix). A tenant's document is answered for any tenant id with no lookup, so it
  * tells nobody whether a tenant exists. No scopes: the access level is chosen at consent.
  */
object McpOAuthDiscovery:

  val ProtectedResourcePrefix: String = "/.well-known/oauth-protected-resource"

  def authorizationServer(s: McpOAuthSettings): Json =
    def strs(v: String*) = Json.arr(v.map(Json.fromString)*)
    Json.obj(
      "issuer"                                -> Json.fromString(s.issuer),
      "authorization_endpoint"                -> Json.fromString(s"${s.issuer}/oauth/authorize"),
      "token_endpoint"                        -> Json.fromString(s"${s.issuer}/oauth/token"),
      "revocation_endpoint"                   -> Json.fromString(s"${s.issuer}/oauth/revoke"),
      "response_types_supported"              -> strs("code"),
      "grant_types_supported"                 -> strs("authorization_code", "refresh_token"),
      "code_challenge_methods_supported"      -> strs("S256"),
      "token_endpoint_auth_methods_supported" -> strs("none"),
      "revocation_endpoint_auth_methods_supported"     -> strs("none"),
      "client_id_metadata_document_supported"          -> Json.True,
      "authorization_response_iss_parameter_supported" -> Json.True,
      "scopes_supported"                               -> Json.arr()
    )

  def protectedResource(s: McpOAuthSettings, r: McpResource): Json =
    Json.obj(
      "resource"                 -> Json.fromString(s.resourceOf(r)),
      "authorization_servers"    -> Json.arr(Json.fromString(s.issuer)),
      "bearer_methods_supported" -> Json.arr(Json.fromString("header"))
    )

  /** The `WWW-Authenticate` value of MCP's 401 on `r` (RFC 9728 section 5.1). `error` is said only
    * when a bearer was sent (RFC 6750 section 3.1). The issuer and the path hold no `"`: the issuer
    * is a parsed URI and the path is [[McpResource]]'s.
    */
  def challenge(s: McpOAuthSettings, r: McpResource, tokenPresented: Boolean): String =
    val metadata = s"""resource_metadata="${s.issuer}$ProtectedResourcePrefix${r.path}""""
    if tokenPresented then s"""Bearer error="invalid_token", $metadata"""
    else s"Bearer $metadata"

  def routes(s: McpOAuthSettings): HttpRoutes[IO] = HttpRoutes.of[IO] {
    case GET -> Root / ".well-known" / "oauth-authorization-server" =>
      json(authorizationServer(s))
    case GET -> Root / ".well-known" / "oauth-protected-resource" / "mcp" =>
      json(protectedResource(s, McpResource.Bare))
    case req @ GET -> Root / ".well-known" / "oauth-protected-resource" / "mcp" / "t" / _ =>
      McpResource
        .tenantIn(req.uri.path)
        .fold(IO.pure(Response[IO](Status.NotFound)))(r => json(protectedResource(s, r)))
  }

  /** `mcp` with the discovery documents and `tokens` beside it while OAuth is on, `mcp` alone
    * otherwise. `tokens` is every `/oauth` route: the token and revocation endpoints and the
    * authorization flow (`/oauth/authorize`, its pages and the stylesheet), all outside the API
    * guard.
    */
  def mount(
      mcp: HttpRoutes[IO],
      oauth: Option[McpOAuthSettings],
      tokens: HttpRoutes[IO]
  ): HttpRoutes[IO] =
    oauth.fold(mcp)(s => mcp <+> routes(s) <+> tokens)

  private def json(body: Json): IO[Response[IO]] =
    IO.pure(
      Response[IO](Status.Ok)
        .withEntity(body.noSpaces)
        .withContentType(`Content-Type`(MediaType.application.json))
    )
