package ai.starlake.quack.mcp.oauth

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import io.circe.Json
import io.circe.parser.parse
import org.http4s.{HttpRoutes, MediaType, Method, Request, Response, Status, Uri}
import org.http4s.dsl.io.*
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class McpOAuthDiscoverySpec extends AnyFlatSpec with Matchers:

  private val S = McpOAuthSettings("https://qod.example.com", Nil)

  private def run(routes: HttpRoutes[IO], method: Method, path: String): Response[IO] =
    routes.orNotFound.run(Request[IO](method, Uri.unsafeFromString(path))).unsafeRunSync()

  private def get(path: String): Response[IO] =
    run(McpOAuthDiscovery.routes(S), Method.GET, path)

  private def json(r: Response[IO]): Json =
    parse(r.as[String].unsafeRunSync()).toOption.get

  private def str(s: String): Json   = Json.fromString(s)
  private def strs(s: String*): Json = Json.arr(s.map(Json.fromString)*)

  "the authorization server document" should "advertise the endpoints, S256, iss and metadata documents" in {
    val r = get("/.well-known/oauth-authorization-server")
    r.status shouldBe Status.Ok
    r.contentType.map(_.mediaType) shouldBe Some(MediaType.application.json)
    json(r) shouldBe Json.obj(
      "issuer"                                -> str("https://qod.example.com"),
      "authorization_endpoint"                -> str("https://qod.example.com/oauth/authorize"),
      "token_endpoint"                        -> str("https://qod.example.com/oauth/token"),
      "revocation_endpoint"                   -> str("https://qod.example.com/oauth/revoke"),
      "response_types_supported"              -> strs("code"),
      "grant_types_supported"                 -> strs("authorization_code", "refresh_token"),
      "code_challenge_methods_supported"      -> strs("S256"),
      "token_endpoint_auth_methods_supported" -> strs("none"),
      "revocation_endpoint_auth_methods_supported"     -> strs("none"),
      "client_id_metadata_document_supported"          -> Json.True,
      "authorization_response_iss_parameter_supported" -> Json.True,
      "scopes_supported"                               -> Json.arr()
    )
  }

  "the protected resource documents" should "name each MCP URL exactly, and the one issuer" in {
    def expected(resource: String) = Json.obj(
      "resource"                 -> str(resource),
      "authorization_servers"    -> strs("https://qod.example.com"),
      "bearer_methods_supported" -> strs("header")
    )
    json(get("/.well-known/oauth-protected-resource/mcp")) shouldBe
      expected("https://qod.example.com/mcp")
    json(get("/.well-known/oauth-protected-resource/mcp/t/acme")) shouldBe
      expected("https://qod.example.com/mcp/t/acme")
  }

  it should "answer any tenant id with no lookup, and 404 what is no MCP URL" in {
    get("/.well-known/oauth-protected-resource/mcp/t/nosuchtenant").status shouldBe Status.Ok
    get("/.well-known/oauth-protected-resource/mcp/t/Acme").status shouldBe Status.NotFound
    get("/.well-known/oauth-protected-resource/mcp/t/%61cme").status shouldBe Status.NotFound
    get("/.well-known/oauth-protected-resource/mcp/t/").status shouldBe Status.NotFound
    get("/.well-known/oauth-protected-resource").status shouldBe Status.NotFound
    get("/.well-known/oauth-protected-resource/api").status shouldBe Status.NotFound
  }

  "challenge" should "point at the URL's own document, with invalid_token once a bearer was sent" in {
    McpOAuthDiscovery.challenge(S, McpResource.Bare, tokenPresented = false) shouldBe
      """Bearer resource_metadata="https://qod.example.com/.well-known/oauth-protected-resource/mcp""""
    McpOAuthDiscovery.challenge(S, McpResource.Tenant("acme"), tokenPresented = true) shouldBe
      """Bearer error="invalid_token", resource_metadata="https://qod.example.com/.well-known/oauth-protected-resource/mcp/t/acme""""
  }

  "mount" should "add the documents and the token routes beside MCP only while OAuth is on" in {
    val mcp    = HttpRoutes.of[IO] { case POST -> Root / "mcp" => Ok("mcp") }
    val tokens = HttpRoutes.of[IO] { case POST -> Root / "oauth" / "token" => Ok("token") }
    val doc    = "/.well-known/oauth-authorization-server"
    run(McpOAuthDiscovery.mount(mcp, None, tokens), Method.GET, doc).status shouldBe Status.NotFound
    run(McpOAuthDiscovery.mount(mcp, Some(S), tokens), Method.GET, doc).status shouldBe Status.Ok
    run(
      McpOAuthDiscovery.mount(mcp, Some(S), tokens),
      Method.POST,
      "/mcp"
    ).status shouldBe Status.Ok
    run(McpOAuthDiscovery.mount(mcp, None, tokens), Method.POST, "/mcp").status shouldBe Status.Ok
    run(McpOAuthDiscovery.mount(mcp, Some(S), tokens), Method.POST, "/oauth/token").status shouldBe
      Status.Ok
    run(McpOAuthDiscovery.mount(mcp, None, tokens), Method.POST, "/oauth/token").status shouldBe
      Status.NotFound
  }
