package ai.starlake.quack.mcp

import ai.starlake.quack.{McpConfig, RestLimitsConfig}
import ai.starlake.quack.mcp.oauth.{McpOAuthAuthenticator, McpOAuthSettings}
import ai.starlake.quack.ondemand.auth.{PatPrincipal, SessionScope}
import ai.starlake.quack.ondemand.state.RbacUser
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import io.circe.Json
import io.circe.parser.parse
import org.http4s.{Header, Method, Request, Response, Status, Uri}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

import java.time.Instant

/** OAuth access tokens on `/mcp` (issue #496): admitted only while OAuth is on and only on the MCP
  * URL their grant names; under `RO` only read-only tools, never an admin tool.
  */
class McpOAuthAccessSpec extends AnyFlatSpec with Matchers:

  private val Settings = McpOAuthSettings("https://qod.example.com", Nil)
  private val Access   = "qod_oat_access"
  private val AcmeUrl  = "https://qod.example.com/mcp/t/acme"

  private def principal(ceiling: String) = PatPrincipal(
    user = RbacUser(id = "u-1", tenant = Some("acme"), username = "alice", kind = "user"),
    patId = "oag-" + "1" * 32,
    scope = SessionScope(superuser = false, manageableTenants = Set.empty),
    isAdmin = false,
    restriction =
      McpOAuthAuthenticator.restrictionOf(ceiling, Instant.parse("2030-01-01T00:00:00Z"))
  )

  private def credentials(
      ceiling: String,
      asked: collection.mutable.Buffer[String]
  ): McpCredentials = new McpCredentials {
    def pat(token: String): Option[PatPrincipal]                     = None
    def patUsed(patId: String): Boolean                              = true
    def oauth(token: String, resource: String): Option[PatPrincipal] =
      asked += resource
      Option.when(token == Access && resource == AcmeUrl)(principal(ceiling))
  }

  private def tool(name: String, adminOnly: Boolean) = McpToolDef(
    name = name,
    description = name,
    inputSchema = Json.obj("type" -> Json.fromString("object")),
    adminOnly = adminOnly,
    run = (_, _) => IO.pure(Right(Json.obj()))
  )

  private val Tools = List(
    tool("list_databases", adminOnly = false),
    tool("write_thing", adminOnly = false),
    tool("admin_thing", adminOnly = true)
  )

  private def send(
      path: String,
      body: String,
      ceiling: String = "RO",
      oauth: Option[McpOAuthSettings] = Some(Settings),
      asked: collection.mutable.Buffer[String] = collection.mutable.Buffer.empty,
      stub: Option[McpCredentials] = None
  ): Response[IO] =
    new McpRoutes(
      cfg = McpConfig(),
      credentials = stub.getOrElse(credentials(ceiling, asked)),
      tools = Tools,
      serverVersion = "test",
      limits = RestLimitsConfig(),
      textForTenant = identity,
      managedBucketMask = ai.starlake.quack.ondemand.storage.ManagedBucketMask.Noop,
      oauth = oauth
    ).routes.orNotFound
      .run(
        Request[IO](Method.POST, Uri.unsafeFromString(path))
          .withEntity(body)
          .putHeaders(Header.Raw(CIString("Authorization"), s"Bearer $Access"))
      )
      .unsafeRunSync()

  private val Ping      = """{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"""
  private val ToolsList = """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"""

  private def toolNames(r: Response[IO]): List[String] =
    parse(r.as[String].unsafeRunSync()).toOption.get.hcursor
      .downField("result")
      .downField("tools")
      .values
      .get
      .flatMap(_.hcursor.get[String]("name").toOption)
      .toList

  "an OAuth access token" should "be admitted on its grant's URL, asked with the absolute URL" in {
    val asked = collection.mutable.Buffer.empty[String]
    send("/mcp/t/acme", Ping, asked = asked).status shouldBe Status.Ok
    asked.toList shouldBe List(AcmeUrl)
  }

  it should "be refused with invalid_token on any other MCP URL" in
    List("/mcp", "/mcp/t/globex").foreach { path =>
      val r = send(path, Ping)
      withClue(path)(r.status shouldBe Status.Unauthorized)
      r.headers
        .get(CIString("WWW-Authenticate"))
        .map(_.head.value)
        .exists(
          _.startsWith("""Bearer error="invalid_token"""")
        ) shouldBe true
    }

  it should "be refused on a tenant URL its owner does not belong to, whatever the store said" in {
    // A grant naming another tenant's URL than its owner's: the stub admits it on any URL.
    val anyUrl = new McpCredentials {
      def pat(token: String): Option[PatPrincipal]                     = None
      def patUsed(patId: String): Boolean                              = true
      def oauth(token: String, resource: String): Option[PatPrincipal] =
        Option.when(token == Access)(principal("RW"))
    }
    send("/mcp/t/globex", Ping, stub = Some(anyUrl)).status shouldBe Status.Unauthorized
    send("/mcp/t/acme", Ping, stub = Some(anyUrl)).status shouldBe Status.Ok
  }

  it should "be refused, and never asked about, while OAuth is off" in {
    // Its `pat` would admit the access token, so a fall through to the PAT path would answer 200.
    val asked  = collection.mutable.Buffer.empty[String]
    val patToo = new McpCredentials {
      def pat(token: String): Option[PatPrincipal] =
        Option.when(token == Access)(principal("RW"))
      def patUsed(patId: String): Boolean                              = true
      def oauth(token: String, resource: String): Option[PatPrincipal] =
        asked += resource
        Option.when(token == Access)(principal("RW"))
    }
    send("/mcp/t/acme", Ping, oauth = None, stub = Some(patToo)).status shouldBe
      Status.Unauthorized
    send("/mcp", Ping, oauth = None, stub = Some(patToo)).status shouldBe Status.Unauthorized
    asked shouldBe empty
  }

  "tools/list" should "show the read-only user tools under RO and never an admin tool" in {
    toolNames(send("/mcp/t/acme", ToolsList, ceiling = "RO")) shouldBe List("list_databases")
    toolNames(send("/mcp/t/acme", ToolsList, ceiling = "RW")) shouldBe
      List("list_databases", "write_thing")
  }
