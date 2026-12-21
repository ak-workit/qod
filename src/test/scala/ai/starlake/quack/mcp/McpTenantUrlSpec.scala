package ai.starlake.quack.mcp

import ai.starlake.quack.{McpConfig, RestLimitsConfig}
import ai.starlake.quack.mcp.oauth.McpOAuthSettings
import ai.starlake.quack.ondemand.auth.{PatPrincipal, SessionScope, TokenRestriction}
import ai.starlake.quack.ondemand.state.RbacUser
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.http4s.{Header, Method, Request, Response, Status, Uri}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

/** The per-tenant MCP URL (issue #496): a PAT of that tenant only, and the challenge on the 401. */
class McpTenantUrlSpec extends AnyFlatSpec with Matchers:

  private val AcmePat   = "qod_pat_acme"
  private val GlobexPat = "qod_pat_globex"

  private def tenantUser(tenant: String): PatPrincipal =
    PatPrincipal(
      user = RbacUser(id = s"u-$tenant", tenant = Some(tenant), username = "alice", kind = "user"),
      patId = s"pat-$tenant",
      scope = SessionScope(superuser = false, manageableTenants = Set.empty),
      isAdmin = false,
      restriction = TokenRestriction.Unrestricted
    )

  private val resolvePat: String => Option[PatPrincipal] =
    case AcmePat               => Some(tenantUser("acme"))
    case GlobexPat             => Some(tenantUser("globex"))
    case McpSuperuserPat.Token => Some(McpSuperuserPat.Principal)
    case _                     => None

  private val Settings = McpOAuthSettings("https://qod.example.com", Nil)

  private def routes(
      oauth: Option[McpOAuthSettings],
      credentials: McpCredentials,
      tools: List[McpToolDef]
  ) =
    new McpRoutes(
      cfg = McpConfig(),
      credentials = credentials,
      tools = tools,
      serverVersion = "test",
      limits = RestLimitsConfig(),
      textForTenant = identity,
      managedBucketMask = ai.starlake.quack.ondemand.storage.ManagedBucketMask.Noop,
      oauth = oauth
    ).routes.orNotFound

  private val Ping = """{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"""

  private def send(
      path: String,
      bearer: Option[String],
      oauth: Option[McpOAuthSettings] = None,
      method: Method = Method.POST,
      credentials: McpCredentials = McpCredentials.pats(resolvePat),
      tools: List[McpToolDef] = Nil,
      message: String = Ping
  ): Response[IO] =
    val base = Request[IO](method, Uri.unsafeFromString(path)).withEntity(message)
    val req  =
      bearer.fold(base)(t => base.putHeaders(Header.Raw(CIString("Authorization"), s"Bearer $t")))
    routes(oauth, credentials, tools).run(req).unsafeRunSync()

  private def challenge(r: Response[IO]): Option[String] =
    r.headers.get(CIString("WWW-Authenticate")).map(_.head.value)

  private def body(r: Response[IO]): String = r.as[String].unsafeRunSync()

  "POST /mcp/t/<tenant>" should "admit a PAT whose owner belongs to the tenant" in {
    send("/mcp/t/acme", Some(AcmePat)).status shouldBe Status.Ok
  }

  it should "refuse another tenant's PAT exactly as it refuses an unknown one" in {
    val other   = send("/mcp/t/acme", Some(GlobexPat))
    val unknown = send("/mcp/t/acme", Some("qod_pat_nope"))
    other.status shouldBe Status.Unauthorized
    unknown.status shouldBe Status.Unauthorized
    body(other) shouldBe body(unknown)
  }

  it should "refuse a superuser's PAT, which keeps bare /mcp" in {
    send("/mcp/t/acme", Some(McpSuperuserPat.Token)).status shouldBe Status.Unauthorized
    send("/mcp", Some(McpSuperuserPat.Token)).status shouldBe Status.Ok
  }

  it should "answer 404 for a segment that is no lowercase tenant id" in
    List("Acme", "ac.me", "-acme", "a" * 129).foreach { seg =>
      withClue(s"$seg: ")(send(s"/mcp/t/$seg", Some(AcmePat)).status shouldBe Status.NotFound)
    }

  it should "answer 404 for a percent-encoded segment, which is no spelling of a tenant URL" in {
    send("/mcp/t/%61cme", Some(AcmePat)).status shouldBe Status.NotFound
    send("/mcp/t/%61cme", None, method = Method.GET).status shouldBe Status.NotFound
  }

  it should "answer 404 for a path ending in a slash, whose last segment is no tenant id" in
    List("/mcp/t/", "/mcp/t//").foreach { path =>
      withClue(s"$path: ") {
        send(path, Some(AcmePat)).status shouldBe Status.NotFound
        send(path, None, method = Method.GET).status shouldBe Status.NotFound
      }
    }

  "a PAT" should "be recorded used only once the URL admits it" in {
    val used      = collection.mutable.Buffer.empty[String]
    val recording = new McpCredentials {
      def pat(token: String): Option[PatPrincipal]                     = resolvePat(token)
      def patUsed(patId: String): Boolean                              = { used += patId; true }
      def oauth(token: String, resource: String): Option[PatPrincipal] = None
    }
    send("/mcp/t/acme", Some(GlobexPat), credentials = recording).status shouldBe
      Status.Unauthorized
    used shouldBe empty
    send("/mcp/t/acme", Some(AcmePat), credentials = recording).status shouldBe Status.Ok
    used.toList shouldBe List("pat-acme")
  }

  it should "be refused like an unknown token, and run no tool, when its use is not recorded" in {
    // The token was live when read, then revoked or expired before its use was recorded (or while
    // the stamp waited on the revocation's row lock): `patUsed` answers false.
    val runs  = new java.util.concurrent.atomic.AtomicInteger(0)
    val probe = McpToolDef(
      name = "probe",
      description = "counts its runs",
      inputSchema = io.circe.Json.obj("type" -> io.circe.Json.fromString("object")),
      adminOnly = false,
      run = (_, _) => IO { runs.incrementAndGet(); Right(io.circe.Json.obj()) }
    )
    val call =
      """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"probe","arguments":{}}}"""
    def stamping(answer: Boolean) = new McpCredentials {
      def pat(token: String): Option[PatPrincipal]                     = resolvePat(token)
      def patUsed(patId: String): Boolean                              = answer
      def oauth(token: String, resource: String): Option[PatPrincipal] = None
    }
    List(None, Some(Settings)).foreach { oauth =>
      List("/mcp", "/mcp/t/acme").foreach { path =>
        withClue(s"$path, OAuth ${oauth.isDefined}: ") {
          val stale = send(
            path,
            Some(AcmePat),
            oauth,
            credentials = stamping(false),
            tools = List(probe),
            message = call
          )
          val unknown = send(
            path,
            Some("qod_pat_nope"),
            oauth,
            credentials = stamping(false),
            tools = List(probe),
            message = call
          )
          stale.status shouldBe Status.Unauthorized
          stale.status shouldBe unknown.status
          stale.headers.headers.map(h => (h.name, h.value)).toSet shouldBe
            unknown.headers.headers.map(h => (h.name, h.value)).toSet
          body(stale) shouldBe body(unknown)
          runs.get shouldBe 0
        }
      }
    }
    send(
      "/mcp/t/acme",
      Some(AcmePat),
      credentials = stamping(true),
      tools = List(probe),
      message = call
    ).status shouldBe Status.Ok
    runs.get shouldBe 1
  }

  "GET /mcp/t/<tenant>" should "be 405 like GET /mcp, and 404 for no tenant id" in {
    send("/mcp/t/acme", None, method = Method.GET).status shouldBe Status.MethodNotAllowed
    send("/mcp/t/Acme", None, method = Method.GET).status shouldBe Status.NotFound
  }

  "bare POST /mcp" should "still admit every tenant's PAT" in {
    send("/mcp", Some(AcmePat)).status shouldBe Status.Ok
    send("/mcp", Some(GlobexPat)).status shouldBe Status.Ok
  }

  "the 401" should "carry no challenge while OAuth is off" in {
    challenge(send("/mcp", None)) shouldBe None
    challenge(send("/mcp/t/acme", Some("qod_pat_nope"))) shouldBe None
  }

  it should "point at the URL's own protected resource document while OAuth is on" in {
    challenge(send("/mcp", None, Some(Settings))) shouldBe Some(
      """Bearer resource_metadata="https://qod.example.com/.well-known/oauth-protected-resource/mcp""""
    )
    challenge(send("/mcp/t/acme", None, Some(Settings))) shouldBe Some(
      """Bearer resource_metadata="https://qod.example.com/.well-known/oauth-protected-resource/mcp/t/acme""""
    )
  }

  it should "say invalid_token once a bearer was sent" in {
    challenge(send("/mcp/t/acme", Some(GlobexPat), Some(Settings))) shouldBe Some(
      """Bearer error="invalid_token", resource_metadata="https://qod.example.com/.well-known/oauth-protected-resource/mcp/t/acme""""
    )
  }

  it should "leave an admitted request without a challenge" in {
    challenge(send("/mcp/t/acme", Some(AcmePat), Some(Settings))) shouldBe None
  }
