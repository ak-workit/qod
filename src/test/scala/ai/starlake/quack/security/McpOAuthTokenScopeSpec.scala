package ai.starlake.quack.security

import ai.starlake.quack.mcp.oauth.{McpOAuthAuthenticator, McpOAuthSettings}
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.auth.PatAuthenticator
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  OAuthGrantStore,
  PatStore,
  PostgresControlPlaneStore,
  UserGrant,
  UserStore
}
import io.circe.parser.parse
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.URI
import java.net.http.{HttpRequest, HttpResponse}
import java.nio.charset.StandardCharsets.UTF_8
import scala.util.Try

/** An OAuth access token through the whole manager server (issue #496): good on its MCP URL,
  * refused by the API guard on every endpoint (Q13), and the token endpoint served at the root only
  * while OAuth is on.
  */
class McpOAuthTokenScopeSpec
    extends AnyFlatSpec
    with Matchers
    with SecurityHttpHelpers
    with BeforeAndAfterAll:

  TestPostgres.dropStrayTestDatabases("qodoauthscope")

  private val dbName = s"qodoauthscope_test_${System.nanoTime()}"

  private var users: UserStore                 = null
  private var pats: PatStore                   = null
  private var oauth: OAuthGrantStore           = null
  private var patAuth: PatAuthenticator        = null
  private var oauthAuth: McpOAuthAuthenticator = null

  private val Settings  = McpOAuthSettings("https://qod.example.com", Nil)
  private val Resource  = s"https://qod.example.com/mcp/t/${SecurityFixtures.TenantId}"
  private val Client    = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  private val Redirect  = "https://claude.ai/api/mcp/auth_callback"
  private val Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  private val Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

  override def beforeAll(): Unit =
    if TestPostgres.reachable then
      TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val cp = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        cp.upsertTenant(
          Tenant(id = SecurityFixtures.TenantId, displayName = SecurityFixtures.TenantName)
        )
      finally cp.close()
      users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      users.upsertUser(Some(SecurityFixtures.TenantId), "alice", "pw", "user")
      pats = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      oauth = new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      patAuth = new PatAuthenticator(
        pats,
        users.userById,
        u => List(UserGrant(u.tenant, u.kind)),
        tenantDisabled = _ => false
      )
      oauthAuth = new McpOAuthAuthenticator(
        oauth.admitAccess,
        oauth.peekAccess,
        users.userById,
        tenantDisabled = _ => false
      )

  override def afterAll(): Unit =
    if oauth != null then oauth.close()
    if pats != null then pats.close()
    if users != null then users.close()
    Try(TestPostgres.dropDatabase(dbName))
    ()

  /** A live access token of alice's, granted for the fixture tenant's MCP URL at `RO`. */
  private def accessToken(): String =
    val uid = users.userIdOf(Some(SecurityFixtures.TenantId), "alice").get
    val g   = oauth.createGrant(
      OAuthGrantStore.NewGrant(
        uid,
        SecurityFixtures.TenantId,
        Client,
        "claude.ai",
        Some("Claude"),
        Redirect,
        Resource,
        "RO"
      )
    )
    val code = oauth.issueCode(g.id, Challenge, Redirect, Client, Resource)
    oauth.redeemCode(
      OAuthGrantStore.CodeRedemption(code, Verifier, Some(Redirect), Client, Some(Resource))
    ) match
      case OAuthGrantStore.Redeemed.Issued(t, _) => t.access
      case other                                 => fail(s"no token: $other")

  private def withServer(oauthOn: Boolean)(body: ManagerServerHarness.Harness => Unit): Unit =
    TestPostgres.ensureReachable()
    val fix = SecurityFixtures.freshStore()
    val h   = ManagerServerHarness.boot(
      fix.store,
      patStore = Some(pats),
      patUserOf =
        Some((tenant, username) => users.userIdOf(tenant, username).flatMap(users.userById)),
      patAuth = Some(patAuth),
      mcpEnabled = true,
      mcpOAuth = Option.when(oauthOn)(Settings),
      mcpOAuthStore = Option.when(oauthOn)(oauth),
      mcpOAuthAuth = Option.when(oauthOn)(oauthAuth)
    )
    try body(h)
    finally h.shutdown()

  private def send(h: ManagerServerHarness.Harness, req: HttpRequest.Builder) =
    h.httpClient.send(req.build(), HttpResponse.BodyHandlers.ofString())

  private def mcp(h: ManagerServerHarness.Harness, path: String, token: String, body: String) =
    send(
      h,
      HttpRequest
        .newBuilder(URI.create(s"${h.baseUrl}$path"))
        .header("Authorization", s"Bearer $token")
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(body))
    )

  "an OAuth access token" should "be refused by the API guard on every endpoint" in
    withServer(oauthOn = true) { h =>
      import SuperuserPatCompletenessSpec.{allEndpoints, concretePath, guardRefused, methodOf}
      val access  = accessToken()
      val guarded = allEndpoints.filter((_, ep) =>
        guardRefused(SuperuserPatCompletenessSpec.call(h, ep, None, RequestTimeout))
      )
      guarded.size should be > 100
      val admitted = guarded.flatMap { (name, ep) =>
        val r = SuperuserPatCompletenessSpec.call(h, ep, Some(access), RequestTimeout)
        Option.when(!guardRefused(r))(
          s"$name [${methodOf(ep)} ${concretePath(ep)}] -> ${r.statusCode()}"
        )
      }
      withClue(s"endpoints admitting an OAuth access token:\n${admitted.mkString("\n")}\n") {
        admitted shouldBe empty
      }
    }

  it should "be refused beside a live session cookie, as the guard reads the header first" in
    withServer(oauthOn = true) { h =>
      val access                         = accessToken()
      val session                        = h.superuserSession()
      def whoami(apiKey: Option[String]) =
        val b = HttpRequest
          .newBuilder(URI.create(s"${h.baseUrl}/api/auth/whoami"))
          .header("Cookie", s"qod_session=$session")
          .GET()
        send(h, apiKey.fold(b)(k => b.header("X-API-Key", k)))
      whoami(None).statusCode() shouldBe 200
      val refused = whoami(Some(access))
      withClue(s"${refused.statusCode()} ${refused.body()}") {
        SuperuserPatCompletenessSpec.guardRefused(refused) shouldBe true
      }
    }

  "MCP" should "serve the owner's user tools on the token's URL, and no admin tool" in
    withServer(oauthOn = true) { h =>
      val access = accessToken()
      val path   = s"/mcp/t/${SecurityFixtures.TenantId}"
      val listed =
        mcp(h, path, access, """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}""")
      listed.statusCode() shouldBe 200
      val names = parse(listed.body()).toOption.get.hcursor
        .downField("result")
        .downField("tools")
        .values
        .get
        .flatMap(_.hcursor.get[String]("name").toOption)
        .toList
      names should contain("my_usage")
      names should not contain "create_pat"
      names should not contain "list_pats"
      val usage = mcp(
        h,
        path,
        access,
        """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"my_usage","arguments":{}}}"""
      )
      withClue(usage.body()) {
        parse(usage.body()).toOption.get.hcursor
          .downField("result")
          .get[Boolean]("isError") shouldBe
          Right(false)
      }
      mcp(h, "/mcp/t/globex", access, """{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}""")
        .statusCode() shouldBe 401
    }

  "POST /oauth/token" should "be served at the root while OAuth is on, and not while it is off" in {
    def tokenCall(h: ManagerServerHarness.Harness) = send(
      h,
      HttpRequest
        .newBuilder(URI.create(s"${h.baseUrl}/oauth/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString("grant_type=password"))
    )
    withServer(oauthOn = true) { h =>
      val r = tokenCall(h)
      r.statusCode() shouldBe 400
      r.body() should include("unsupported_grant_type")
      r.headers().firstValue("Cache-Control").orElse("") shouldBe "no-store"
    }
    withServer(oauthOn = false)(h => tokenCall(h).statusCode() shouldBe 404)
  }

  /** The status line and headers, and the body, the server sends back for `body` posted to
    * `/oauth/token` under a declared `Content-Length` of `length`, the client then hanging up its
    * sending side (it can still read the answer).
    */
  private def postHangingUp(
      h: ManagerServerHarness.Harness,
      body: String,
      length: Int
  ): (String, String) =
    val uri  = URI.create(h.baseUrl)
    val sock = new java.net.Socket(uri.getHost, uri.getPort)
    try
      sock.setSoTimeout(15000)
      sock.getOutputStream.write(
        ("POST /oauth/token HTTP/1.1\r\nHost: l\r\n" +
          "Content-Type: application/x-www-form-urlencoded\r\n" +
          s"Content-Length: $length\r\n\r\n$body").getBytes(UTF_8)
      )
      sock.getOutputStream.flush()
      sock.shutdownOutput()
      val received = new java.io.ByteArrayOutputStream()
      val buffer   = new Array[Byte](4096)
      val in       = sock.getInputStream
      try
        Iterator
          .continually(in.read(buffer))
          .takeWhile(_ >= 0)
          .foreach(received.write(buffer, 0, _))
      catch case _: java.net.SocketException if received.size > 0 => ()
      val reply = new String(received.toByteArray, UTF_8)
      val at    = reply.indexOf("\r\n\r\n")
      if at < 0 then (reply, "") else (reply.take(at), reply.drop(at + 4))
    finally sock.close()

  /** The status code of a status line and headers `head`, or -1 when it reads as none. */
  private def statusOf(head: String): Int =
    head.split(' ').lift(1).flatMap(_.toIntOption).getOrElse(-1)

  // An error that escapes the route itself (the form's read failing other than by its deadline:
  // the client hangs up mid-body) is answered as an error with an empty body (today the
  // listener's error handler's bare 500): nothing of the exception reaches the client. The same
  // hang-up after a whole body is answered by the route.
  it should "answer an error escaping the route with no text of it" in
    withServer(oauthOn = true) { h =>
      val form            = "grant_type=password"
      val (head, content) = postHangingUp(h, form, length = 100)
      withClue(head + content) {
        statusOf(head) should (be >= 400 and be < 600)
        content shouldBe empty
      }
      val (whole, answer) = postHangingUp(h, form, length = form.length)
      withClue(whole + answer) {
        whole should startWith("HTTP/1.1 400")
        answer should include("unsupported_grant_type")
      }
    }
