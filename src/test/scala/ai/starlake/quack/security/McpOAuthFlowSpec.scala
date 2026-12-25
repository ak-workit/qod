package ai.starlake.quack.security

import ai.starlake.quack.ManagementOidcConfig
import ai.starlake.quack.edge.auth.{
  AuthFailure,
  AuthScope,
  AuthenticatedProfile,
  AuthenticationService,
  DatabaseAuthenticator,
  OidcBearerAuthenticator,
  OidcDiscovery,
  OidcEndpointResolver,
  OidcEndpoints,
  OidcSsoService,
  OidcStateCodec
}
import ai.starlake.quack.mcp.oauth.{ClientMetadata, McpOAuthAuthenticator, McpOAuthSettings}
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.PoolSupervisor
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
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import ai.starlake.quack.secrets.SecretRefResolver
import io.circe.parser.parse
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.{URI, URLDecoder, URLEncoder}
import java.net.http.{HttpRequest, HttpResponse}
import java.nio.charset.StandardCharsets.UTF_8
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** OAuth sign-in on MCP from the first request to the last token (issue #496), through the manager
  * server: an OIDC tenant's sign-in through the console's own callback on `/mcp/t/<id>`, and a `db`
  * tenant's through the tenant and password pages on the bare `/mcp`. The browser's cookies are
  * carried by hand, as the JDK client follows no redirect. The SSO flow names its redirect URI at
  * the authorization and the token request; the password flows name none at either (OAuth 2.1 4.1.1
  * and 10.2: the client's document lists one, and the code arrives there).
  */
class McpOAuthFlowSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll:

  TestPostgres.dropStrayTestDatabases("qodoauthflow")

  private val dbName = s"qodoauthflow_test_${System.nanoTime()}"

  private val Issuer    = "https://qod.example.com"
  private val Settings  = McpOAuthSettings(Issuer, Nil)
  private val Client    = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  private val Redirect  = "https://claude.ai/api/mcp/auth_callback"
  private val Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  private val Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  private val Sso       = "sso"

  private val SsoTenant = Tenant(
    id = Sso,
    displayName = Sso,
    authProvider = "keycloak",
    authConfig = Map(
      "issuerUrl"       -> "https://idp.example.com",
      "clientId"        -> "sso-app",
      "clientSecretRef" -> "env:SSO"
    )
  )

  private var users: UserStore                 = null
  private var pats: PatStore                   = null
  private var oauth: OAuthGrantStore           = null
  private var patAuth: PatAuthenticator        = null
  private var oauthAuth: McpOAuthAuthenticator = null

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
        cp.upsertTenant(SsoTenant)
      finally cp.close()
      users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      users.upsertUser(Some(SecurityFixtures.TenantId), "alice", "pw", "user")
      users.upsertUser(Some(Sso), "carol", "pw-carol", "user")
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

  /** The sso tenant's identity provider: discovery, a token endpoint answering one id_token, and a
    * validator answering the identity staged for the next sign-in.
    */
  private final class StubIdp:
    @volatile var staged: Option[AuthenticatedProfile] = None

    val discovery: OidcDiscovery = new OidcDiscovery(httpGet = {
      case "https://idp.example.com/.well-known/openid-configuration" =>
        Right(
          """{"issuer":"https://idp.example.com",""" +
            """"authorization_endpoint":"https://idp.example.com/authorize",""" +
            """"token_endpoint":"https://idp.example.com/token",""" +
            """"jwks_uri":"https://idp.example.com/jwks"}"""
        )
      case other => Left(s"no stub issuer serves $other")
    })

    def exchange(tokenUrl: String, form: String): Either[String, String] =
      Right("""{"id_token":"stub-id-token"}""")

    def validator(ep: OidcEndpoints): OidcBearerAuthenticator =
      new OidcBearerAuthenticator(ep.provider, ep.jwksUrl, ep.issuer, ep.clientId, "role"):
        override def authenticate(token: String): Either[String, AuthenticatedProfile] =
          staged.toRight("no sign-in staged")

  private def ssoService(sup: PoolSupervisor, idp: StubIdp): OidcSsoService =
    new OidcSsoService(
      resolver = new OidcEndpointResolver(
        loadTenant = id => sup.getTenantById(id),
        secrets = SecretRefResolver.fromEnv(Map("SSO" -> "resolved-secret").get),
        discovery = idp.discovery,
        tenantDiscovery = idp.discovery
      ),
      mgmt = ManagementOidcConfig(),
      codec = new OidcStateCodec("mcp-oauth-flow-state-secret", 600_000L),
      roleClaim = "role",
      publicBaseUrlOf = () => "http://127.0.0.1",
      httpExchange = idp.exchange,
      tenantHttpExchange = idp.exchange,
      buildValidator = idp.validator
    )

  /** The password backend of a `db` tenant: alice's password in the fixture tenant. */
  private val passwords: AuthenticationService =
    new AuthenticationService(InMemoryAuthService.emptyAuthConfig, "flow", lockoutStore = None):
      override val hasProviders: Boolean = true
      override def authenticateBasic(
          scope: AuthScope,
          username: String,
          password: String
      ): Either[AuthFailure, AuthenticatedProfile] =
        if scope == AuthScope.Tenant(SecurityFixtures.TenantId) && username == "alice" &&
          password == "pw"
        then
          Right(
            AuthenticatedProfile(
              "alice",
              "user",
              Set.empty,
              Map.empty,
              DatabaseAuthenticator.AuthMethod
            )
          )
        else Left(AuthFailure.InvalidCredentials("invalid credentials"))

  private def withServer(
      body: (ManagerServerHarness.Harness, StubIdp, RecordingTelemetryStore) => Unit
  ): Unit =
    TestPostgres.ensureReachable()
    val fix = SecurityFixtures.freshStore()
    fix.store.upsertTenant(SsoTenant)
    val idp      = new StubIdp
    val recorded = new RecordingTelemetryStore
    val h        = ManagerServerHarness.boot(
      fix.store,
      audit = new AuditRecorder(recorded, _ => None),
      patStore = Some(pats),
      patUserOf =
        Some((tenant, username) => users.userIdOf(tenant, username).flatMap(users.userById)),
      patAuth = Some(patAuth),
      users = Some(users),
      authService = Some(passwords),
      oidcOf = Some(sup => ssoService(sup, idp)),
      mcpEnabled = true,
      mcpOAuth = Some(Settings),
      mcpOAuthStore = Some(oauth),
      mcpOAuthAuth = Some(oauthAuth),
      mcpOAuthMetadata = {
        case Client => Right(ClientMetadata(Client, List(Redirect), Some("Claude")))
        case _      => Left("the flow serves one client")
      }
    )
    try body(h, idp, recorded)
    finally h.shutdown()

  // ---- HTTP, with the browser's cookies carried by hand ----

  private def enc(s: String) = URLEncoder.encode(s, UTF_8)

  private def send(h: ManagerServerHarness.Harness, b: HttpRequest.Builder, cookies: List[String]) =
    val withCookies = if cookies.isEmpty then b else b.header("Cookie", cookies.mkString("; "))
    h.httpClient.send(withCookies.build(), HttpResponse.BodyHandlers.ofString())

  private def get(h: ManagerServerHarness.Harness, path: String, cookies: List[String] = Nil) =
    send(h, HttpRequest.newBuilder(URI.create(s"${h.baseUrl}$path")).GET(), cookies)

  private def post(
      h: ManagerServerHarness.Harness,
      path: String,
      form: List[(String, String)],
      cookies: List[String] = Nil
  ) =
    send(
      h,
      HttpRequest
        .newBuilder(URI.create(s"${h.baseUrl}$path"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(
          HttpRequest.BodyPublishers.ofString(
            form.map((k, v) => s"${enc(k)}=${enc(v)}").mkString("&")
          )
        ),
      cookies
    )

  private def location(r: HttpResponse[String]) = r.headers().firstValue("Location").orElse("")

  /** `name=value` of the response's `Set-Cookie` for `name`, as the browser would send it back. */
  private def setCookie(r: HttpResponse[String], name: String): Option[String] =
    r.headers()
      .allValues("Set-Cookie")
      .asScala
      .find(_.startsWith(name + "="))
      .map(_.takeWhile(_ != ';'))

  private def hidden(r: HttpResponse[String]): String =
    """name="request" value="([^"]+)"""".r
      .findFirstMatchIn(r.body())
      .getOrElse(fail(s"no request field in: ${r.body()}"))
      .group(1)
      .replace("&amp;", "&")

  /** Where the return page goes back to the client (its meta refresh), unescaped. An approve or a
    * deny answers it for every http(s) redirect URI, as a browser would hold a 303's later hops to
    * the consent page's `form-action`.
    */
  private def returnTarget(r: HttpResponse[String]): String =
    withClue(r.body()) {
      r.statusCode() shouldBe 200
      r.body() should include("Return to the application")
      """http-equiv="refresh" content="0; url=([^"]+)"""".r
        .findFirstMatchIn(r.body())
        .getOrElse(fail("no meta refresh"))
        .group(1)
        .replace("&amp;", "&")
    }

  private def param(url: String, name: String): Option[String] =
    url
      .dropWhile(_ != '?')
      .drop(1)
      .split('&')
      .toList
      .map(_.split("=", 2))
      .collectFirst { case Array(`name`, v) => URLDecoder.decode(v, UTF_8) }

  /** The client's authorization request; `redirect = None` names no redirect URI (OAuth 2.1 4.1.1:
    * the client's document lists one, which the server then uses).
    */
  private def authorizePath(resource: Option[String], redirect: Option[String]): String =
    "/oauth/authorize?" + (List(
      "response_type" -> "code",
      "client_id"     -> Client
    ) ++ redirect.map("redirect_uri" -> _) ++ List(
      "code_challenge"        -> Challenge,
      "code_challenge_method" -> "S256",
      "state"                 -> "st-flow"
    ) ++ resource.map("resource" -> _)).map((k, v) => s"${enc(k)}=${enc(v)}").mkString("&")

  /** The code's token request; `redirect = None` sends no `redirect_uri` (OAuth 2.1 10.2). */
  private def codeGrant(code: String, resource: String, redirect: Option[String]) =
    List(
      "grant_type"    -> "authorization_code",
      "code"          -> code,
      "code_verifier" -> Verifier
    ) ++ redirect.map("redirect_uri" -> _) ++ List(
      "client_id" -> Client,
      "resource"  -> resource
    )

  private def tokensOf(r: HttpResponse[String]): (String, String) =
    withClue(r.body()) {
      r.statusCode() shouldBe 200
      val c = parse(r.body()).toOption.get.hcursor
      (c.get[String]("access_token").toOption.get, c.get[String]("refresh_token").toOption.get)
    }

  private def mcp(h: ManagerServerHarness.Harness, path: String, token: String, body: String) =
    h.httpClient.send(
      HttpRequest
        .newBuilder(URI.create(s"${h.baseUrl}$path"))
        .header("Authorization", s"Bearer $token")
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(body))
        .build(),
      HttpResponse.BodyHandlers.ofString()
    )

  private def toolNames(h: ManagerServerHarness.Harness, path: String, token: String) =
    val r = mcp(h, path, token, """{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}""")
    withClue(r.body())(r.statusCode() shouldBe 200)
    parse(r.body()).toOption.get.hcursor
      .downField("result")
      .downField("tools")
      .values
      .get
      .flatMap(_.hcursor.get[String]("name").toOption)
      .toList

  private val Ping = """{"jsonrpc":"2.0","id":9,"method":"ping","params":{}}"""

  "an MCP client" should "sign in through the tenant's identity provider and call MCP" in
    withServer { (h, idp, recorded) =>
      val start = get(h, authorizePath(Some(s"$Issuer/mcp/t/$Sso"), Some(Redirect)))
      withClue(start.body())(start.statusCode() shouldBe 302)
      val toIdp = location(start)
      toIdp should startWith("https://idp.example.com/authorize?")
      val stateCookie = setCookie(start, "qod_oidc_state").get
      idp.staged = Some(
        AuthenticatedProfile(
          "carol",
          "user",
          Set.empty,
          Map("nonce" -> param(toIdp, "nonce").get, "preferred_username" -> "carol"),
          "oidc"
        )
      )
      val back = get(
        h,
        s"/api/auth/oidc/callback?code=c1&state=${enc(param(toIdp, "state").get)}",
        List(stateCookie)
      )
      withClue(back.body())(back.statusCode() shouldBe 302)
      location(back) should startWith("/oauth/consent?request=")
      setCookie(back, "qod_session") shouldBe None
      val oauthCookie = setCookie(back, "qod_oauth").get

      get(h, location(back)).statusCode() shouldBe 403
      val page = get(h, location(back), List(oauthCookie))
      page.statusCode() shouldBe 200
      page.body() should include("claude.ai")

      val approved = post(
        h,
        "/oauth/consent",
        List("request" -> hidden(page), "access" -> "RW", "decision" -> "approve"),
        List(oauthCookie)
      )
      location(approved) shouldBe ""
      val toClient = returnTarget(approved)
      toClient should startWith(Redirect + "?code=qod_oac_")
      param(toClient, "state") shouldBe Some("st-flow")
      param(toClient, "iss") shouldBe Some(Issuer)

      val (access, refresh) = tokensOf(
        post(
          h,
          "/oauth/token",
          codeGrant(param(toClient, "code").get, s"$Issuer/mcp/t/$Sso", Some(Redirect))
        )
      )
      toolNames(h, s"/mcp/t/$Sso", access) should contain("my_usage")
      val usage = mcp(
        h,
        s"/mcp/t/$Sso",
        access,
        """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"my_usage","arguments":{}}}"""
      )
      withClue(usage.body()) {
        parse(usage.body()).toOption.get.hcursor
          .downField("result")
          .get[Boolean]("isError") shouldBe
          Right(false)
      }

      val refreshForm =
        List("grant_type" -> "refresh_token", "refresh_token" -> refresh, "client_id" -> Client)
      val (access2, _) = tokensOf(post(h, "/oauth/token", refreshForm))
      mcp(h, s"/mcp/t/$Sso", access2, Ping).statusCode() shouldBe 200
      // The used refresh token again: refused, and its grant revoked with every token of it.
      post(h, "/oauth/token", refreshForm).statusCode() shouldBe 400
      mcp(h, s"/mcp/t/$Sso", access2, Ping).statusCode() shouldBe 401

      val row = recorded.events.find(_.action == "auth.oauth.approve").get
      (row.actor, row.tenant, row.outcome) shouldBe ("carol", Some(Sso), "ok")
      row.detail shouldBe Map("clientId" -> Client, "access" -> "RW")
    }

  it should "sign in with a password on the bare MCP URL, and lose access once revoked" in
    withServer { (h, _, recorded) =>
      val tenantPage = get(h, authorizePath(None, None))
      withClue(tenantPage.body())(tenantPage.statusCode() shouldBe 200)
      val unknown =
        post(h, "/oauth/tenant", List("request" -> hidden(tenantPage), "tenant" -> "nobody"))
      withClue(unknown.body())(unknown.statusCode() shouldBe 200)
      unknown.body() should include("No tenant has this id.")
      val passwordPage = post(
        h,
        "/oauth/tenant",
        List("request" -> hidden(tenantPage), "tenant" -> SecurityFixtures.TenantId)
      )
      passwordPage.statusCode() shouldBe 200
      passwordPage.body() should include("""action="/oauth/login"""")

      val wrong = post(
        h,
        "/oauth/login",
        List("request" -> hidden(passwordPage), "username" -> "alice", "password" -> "nope")
      )
      wrong.statusCode() shouldBe 200
      wrong.body() should include("password is wrong")
      recorded.events.find(_.action == "auth.login.failure").map(_.detail.get("via")) shouldBe
        Some(Some("mcp-oauth"))

      val signedIn = post(
        h,
        "/oauth/login",
        List("request" -> hidden(passwordPage), "username" -> "alice", "password" -> "pw")
      )
      withClue(signedIn.body())(signedIn.statusCode() shouldBe 303)
      // The MCP sign-in is no console sign-in: no session, and no login row (the consent writes
      // its own).
      setCookie(signedIn, "qod_session") shouldBe None
      recorded.events.map(_.action) should not contain "auth.login"
      val oauthCookie = setCookie(signedIn, "qod_oauth").get
      val page        = get(h, location(signedIn), List(oauthCookie))
      page.statusCode() shouldBe 200
      val approved = post(
        h,
        "/oauth/consent",
        List("request" -> hidden(page), "access" -> "RO", "decision" -> "approve"),
        List(oauthCookie)
      )
      // The request named no redirect URI: the code goes to the one the document lists.
      val toClient = returnTarget(approved)
      toClient should startWith(Redirect + "?code=qod_oac_")
      val code        = param(toClient, "code").get
      val (access, _) = tokensOf(post(h, "/oauth/token", codeGrant(code, s"$Issuer/mcp", None)))
      toolNames(h, "/mcp", access) should contain("my_usage")

      post(h, "/oauth/revoke", List("token" -> access, "client_id" -> Client))
        .statusCode() shouldBe 200
      mcp(h, "/mcp", access, Ping).statusCode() shouldBe 401
    }

  it should "send a denied consent back to the client and write no grant" in
    withServer { (h, _, recorded) =>
      val passwordPage =
        get(h, authorizePath(Some(s"$Issuer/mcp/t/${SecurityFixtures.TenantId}"), None))
      withClue(passwordPage.body())(passwordPage.statusCode() shouldBe 200)
      val signedIn = post(
        h,
        "/oauth/login",
        List("request" -> hidden(passwordPage), "username" -> "alice", "password" -> "pw")
      )
      withClue(signedIn.body())(signedIn.statusCode() shouldBe 303)
      val oauthCookie = setCookie(signedIn, "qod_oauth").get
      val page        = get(h, location(signedIn), List(oauthCookie))
      val before      = grantCount()
      val denied      = post(
        h,
        "/oauth/consent",
        List("request" -> hidden(page), "access" -> "RO", "decision" -> "deny"),
        List(oauthCookie)
      )
      val toClient = returnTarget(denied)
      toClient should startWith(Redirect + "?error=access_denied")
      param(toClient, "state") shouldBe Some("st-flow")
      param(toClient, "iss") shouldBe Some(Issuer)
      setCookie(denied, "qod_oauth") shouldBe Some("qod_oauth=")
      grantCount() shouldBe before
      val row = recorded.events.find(_.action == "auth.oauth.deny").get
      (row.actor, row.tenant, row.outcome) shouldBe ("alice", Some(SecurityFixtures.TenantId), "ok")
      row.detail shouldBe Map("clientId" -> Client, "access" -> "RO")
    }

  /** Every grant row of the spec's database. */
  private def grantCount(): Long =
    val c = java.sql.DriverManager.getConnection(
      TestPostgres.dbUrl(dbName),
      TestPostgres.pgUser,
      TestPostgres.pgPass
    )
    try
      val rs = c.createStatement().executeQuery("SELECT count(*) FROM qodstate_oauth_grant")
      rs.next()
      rs.getLong(1)
    finally c.close()
