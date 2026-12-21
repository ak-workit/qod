package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.RestLimitsConfig
import ai.starlake.quack.edge.auth.{AuthFailure, AuthenticatedProfile, DatabaseAuthenticator}
import ai.starlake.quack.ondemand.auth.{ManagementAuthMode, ModeError}
import ai.starlake.quack.ondemand.state.OAuthGrantStore.{Approved, Grant, NewGrant}
import ai.starlake.quack.ondemand.state.RbacUser
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.http4s.*
import org.http4s.headers.`Content-Type`
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Instant

/** The authorization routes (issue #496) over stubs: what step 1 answers with a page, what goes
  * back to the client once its redirect URI is trusted, the tenant page, the password page, the IdP
  * hand-off, the cookie that binds consent, and the consent's two answers.
  */
class McpOAuthAuthorizeRoutesSpec extends AnyFlatSpec with Matchers:

  private val Issuer    = "https://qod.example.com"
  private val Settings  = McpOAuthSettings(Issuer, Nil)
  private val Client    = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  private val Redirect  = "https://claude.ai/api/mcp/auth_callback"
  private val Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  private val codec     = new McpOAuthRequestCodec("test-secret")

  /** A client whose document lists two redirect URIs. */
  private val TwoUris = "https://two.example.com/oauth/client"

  /** Clients on loopback redirect URIs (`[::1]`, `127.0.0.1`) and one on an app's own scheme. */
  private val V6Client    = "https://v6.example.com/oauth/client"
  private val V6Redirect  = "http://[::1]:8123/cb"
  private val V4Client    = "https://v4.example.com/oauth/client"
  private val V4Redirect  = "http://127.0.0.1:8123/cb"
  private val AppClient   = "https://app.example.com/oauth/client"
  private val AppRedirect = "cursor://anysphere.cursor-retrieval/cb"

  private val metadata: String => Either[String, ClientMetadata] = {
    case Client  => Right(ClientMetadata(Client, List(Redirect), Some("Claude")))
    case TwoUris =>
      Right(
        ClientMetadata(
          TwoUris,
          List("https://two.example.com/cb1", "https://two.example.com/cb2"),
          None
        )
      )
    case V6Client  => Right(ClientMetadata(V6Client, List(V6Redirect), None))
    case V4Client  => Right(ClientMetadata(V4Client, List(V4Redirect), None))
    case AppClient => Right(ClientMetadata(AppClient, List(AppRedirect), None))
    case _         => Left(ClientMetadataFetcher.Unresolved)
  }

  private final class Fx(
      modes: Map[String, ManagementAuthMode] =
        Map("acme" -> ManagementAuthMode.Db, "sso" -> ManagementAuthMode.Oidc),
      closed: Set[String] = Set("shut"),
      passwordAnswer: Either[AuthFailure, AuthenticatedProfile] = Right(
        AuthenticatedProfile(
          "alice",
          "user",
          Set.empty,
          Map.empty,
          DatabaseAuthenticator.AuthMethod
        )
      ),
      approveAnswer: NewGrant => Approved = g => Approved.Issued(grantOf(g), "qod_oac_code1")
  ):
    val recorded  = new RecordingTelemetryStore
    var approved  = List.empty[(NewGrant, String)]
    var passwords = List.empty[(String, String)]

    /** The closed tenants now: a test closes one between two steps. */
    var shut: Set[String] = closed

    private val tenants = new McpOAuthTenants(
      t =>
        if shut(t) then Right(ManagementAuthMode.Db)
        else modes.get(t).toRight(ModeError.TenantNotFound),
      _ => false,
      t => !shut(t)
    )
    private val users = new McpOAuthUsers(
      (t, n) => Option.when(t.contains("acme") && n == "alice")("u-alice"),
      id => Option.when(id == "u-alice")(RbacUser("u-alice", Some("acme"), "alice", "user"))
    )
    val routes = new McpOAuthAuthorizeRoutes(
      Settings,
      codec,
      metadata,
      tenants,
      new McpOAuthSignIn(Settings, codec, tenants, users),
      (t, u, p) => { passwords = (t, u) :: passwords; passwordAnswer },
      (t, blob, _) =>
        Right(
          (
            s"https://idp.example.com/authorize?state=for-$t",
            ResponseCookie("qod_oidc_state", "st::v", path = Some("/api"))
          )
        ),
      (g, c) => { approved = (g, c) :: approved; approveAnswer(g) },
      new McpOAuthConsentAudit(new AuditRecorder(recorded, _ => None)),
      RestLimitsConfig()
    ).routes.orNotFound

    def run(req: Request[IO]): Response[IO] = routes.run(req).unsafeRunSync()

  private def grantOf(g: NewGrant) =
    Grant(
      "g-1",
      g.userId,
      "alice",
      g.tenant,
      g.clientId,
      g.clientHost,
      g.clientName,
      g.redirectUri,
      g.resource,
      g.verbCeiling,
      Instant.now(),
      None,
      None,
      None,
      None,
      true
    )

  private def authorize(params: (String, String)*): Request[IO] =
    Request[IO](Method.GET, Uri.unsafeFromString("/oauth/authorize").withQueryParams(params.toMap))

  private val base = List(
    "response_type"         -> "code",
    "client_id"             -> Client,
    "redirect_uri"          -> Redirect,
    "code_challenge"        -> Challenge,
    "code_challenge_method" -> "S256",
    "state"                 -> "st-1"
  )

  /** `base` with `name` set to `value`. */
  private def withParam(name: String, value: String) =
    base.map { case (`name`, _) => name -> value; case p => p }

  private def form(path: String, fields: (String, String)*): Request[IO] =
    Request[IO](Method.POST, Uri.unsafeFromString(path))
      .withEntity(UrlForm(fields*))

  private def body(r: Response[IO])     = r.as[String].unsafeRunSync()
  private def location(r: Response[IO]) = r.headers.get(CIString("Location")).map(_.head.value)
  private def cookie(r: Response[IO], name: String) = r.cookies.find(_.name == name)
  private def csp(r: Response[IO])                  =
    r.headers.get(CIString("Content-Security-Policy")).get.head.value
  private def hiddenRequest(r: Response[IO]): String =
    """name="request" value="([^"]+)"""".r
      .findFirstMatchIn(body(r))
      .get
      .group(1)
      .replace("&amp;", "&")

  /** Where a 200 page's meta refresh goes, unescaped. */
  private def refreshTarget(r: Response[IO]): String =
    """http-equiv="refresh" content="0; url=([^"]+)"""".r
      .findFirstMatchIn(body(r))
      .get
      .group(1)
      .replace("&amp;", "&")

  "GET /oauth/authorize" should "answer a page, never a redirect, before the redirect URI is trusted" in {
    val fx = new Fx()
    List(
      base.filterNot(_._1 == "client_id")                      -> "names no client",
      withParam("client_id", "https://10.0.0.1/x")             -> "cannot sign in here",
      withParam("client_id", "https://other.example.com/m")    -> "does not resolve",
      withParam("redirect_uri", "https://evil.example.com/cb") -> "metadata document lists",
      withParam("client_id", TwoUris).filterNot(_._1 == "redirect_uri") -> "lists more than one"
    ).foreach { case (params, text) =>
      withClue(s"$text: ") {
        val r = fx.run(authorize(params*))
        r.status shouldBe Status.BadRequest
        location(r) shouldBe None
        body(r) should include(text)
      }
    }
  }

  it should "send the client its error once the redirect URI is trusted" in {
    val fx = new Fx()
    val r  = fx.run(authorize(withParam("response_type", "token")*))
    r.status shouldBe Status.Found
    location(r).get should startWith(Redirect + "?error=unsupported_response_type")
    location(r).get should include("state=st-1")
    location(r).get should endWith("iss=https%3A%2F%2Fqod.example.com")
    val t = fx.run(authorize((base :+ ("resource" -> "https://evil.example.com/mcp"))*))
    location(t).get should include("error=invalid_target")
  }

  it should "send its error to the only redirect URI the document lists when the request names none" in {
    val fx = new Fx()
    val r  =
      fx.run(authorize(withParam("response_type", "token").filterNot(_._1 == "redirect_uri")*))
    r.status shouldBe Status.Found
    location(r).get should startWith(Redirect + "?error=unsupported_response_type")
  }

  it should "show the tenant page for the bare MCP URL" in {
    val r = new Fx().run(authorize(base*))
    r.status shouldBe Status.Ok
    body(r) should include("""action="/oauth/tenant"""")
    csp(r) should endWith("form-action 'self'")
    codec.pending(hiddenRequest(r)).toOption.get.tenant shouldBe None
  }

  it should "show the password page of a db tenant and start an OIDC tenant's sign-in" in {
    val fx = new Fx()
    val db = fx.run(authorize((base :+ ("resource" -> s"$Issuer/mcp/t/acme"))*))
    db.status shouldBe Status.Ok
    body(db) should include("""action="/oauth/login"""")
    val sso = fx.run(authorize((base :+ ("resource" -> s"$Issuer/mcp/t/sso"))*))
    sso.status shouldBe Status.Found
    location(sso) shouldBe Some("https://idp.example.com/authorize?state=for-sso")
    cookie(sso, "qod_oidc_state").map(_.path) shouldBe Some(Some("/api"))
  }

  it should "deny an unknown or closed tenant named by the resource, one text for closed" in {
    val fx      = new Fx()
    val unknown = fx.run(authorize((base :+ ("resource" -> s"$Issuer/mcp/t/nobody"))*))
    location(unknown).get should include("error=access_denied")
    val shut = fx.run(authorize((base :+ ("resource" -> s"$Issuer/mcp/t/shut"))*))
    location(shut).get should include(RedirectUris.encoded(AuthorizeError.TenantClosed.description))
  }

  private def pendingBlob(fx: Fx) = hiddenRequest(fx.run(authorize(base*)))

  "POST /oauth/tenant" should "say an unknown tenant is unknown, on the same page" in {
    val fx   = new Fx()
    val blob = pendingBlob(fx)
    List("nobody", "Not A Tenant!", "").foreach { t =>
      val r = fx.run(form("/oauth/tenant", "request" -> blob, "tenant" -> t))
      r.status shouldBe Status.Ok
      body(r) should include(McpOAuthPages.NoSuchTenant)
    }
  }

  it should "go on to the password page, or through a page to the identity provider" in {
    val fx = new Fx()
    val db = fx.run(form("/oauth/tenant", "request" -> pendingBlob(fx), "tenant" -> " ACME "))
    db.status shouldBe Status.Ok
    body(db) should include("acme")
    codec.pending(hiddenRequest(db)).toOption.get.tenant shouldBe Some("acme")
    val sso = fx.run(form("/oauth/tenant", "request" -> pendingBlob(fx), "tenant" -> "sso"))
    sso.status shouldBe Status.Ok
    body(sso) should include("""http-equiv="refresh"""")
    cookie(sso, "qod_oidc_state").isDefined shouldBe true
  }

  it should "refuse a body that is no form, chunked or too large, unread" in {
    val fx   = new Fx()
    val json = Request[IO](Method.POST, Uri.unsafeFromString("/oauth/tenant"))
      .withEntity("{}")
      .withContentType(`Content-Type`(MediaType.application.json))
    fx.run(json).status shouldBe Status.BadRequest
    val chunked = Request[IO](Method.POST, Uri.unsafeFromString("/oauth/tenant"))
      .putHeaders(Header.Raw(CIString("Transfer-Encoding"), "chunked"))
    fx.run(chunked).status shouldBe Status.LengthRequired
    val big = form("/oauth/tenant", "request" -> "a" * 70_000)
    fx.run(big).status shouldBe Status.PayloadTooLarge
  }

  /** The password page's blob of a request for `params` naming tenant `acme`. */
  private def passwordBlob(fx: Fx, params: List[(String, String)] = base) =
    hiddenRequest(fx.run(authorize((params :+ ("resource" -> s"$Issuer/mcp/t/acme"))*)))

  "POST /oauth/login" should "send the user to consent with the qod_oauth cookie" in {
    val fx = new Fx()
    val r  = fx.run(
      form("/oauth/login", "request" -> passwordBlob(fx), "username" -> "alice", "password" -> "pw")
    )
    r.status shouldBe Status.SeeOther
    location(r).get should startWith("/oauth/consent?request=")
    val c = cookie(r, McpOAuthCookie.Name).get
    (c.path, c.httpOnly, c.sameSite) shouldBe (Some("/oauth"), true, Some(SameSite.Lax))
    fx.passwords shouldBe List(("acme", "alice"))
  }

  it should "answer each failure on the same page, with its status" in {
    def tryWith(answer: Either[AuthFailure, AuthenticatedProfile]) =
      val fx = new Fx(passwordAnswer = answer)
      fx.run(
        form(
          "/oauth/login",
          "request"  -> passwordBlob(fx),
          "username" -> "alice",
          "password" -> "x"
        )
      )
    val wrong = tryWith(Left(AuthFailure.InvalidCredentials("no")))
    (wrong.status, body(wrong).contains(McpOAuthPages.WrongPassword)) shouldBe (Status.Ok, true)
    tryWith(Left(AuthFailure.TooManyAttempts(30))).status shouldBe Status.TooManyRequests
    tryWith(Left(AuthFailure.Unavailable)).status shouldBe Status.ServiceUnavailable
    // The notice holds an apostrophe, which the page escapes.
    body(tryWith(Left(AuthFailure.AccountLocked))) should include(
      McpOAuthPages.escape(McpOAuthPages.Locked)
    )
    body(tryWith(Left(AuthFailure.PasswordChangeRequired))) should include("/ui/?tenant=acme")
    val fx    = new Fx()
    val empty = fx.run(
      form("/oauth/login", "request" -> passwordBlob(fx), "username" -> "", "password" -> "")
    )
    body(empty) should include(McpOAuthPages.EnterBoth)
    fx.passwords shouldBe Nil
  }

  it should "send a refusal back through the return page for every http(s) redirect URI" in {
    val bob =
      AuthenticatedProfile("bob", "user", Set.empty, Map.empty, DatabaseAuthenticator.AuthMethod)
    val v6      = withParam("client_id", V6Client).filterNot(_._1 == "redirect_uri")
    val v4      = withParam("client_id", V4Client).filterNot(_._1 == "redirect_uri")
    val noRowV6 = new Fx(passwordAnswer = Right(bob))
    val page    = noRowV6.run(authorize((v6 :+ ("resource" -> s"$Issuer/mcp/t/acme"))*))
    csp(page) should endWith("form-action 'self'")
    val r = noRowV6.run(
      form(
        "/oauth/login",
        "request"  -> hiddenRequest(page),
        "username" -> "bob",
        "password" -> "pw"
      )
    )
    r.status shouldBe Status.Ok
    location(r) shouldBe None
    refreshTarget(r) should startWith(V6Redirect + "?error=access_denied")
    refreshTarget(r) should endWith("state=st-1&iss=https%3A%2F%2Fqod.example.com")
    body(r) should include("v6.example.com")
    val closing = new Fx()
    val blob    = passwordBlob(closing, v6)
    closing.shut = Set("acme")
    val c = closing.run(
      form("/oauth/login", "request" -> blob, "username" -> "alice", "password" -> "pw")
    )
    c.status shouldBe Status.Ok
    refreshTarget(c) should include(RedirectUris.encoded(AuthorizeError.TenantClosed.description))
    closing.passwords shouldBe Nil
    val noRowV4 = new Fx(passwordAnswer = Right(bob))
    val r4      = noRowV4.run(
      form(
        "/oauth/login",
        "request"  -> passwordBlob(noRowV4, v4),
        "username" -> "bob",
        "password" -> "pw"
      )
    )
    r4.status shouldBe Status.Ok
    location(r4) shouldBe None
    refreshTarget(r4) should startWith(V4Redirect + "?error=access_denied")
  }

  private def signedIn(fx: Fx, params: List[(String, String)] = base): (String, String) =
    val r = fx.run(
      form(
        "/oauth/login",
        "request"  -> passwordBlob(fx, params),
        "username" -> "alice",
        "password" -> "pw"
      )
    )
    val blob = URLDecoder.decode(location(r).get.stripPrefix("/oauth/consent?request="), UTF_8)
    (blob, cookie(r, McpOAuthCookie.Name).get.content)

  private def withCookie(req: Request[IO], value: String) =
    req.addCookie(McpOAuthCookie.Name, value)

  "GET /oauth/consent" should "show the consent only to the browser that signed in" in {
    val fx            = new Fx()
    val (blob, nonce) = signedIn(fx)
    val page          = Request[IO](
      Method.GET,
      Uri.unsafeFromString("/oauth/consent").withQueryParam("request", blob)
    )
    fx.run(page).status shouldBe Status.Forbidden
    fx.run(withCookie(page, "another")).status shouldBe Status.Forbidden
    val ok = fx.run(withCookie(page, nonce))
    ok.status shouldBe Status.Ok
    body(ok) should include("claude.ai")
    body(ok) should include("""value="RO" checked""")
  }

  "POST /oauth/consent" should "approve: one grant at the chosen access, the code, the state and iss" in {
    val fx            = new Fx()
    val (blob, nonce) = signedIn(fx)
    val r             = fx.run(
      withCookie(
        form("/oauth/consent", "request" -> blob, "access" -> "RW", "decision" -> "approve"),
        nonce
      )
    )
    r.status shouldBe Status.Ok
    location(r) shouldBe None
    refreshTarget(r) shouldBe
      s"$Redirect?code=qod_oac_code1&state=st-1&iss=https%3A%2F%2Fqod.example.com"
    body(r) should include("Return to the application")
    cookie(r, McpOAuthCookie.Name).get.maxAge shouldBe Some(0L)
    val (g, challenge) = fx.approved.head
    (g.userId, g.tenant, g.verbCeiling, g.resource, challenge) shouldBe
      ("u-alice", "acme", "RW", s"$Issuer/mcp/t/acme", Challenge)
    (g.clientId, g.clientHost, g.redirectUri) shouldBe (Client, "claude.ai", Redirect)
    val row = fx.recorded.events.find(_.action == "auth.oauth.approve").get
    row.detail shouldBe Map("clientId" -> Client, "access" -> "RW")
    row.target shouldBe Some("g-1")
  }

  it should "deny: no grant, access_denied to the client and an audit row" in {
    val fx            = new Fx()
    val (blob, nonce) = signedIn(fx)
    val r             = fx.run(
      withCookie(
        form("/oauth/consent", "request" -> blob, "access" -> "RO", "decision" -> "deny"),
        nonce
      )
    )
    r.status shouldBe Status.Ok
    refreshTarget(r) should startWith(Redirect + "?error=access_denied")
    fx.approved shouldBe Nil
    fx.recorded.events.map(_.action) should contain("auth.oauth.deny")
  }

  it should "send access_denied for a tenant closed meanwhile and temporarily_unavailable on a failure" in {
    val closing  = new Fx(approveAnswer = _ => Approved.TenantClosed)
    val (b1, n1) = signedIn(closing)
    refreshTarget(
      closing.run(
        withCookie(
          form("/oauth/consent", "request" -> b1, "access" -> "RO", "decision" -> "approve"),
          n1
        )
      )
    ) should
      include("error=access_denied")
    val failing  = new Fx(approveAnswer = _ => throw new java.sql.SQLException("down", "08006"))
    val (b2, n2) = signedIn(failing)
    refreshTarget(
      failing.run(
        withCookie(
          form("/oauth/consent", "request" -> b2, "access" -> "RO", "decision" -> "approve"),
          n2
        )
      )
    ) should
      include("error=temporarily_unavailable")
  }

  it should "refuse a consent without the cookie, and an access level it does not offer" in {
    val fx            = new Fx()
    val (blob, nonce) = signedIn(fx)
    fx.run(form("/oauth/consent", "request" -> blob, "access" -> "RO", "decision" -> "approve"))
      .status shouldBe
      Status.Forbidden
    fx.run(
      withCookie(
        form("/oauth/consent", "request" -> blob, "access" -> "ALL", "decision" -> "approve"),
        nonce
      )
    ).status shouldBe
      Status.BadRequest
    fx.approved shouldBe Nil
  }

  it should "return to every http(s) redirect URI through the return page, and to an app's scheme with a 303" in {
    def named(client: String) = withParam("client_id", client).filterNot(_._1 == "redirect_uri")
    def post(params: List[(String, String)], decision: String) =
      val fx            = new Fx()
      val (blob, nonce) = signedIn(fx, params)
      fx.run(
        withCookie(
          form("/oauth/consent", "request" -> blob, "access" -> "RO", "decision" -> decision),
          nonce
        )
      )
    List(
      (named(V6Client), V6Redirect, "v6.example.com"),
      (named(V4Client), V4Redirect, "v4.example.com"),
      (base, Redirect, "claude.ai")
    ).foreach { case (params, redirect, host) =>
      withClue(s"$redirect: ") {
        val approve = post(params, "approve")
        approve.status shouldBe Status.Ok
        location(approve) shouldBe None
        refreshTarget(
          approve
        ) shouldBe s"$redirect?code=qod_oac_code1&state=st-1&iss=https%3A%2F%2Fqod.example.com"
        body(approve) should include(host)
        cookie(approve, McpOAuthCookie.Name).get.maxAge shouldBe Some(0L)
        val deny = post(params, "deny")
        deny.status shouldBe Status.Ok
        location(deny) shouldBe None
        refreshTarget(deny) should startWith(redirect + "?error=access_denied")
        refreshTarget(deny) should endWith("state=st-1&iss=https%3A%2F%2Fqod.example.com")
      }
    }
    val app     = named(AppClient)
    val consent = {
      val fx            = new Fx()
      val (blob, nonce) = signedIn(fx, app)
      fx.run(
        withCookie(
          Request[IO](
            Method.GET,
            Uri.unsafeFromString("/oauth/consent").withQueryParam("request", blob)
          ),
          nonce
        )
      )
    }
    csp(consent) should endWith("form-action 'self' cursor:")
    val approveApp = post(app, "approve")
    approveApp.status shouldBe Status.SeeOther
    location(approveApp) shouldBe Some(
      s"$AppRedirect?code=qod_oac_code1&state=st-1&iss=https%3A%2F%2Fqod.example.com"
    )
    cookie(approveApp, McpOAuthCookie.Name).get.maxAge shouldBe Some(0L)
    val denyApp = post(app, "deny")
    denyApp.status shouldBe Status.SeeOther
    location(denyApp).get should startWith(AppRedirect + "?error=access_denied")
  }

  "GET /oauth/error and the stylesheet" should "answer fixed texts and the CSS" in {
    val fx = new Fx()
    body(
      fx.run(Request[IO](Method.GET, Uri.unsafeFromString("/oauth/error?reason=expired")))
    ) should
      include(McpOAuthPages.ExpiredText)
    body(
      fx.run(Request[IO](Method.GET, Uri.unsafeFromString("/oauth/error?reason=%3Cscript%3E")))
    ) should
      not include "<script"
    fx.run(Request[IO](Method.GET, Uri.unsafeFromString(McpOAuthPages.StylesheetPath)))
      .status shouldBe Status.Ok
  }
