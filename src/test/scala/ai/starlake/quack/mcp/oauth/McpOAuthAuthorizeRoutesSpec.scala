package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.RestLimitsConfig
import ai.starlake.quack.edge.auth.{AuthFailure, AuthenticatedProfile, DatabaseAuthenticator}
import ai.starlake.quack.ondemand.auth.{ManagementAuthMode, ModeError}
import ai.starlake.quack.ondemand.state.OAuthGrantStore.{Approved, Grant, NewGrant}
import ai.starlake.quack.ondemand.state.RbacUser
import ai.starlake.quack.ondemand.telemetry.{AuditEvent, AuditRecorder}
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
  * back to the client once its redirect URI is settled (before sign-in only for an allow-listed
  * client, A7), the tenant page, the password page, the IdP hand-off, the cookie that binds
  * consent, the consent's two answers and the form POSTs' origin check.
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

  /** A client whose redirect URI, with a 512-character state, makes the pending blob pass its cap
    * ([[McpOAuthRequestCodec.MaxPendingChars]]).
    */
  private val BigClient   = "https://big.example.com/oauth/client"
  private val BigRedirect = "https://big.example.com/cb/" + "a" * 470
  private val BigState    = "s" * AuthorizeQuery.MaxStateChars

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
    case BigClient => Right(ClientMetadata(BigClient, List(BigRedirect), None))
    case _         => Left(ClientMetadataFetcher.Unresolved)
  }

  /** An allow-list that lists every client of the spec but [[TwoUris]]. */
  private val Listed = McpOAuthSettings(Issuer, List(Client, V6Client, V4Client, AppClient))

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
      approveAnswer: NewGrant => Approved = g => Approved.Issued(grantOf(g), "qod_oac_code1"),
      settings: McpOAuthSettings = Settings,
      ssoFails: Boolean = false,
      aliceEnabled: Boolean = true,
      val recorded: RecordingTelemetryStore = new RecordingTelemetryStore,
      onAuditDrop: Int => Unit = _ => ()
  ):
    var approved  = List.empty[(NewGrant, String)]
    var passwords = List.empty[(String, String)]

    /** The closed tenants now: a test closes one between two steps. */
    var shut: Set[String] = closed

    /** The tenants whose sign-in is misconfigured now: a test breaks one between two steps. */
    var misconfigured: Set[String] = Set.empty

    private val tenants = new McpOAuthTenants(
      t =>
        if shut(t) then Right(ManagementAuthMode.Db)
        else if misconfigured(t) then Left(ModeError.MisconfiguredOidc)
        else modes.get(t).toRight(ModeError.TenantNotFound),
      _ => false,
      t => !shut(t)
    )
    private val users = new McpOAuthUsers(
      (t, n) => Option.when(t.contains("acme") && n == "alice")("u-alice"),
      id =>
        Option.when(id == "u-alice")(
          RbacUser("u-alice", Some("acme"), "alice", "user", enabled = aliceEnabled)
        )
    )
    val routes = new McpOAuthAuthorizeRoutes(
      settings,
      codec,
      metadata,
      tenants,
      new McpOAuthSignIn(settings, codec, tenants, users),
      (t, u, p) => { passwords = (t, u) :: passwords; passwordAnswer },
      (t, blob, _) =>
        if ssoFails then Left(AuthorizeError.IdpFailed)
        else
          Right(
            (
              s"https://idp.example.com/authorize?state=for-$t",
              ResponseCookie("qod_oidc_state", "st::v", path = Some("/api"))
            )
          )
      ,
      (g, c) => { approved = (g, c) :: approved; approveAnswer(g) },
      new McpOAuthConsentAudit(new AuditRecorder(recorded, _ => None, onAuditDrop)),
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

  /** `fixed` as a page shows it. */
  private def shown(fixed: String) = McpOAuthPages.escape(fixed)

  /** A refusal answered with this server's page: `status`, the text, no `Location`, no refresh. */
  private def refusedHere(r: Response[IO], status: Status, text: String) =
    r.status shouldBe status
    location(r) shouldBe None
    val html = body(r)
    html should include(shown(text))
    html should not include "http-equiv"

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

  it should "answer a step 2 error with a page, before sign-in, for a client the allow-list does not list" in {
    val fx = new Fx()
    refusedHere(
      fx.run(authorize(withParam("response_type", "token")*)),
      Status.BadRequest,
      AuthorizeError.ResponseType.description
    )
    refusedHere(
      fx.run(authorize((base :+ ("resource" -> "https://evil.example.com/mcp"))*)),
      Status.BadRequest,
      AuthorizeError.Resource.description
    )
    refusedHere(
      fx.run(authorize(withParam("code_challenge_method", "plain")*)),
      Status.BadRequest,
      AuthorizeError.ChallengeMethod.description
    )
  }

  it should "send the client its step 2 error once the redirect URI is settled, when the allow-list lists it" in {
    val fx = new Fx(settings = Listed)
    val r  = fx.run(authorize(withParam("response_type", "token")*))
    r.status shouldBe Status.Found
    location(r).get should startWith(Redirect + "?error=unsupported_response_type")
    location(r).get should include("state=st-1")
    location(r).get should endWith("iss=https%3A%2F%2Fqod.example.com")
    val t = fx.run(authorize((base :+ ("resource" -> "https://evil.example.com/mcp"))*))
    location(t).get should include("error=invalid_target")
  }

  it should "send its error to the only redirect URI the document lists when the request names none" in {
    val fx = new Fx(settings = Listed)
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

  it should "deny an unknown or closed tenant named by the resource with a page, unless the allow-list lists the client" in {
    def at(fx: Fx, t: String) = fx.run(authorize((base :+ ("resource" -> s"$Issuer/mcp/t/$t"))*))
    val fx                    = new Fx()
    refusedHere(at(fx, "nobody"), Status.Forbidden, AuthorizeError.TenantNotFound.description)
    refusedHere(at(fx, "shut"), Status.Forbidden, AuthorizeError.TenantClosed.description)
    val listed  = new Fx(settings = Listed)
    val unknown = at(listed, "nobody")
    unknown.status shouldBe Status.Found
    location(unknown).get should include("error=access_denied")
    location(at(listed, "shut")).get should include(
      RedirectUris.encoded(AuthorizeError.TenantClosed.description)
    )
  }

  it should "answer a request whose pending blob passes its cap with a page, unless the allow-list lists the client" in {
    val big = List(
      "response_type"         -> "code",
      "client_id"             -> BigClient,
      "code_challenge"        -> "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      "code_challenge_method" -> "S256",
      "state"                 -> BigState
    )
    refusedHere(
      new Fx().run(authorize(big*)),
      Status.BadRequest,
      AuthorizeError.TooLarge.description
    )
    val listed = new Fx(settings = McpOAuthSettings(Issuer, List(BigClient))).run(authorize(big*))
    listed.status shouldBe Status.Found
    location(listed).get should startWith(BigRedirect + "?error=invalid_request")
  }

  it should "answer a tenant whose sign-in is misconfigured with a page, unless the allow-list lists the client" in {
    def at(fx: Fx) =
      fx.misconfigured = Set("acme")
      fx.run(authorize((base :+ ("resource" -> s"$Issuer/mcp/t/acme"))*))
    refusedHere(at(new Fx()), Status.Forbidden, AuthorizeError.SignInNotConfigured.description)
    val listed = at(new Fx(settings = Listed))
    listed.status shouldBe Status.Found
    location(listed).get should startWith(Redirect + "?error=access_denied")
    // From the tenant page too.
    val fx   = new Fx()
    val blob = pendingBlob(fx)
    fx.misconfigured = Set("acme")
    refusedHere(
      fx.run(form("/oauth/tenant", "request" -> blob, "tenant" -> "acme")),
      Status.Forbidden,
      AuthorizeError.SignInNotConfigured.description
    )
  }

  it should "answer an identity provider start that fails with a page, unless the allow-list lists the client" in {
    def at(fx: Fx) = fx.run(authorize((base :+ ("resource" -> s"$Issuer/mcp/t/sso"))*))
    refusedHere(at(new Fx(ssoFails = true)), Status.Forbidden, AuthorizeError.IdpFailed.description)
    val listed = at(new Fx(ssoFails = true, settings = Listed))
    listed.status shouldBe Status.Found
    location(listed).get should startWith(Redirect + "?error=access_denied")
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

  it should "answer a closed tenant with a page, unless the allow-list lists the client" in {
    val fx = new Fx()
    refusedHere(
      fx.run(form("/oauth/tenant", "request" -> pendingBlob(fx), "tenant" -> "shut")),
      Status.Forbidden,
      AuthorizeError.TenantClosed.description
    )
    val listed = new Fx(settings = Listed)
    val r      =
      listed.run(form("/oauth/tenant", "request" -> pendingBlob(listed), "tenant" -> "shut"))
    r.status shouldBe Status.Ok
    refreshTarget(r) should startWith(Redirect + "?error=access_denied")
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
    // A tenant closed since the request, before any password: no sign-in yet, so the client's
    // redirect URI only for an allow-listed client.
    val closing = new Fx()
    val blob    = passwordBlob(closing, v6)
    closing.shut = Set("acme")
    refusedHere(
      closing.run(
        form("/oauth/login", "request" -> blob, "username" -> "alice", "password" -> "pw")
      ),
      Status.Forbidden,
      AuthorizeError.TenantClosed.description
    )
    closing.passwords shouldBe Nil
    val closingListed = new Fx(settings = Listed)
    val listedBlob    = passwordBlob(closingListed, v6)
    closingListed.shut = Set("acme")
    val c = closingListed.run(
      form("/oauth/login", "request" -> listedBlob, "username" -> "alice", "password" -> "pw")
    )
    c.status shouldBe Status.Ok
    refreshTarget(c) should include(RedirectUris.encoded(AuthorizeError.TenantClosed.description))
    closingListed.passwords shouldBe Nil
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

  it should "answer a sign-in misconfigured since the request with a page, checking no password" in {
    val fx   = new Fx()
    val blob = passwordBlob(fx)
    fx.misconfigured = Set("acme")
    refusedHere(
      fx.run(form("/oauth/login", "request" -> blob, "username" -> "alice", "password" -> "pw")),
      Status.Forbidden,
      AuthorizeError.SignInNotConfigured.description
    )
    fx.passwords shouldBe Nil
    val listed     = new Fx(settings = Listed)
    val listedBlob = passwordBlob(listed)
    listed.misconfigured = Set("acme")
    val r = listed.run(
      form("/oauth/login", "request" -> listedBlob, "username" -> "alice", "password" -> "pw")
    )
    r.status shouldBe Status.Ok
    refreshTarget(r) should startWith(Redirect + "?error=access_denied")
    refreshTarget(r) should include(
      RedirectUris.encoded(AuthorizeError.SignInNotConfigured.description)
    )
    listed.passwords shouldBe Nil
  }

  it should "answer a sign-in mode changed since the request with a page, checking no password" in {
    val blob    = passwordBlob(new Fx())
    val changed = new Fx(modes = Map("acme" -> ManagementAuthMode.Oidc))
    refusedHere(
      changed.run(
        form("/oauth/login", "request" -> blob, "username" -> "alice", "password" -> "pw")
      ),
      Status.Forbidden,
      AuthorizeError.SignInChanged.description
    )
    changed.passwords shouldBe Nil
  }

  it should "still send a refusal after a verified password back to the client: a disabled row" in {
    val fx = new Fx(aliceEnabled = false)
    val r  = fx.run(
      form("/oauth/login", "request" -> passwordBlob(fx), "username" -> "alice", "password" -> "pw")
    )
    r.status shouldBe Status.Ok
    refreshTarget(r) should startWith(Redirect + "?error=access_denied")
    refreshTarget(r) should include(RedirectUris.encoded(AuthorizeError.NoAccount.description))
    cookie(r, McpOAuthCookie.Name) shouldBe None
    fx.passwords shouldBe List(("acme", "alice"))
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

  it should "answer temporarily_unavailable only for the approve call's failure, never after the code" in {
    final class FailingSink extends RecordingTelemetryStore:
      override def appendAudit(es: List[AuditEvent]): Unit =
        throw new IllegalStateException("sink down")
    def approveWith(fx: Fx) =
      val (blob, nonce) = signedIn(fx)
      fx.run(
        withCookie(
          form("/oauth/consent", "request" -> blob, "access" -> "RO", "decision" -> "approve"),
          nonce
        )
      )
    // The recorder swallows its sink's failure: the issued code still goes to the client.
    val r1 = approveWith(new Fx(recorded = new FailingSink))
    r1.status shouldBe Status.Ok
    refreshTarget(r1) shouldBe
      s"$Redirect?code=qod_oac_code1&state=st-1&iss=https%3A%2F%2Fqod.example.com"
    cookie(r1, McpOAuthCookie.Name).get.maxAge shouldBe Some(0L)
    // A throw that escapes the audit write after the code was issued changes nothing for the
    // client: the code's return page, the cookie cleared (so Back then Approve cannot write a
    // second grant), one grant.
    val escaping = new Fx(
      recorded = new FailingSink,
      onAuditDrop = _ => throw new IllegalStateException("drop counter down")
    )
    val r2 = approveWith(escaping)
    r2.status shouldBe Status.Ok
    refreshTarget(r2) shouldBe
      s"$Redirect?code=qod_oac_code1&state=st-1&iss=https%3A%2F%2Fqod.example.com"
    cookie(r2, McpOAuthCookie.Name).get.maxAge shouldBe Some(0L)
    body(r2) should not include "temporarily_unavailable"
    escaping.approved.size shouldBe 1
  }

  /** A valid request of each form POST, as its page sends it, on `fx`. */
  private def posts(fx: Fx): Map[String, Request[IO]] =
    val (blob, nonce) = signedIn(fx)
    Map(
      "tenant" -> form("/oauth/tenant", "request" -> pendingBlob(fx), "tenant" -> "acme"),
      "login"  -> form(
        "/oauth/login",
        "request"  -> passwordBlob(fx),
        "username" -> "alice",
        "password" -> "pw"
      ),
      "consent" -> withCookie(
        form("/oauth/consent", "request" -> blob, "access" -> "RO", "decision" -> "approve"),
        nonce
      )
    )

  private def withHeaders(req: Request[IO], headers: List[(String, String)]) =
    req.putHeaders(headers.map((n, v) => Header.Raw(CIString(n), v))*)

  "the form POSTs" should "refuse another origin before anything else" in
    List(
      List("Sec-Fetch-Site" -> "cross-site"),
      List("Sec-Fetch-Site" -> "same-site"),
      List("Sec-Fetch-Site" -> "none"),
      List("Sec-Fetch-Site" -> "cross-site", "Origin" -> "null"),
      List("Origin"         -> "https://evil.example.com"),
      List("Origin"         -> "http://qod.example.com"),
      List("Origin"         -> "https://qod.example.com.evil.example")
    ).foreach { headers =>
      List("tenant", "login", "consent").foreach { name =>
        withClue(s"$name, $headers: ") {
          val fx     = new Fx()
          val req    = withHeaders(posts(fx)(name), headers)
          val before = (fx.passwords, fx.approved, fx.recorded.events.toList)
          val r      = fx.run(req)
          refusedHere(r, Status.Forbidden, McpOAuthPages.ForeignPostText)
          r.headers.get(CIString("Connection")).map(_.head.value) shouldBe Some("close")
          cookie(r, McpOAuthCookie.Name) shouldBe None
          // No password check, no grant, no audit row.
          (fx.passwords, fx.approved, fx.recorded.events.toList) shouldBe before
        }
      }
    }

  it should "let the browser's own POSTs through: same-origin, Origin null, the issuer's origin or neither" in {
    val answers = Map("tenant" -> Status.Ok, "login" -> Status.SeeOther, "consent" -> Status.Ok)
    List(
      List("Sec-Fetch-Site" -> "same-origin"),
      List("Sec-Fetch-Site" -> "same-origin", "Origin" -> "null"),
      List("Origin"         -> "null"),
      List("Origin"         -> Issuer),
      List("Origin"         -> "HTTPS://QOD.Example.COM"),
      Nil
    ).foreach { headers =>
      List("tenant", "login", "consent").foreach { name =>
        withClue(s"$name, $headers: ") {
          val fx = new Fx()
          val r  = fx.run(withHeaders(posts(fx)(name), headers))
          r.status shouldBe answers(name)
          body(r) should not include shown(McpOAuthPages.ForeignPostText)
        }
      }
    }
  }

  "McpOAuthAuthorizeRoutes.foreignPost" should "read Sec-Fetch-Site first, then Origin against the issuer's" in {
    import McpOAuthAuthorizeRoutes.foreignPost
    foreignPost(Nil, Nil, Issuer) shouldBe false
    foreignPost(List("same-origin"), Nil, Issuer) shouldBe false
    foreignPost(List("same-site"), Nil, Issuer) shouldBe true
    foreignPost(List("cross-site"), Nil, Issuer) shouldBe true
    foreignPost(List("none"), Nil, Issuer) shouldBe true
    foreignPost(List("same-origin", "cross-site"), Nil, Issuer) shouldBe true
    // Sec-Fetch-Site decides alone when present: a browser that sends it sends no other origin.
    foreignPost(List("same-origin"), List("https://evil.example.com"), Issuer) shouldBe false
    foreignPost(Nil, List("null"), Issuer) shouldBe false
    foreignPost(Nil, List(Issuer), Issuer) shouldBe false
    foreignPost(Nil, List("HTTPS://QOD.EXAMPLE.COM"), Issuer) shouldBe false
    foreignPost(Nil, List("https://qod.example.com:8443"), "https://qod.example.com:8443") shouldBe
      false
    // The port as written, and nothing but an origin.
    foreignPost(Nil, List("https://qod.example.com:443"), Issuer) shouldBe true
    foreignPost(Nil, List("http://qod.example.com"), Issuer) shouldBe true
    foreignPost(Nil, List("https://evil.example.com"), Issuer) shouldBe true
    foreignPost(Nil, List("https://qod.example.com/oauth"), Issuer) shouldBe true
    foreignPost(Nil, List("https://user@qod.example.com"), Issuer) shouldBe true
    foreignPost(Nil, List("not an origin"), Issuer) shouldBe true
    foreignPost(Nil, List(Issuer, "https://evil.example.com"), Issuer) shouldBe true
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

  it should "answer a refusal's page by its name, and an unknown name as an invalid request" in {
    val fx      = new Fx()
    val refused = fx.run(
      Request[IO](
        Method.GET,
        Uri.unsafeFromString(McpOAuthPages.refusalLocation(AuthorizeError.NoAccount))
      )
    )
    refused.status shouldBe Status.Forbidden
    body(refused) should include(AuthorizeError.NoAccount.description)
    refused.headers.get(CIString("Location")) shouldBe None
    val unknown =
      fx.run(Request[IO](Method.GET, Uri.unsafeFromString("/oauth/error?refusal=Whatever")))
    unknown.status shouldBe Status.BadRequest
    body(unknown) should include(McpOAuthPages.InvalidText)
  }
