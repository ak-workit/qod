package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.auth.{AuthFailure, AuthenticatedProfile, DatabaseAuthenticator}
import ai.starlake.quack.ondemand.auth.{ManagementAuthMode, ModeError}
import ai.starlake.quack.ondemand.state.{OAuthGrantStore, RbacUser}
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Instant
import java.util.Base64

/** The step after sign-in (issue #496): the tenant answer, the row a sign-in binds, the signed-in
  * blob and its cookie nonce, and the errors that go back to the client.
  */
class McpOAuthSignInSpec extends AnyFlatSpec with Matchers:

  private val ClientId = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  // The client is allow-listed unless a test says otherwise: then a refusal goes back to it.
  private val Settings  = McpOAuthSettings("https://qod.example.com", List(ClientId))
  private val Untrusted = McpOAuthSettings("https://qod.example.com", Nil)
  private val codec     = new McpOAuthRequestCodec("test-secret")
  private val Redirect  = "https://claude.ai/api/mcp/auth_callback"
  private val LongName  = "n" * 3500

  private val Rows = List(
    RbacUser("u-alice", Some("acme"), "alice", "user"),
    RbacUser("u-admin", Some("acme"), "boss", "admin"),
    RbacUser("u-off", Some("acme"), "off", "user", enabled = false),
    RbacUser("u-mail", Some("acme"), "carol@example.com", "user"),
    RbacUser("u-long", Some("acme"), LongName, "user"),
    RbacUser("u-bob", Some("globex"), "bob", "user"),
    RbacUser("u-carol", Some("sso"), "carol@example.com", "user"),
    RbacUser("u-dave", Some("sso"), "dave", "user"),
    RbacUser("u-erin", Some("sso"), "erin", "user", enabled = false),
    RbacUser("u-erin-mail", Some("sso"), "erin@example.com", "user"),
    RbacUser("u-long-sso", Some("sso"), LongName, "user")
  )

  private val Modes: Map[String, Either[ModeError, ManagementAuthMode]] = Map(
    "acme"   -> Right(ManagementAuthMode.Db),
    "globex" -> Right(ManagementAuthMode.Db),
    "sso"    -> Right(ManagementAuthMode.Oidc),
    "broken" -> Left(ModeError.MisconfiguredOidc)
  )

  /** The tenants as `modes`, `disabled` and `optedOut` say, over [[Rows]]: built fresh by each
    * test, so no test sees another's state.
    */
  private final class World(
      modes: Map[String, Either[ModeError, ManagementAuthMode]] = Modes,
      disabled: Set[String] = Set.empty,
      optedOut: Set[String] = Set.empty,
      settings: McpOAuthSettings = Settings
  ):
    var rows: List[RbacUser] = Rows
    val users                = new McpOAuthUsers(
      (t, n) => rows.find(r => r.tenant == t && r.username == n).map(_.id),
      id => rows.find(_.id == id)
    )
    val tenants = new McpOAuthTenants(
      t => modes.getOrElse(t, Left(ModeError.TenantNotFound)),
      disabled.contains,
      t => !optedOut.contains(t)
    )
    val signIn = new McpOAuthSignIn(settings, codec, tenants, users)

  private def requestFor(tenant: String = "acme") = PendingRequest(
    ClientId,
    Some("Claude"),
    Redirect,
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    Some("st-1"),
    s"/mcp/t/$tenant",
    Some(tenant),
    McpOAuthRequestCodec.freshNonce(),
    codec.now()
  )

  private def db(name: String) =
    AuthenticatedProfile(name, "user", Set.empty, Map.empty, DatabaseAuthenticator.AuthMethod)
  private def idp(name: String, claims: Map[String, String] = Map.empty) =
    AuthenticatedProfile(name, "admin", Set("admin"), claims, "oidc")

  /** The password page's step, as the routes run it, for a check that answers `profile`. */
  private def viaPassword(
      signIn: McpOAuthSignIn,
      p: PendingRequest,
      tenant: String,
      profile: AuthenticatedProfile
  ): McpOAuthSignIn.Next =
    signIn.withPassword(p, tenant, profile.username)(Right(profile)).toOption.get

  /** This server's error page for `e`, never the client's redirect URI. */
  private def pageFor(next: McpOAuthSignIn.Next, e: AuthorizeError) =
    next.location shouldBe McpOAuthPages.refusalLocation(e)
    next.location should not include Redirect
    next.cookieNonce shouldBe None

  private def blobOf(next: McpOAuthSignIn.Next): String =
    next.location should startWith(McpOAuthPages.ConsentPath + "?request=")
    URLDecoder.decode(next.location.substring(next.location.indexOf('=') + 1), UTF_8)

  private def signedOf(next: McpOAuthSignIn.Next): SignedIn =
    codec.signedIn(blobOf(next)).toOption.get

  private def deniedWith(next: McpOAuthSignIn.Next, e: AuthorizeError) =
    next.location should startWith(Redirect + s"?error=${e.code}")
    next.location should include(RedirectUris.encoded(e.description))
    next.cookieNonce shouldBe None

  "McpOAuthTenants.check" should "answer unknown, misconfigured and open" in {
    val tenants = World().tenants
    tenants.check("nobody") shouldBe TenantCheck.Unknown
    tenants.check("broken") shouldBe TenantCheck.Misconfigured
    tenants.check("acme") shouldBe TenantCheck.Open(ManagementAuthMode.Db)
    tenants.check("sso") shouldBe TenantCheck.Open(ManagementAuthMode.Oidc)
  }

  it should "read a disabled tenant and an opted-out one alike, whatever their sign-in" in {
    World(disabled = Set("acme")).tenants.check("acme") shouldBe TenantCheck.Closed
    World(optedOut = Set("acme")).tenants.check("acme") shouldBe TenantCheck.Closed
    World(disabled = Set("broken")).tenants.check("broken") shouldBe TenantCheck.Closed
    World(optedOut = Set("broken")).tenants.check("broken") shouldBe TenantCheck.Closed
  }

  it should "read an unknown tenant as unknown, though it would also read as closed" in {
    World(disabled = Set("nobody"), optedOut = Set("nobody")).tenants.check("nobody") shouldBe
      TenantCheck.Unknown
  }

  "afterPassword" should "bind the row the database verified, with a fresh cookie nonce" in {
    val next   = viaPassword(World().signIn, requestFor(), "acme", db("alice"))
    val signed = signedOf(next)
    (signed.userId, signed.username, signed.tenant) shouldBe ("u-alice", "alice", "acme")
    next.cookieNonce.map(McpOAuthCookie.digestOf) shouldBe Some(signed.cookieDigest)
    val nonce = next.cookieNonce.get
    next.toString should not include nonce
    // The blob travels in the consent URL: it carries the nonce's digest, never the nonce.
    val body = blobOf(next).takeWhile(_ != '.')
    new String(Base64.getUrlDecoder.decode(body), UTF_8) should not include nonce
  }

  it should "bind an admin as any other row: the grant holds no admin standing" in {
    signedOf(viaPassword(World().signIn, requestFor(), "acme", db("boss"))).userId shouldBe
      "u-admin"
  }

  it should "send the client back with access_denied for a row that cannot bind" in {
    val signIn = World().signIn
    List(db("off"), db("bob"), db("nobody"), db(" ")).foreach { p =>
      withClue(s"${p.username}: ") {
        val next = viaPassword(signIn, requestFor(), "acme", p)
        deniedWith(next, AuthorizeError.NoAccount)
        next.location should include("state=st-1")
      }
    }
  }

  it should "answer a page, never a redirect, for a request of another tenant" in {
    val next = viaPassword(World().signIn, requestFor("acme"), "globex", db("bob"))
    next.location shouldBe "/oauth/error?reason=invalid"
    next.cookieNonce shouldBe None
  }

  it should "refuse a tenant whose sign-in is now its identity provider's" in
    deniedWith(
      viaPassword(World().signIn, requestFor("sso"), "sso", db("dave")),
      AuthorizeError.SignInChanged
    )

  it should "send the client back with invalid_request when the signed-in blob would be too large" in
    deniedWith(
      viaPassword(World().signIn, requestFor(), "acme", db(LongName)),
      AuthorizeError.TooLarge
    )

  it should "bind nothing when the row was deleted and created again under the name during the check" in {
    val w    = World()
    val next = w.signIn.withPassword(requestFor(), "acme", "alice") {
      // The check verified the old row's password; the name now holds another row.
      w.rows = RbacUser("u-alice-2", Some("acme"), "alice", "user") ::
        w.rows.filterNot(_.id == "u-alice")
      Right(db("alice"))
    }
    deniedWith(next.toOption.get, AuthorizeError.NoAccount)
  }

  it should "bind nothing for a row created under the name during the check" in {
    val w    = World()
    val next = w.signIn.withPassword(requestFor(), "acme", "newcomer") {
      w.rows = RbacUser("u-new", Some("acme"), "newcomer", "user") :: w.rows
      Right(db("newcomer"))
    }
    deniedWith(next.toOption.get, AuthorizeError.NoAccount)
  }

  it should "bind by name a profile an identity provider's password grant verified" in {
    // The provider proved the name, not a row: the realm rule binds the row that holds it now.
    val w    = World()
    val next = w.signIn.withPassword(requestFor(), "acme", "alice") {
      w.rows = RbacUser("u-alice-2", Some("acme"), "alice", "user") ::
        w.rows.filterNot(_.id == "u-alice")
      Right(AuthenticatedProfile("alice", "user", Set.empty, Map.empty, "keycloak"))
    }
    signedOf(next.toOption.get).userId shouldBe "u-alice-2"
  }

  it should "answer a failed check as it is, binding nothing" in {
    val refused = Left(AuthFailure.InvalidCredentials("wrong password"))
    World().signIn.withPassword(requestFor(), "acme", "alice")(refused) shouldBe refused
  }

  it should "send an untrusted client back too: the user typed their password" in {
    val signIn = World(settings = Untrusted).signIn
    deniedWith(viaPassword(signIn, requestFor(), "acme", db("off")), AuthorizeError.NoAccount)
    deniedWith(
      viaPassword(signIn, requestFor("sso"), "sso", db("dave")),
      AuthorizeError.SignInChanged
    )
    deniedWith(viaPassword(signIn, requestFor(), "acme", db(LongName)), AuthorizeError.TooLarge)
  }

  it should "answer unavailable, checking no password, when the row cannot be looked up" in {
    val failing = new McpOAuthSignIn(
      Settings,
      codec,
      World().tenants,
      new McpOAuthUsers((_, _) => throw new IllegalStateException("pool exhausted"), _ => None)
    )
    var checked = false
    failing.withPassword(requestFor(), "acme", "alice") {
      checked = true
      Right(db("alice"))
    } shouldBe Left(AuthFailure.Unavailable)
    checked shouldBe false
  }

  "afterIdp" should "bind by user name, then by a verified email only" in {
    val signIn   = World().signIn
    val blob     = codec.signPending(requestFor("sso"))
    val verified = idp("carol", Map("email" -> "carol@example.com", "email_verified" -> "true"))
    signedOf(signIn.afterIdp("sso", verified, blob)).userId shouldBe "u-carol"
    val unverified = idp("carol", Map("email" -> "carol@example.com"))
    deniedWith(signIn.afterIdp("sso", unverified, blob), AuthorizeError.NoAccount)
    // A name that came from the email claim binds only when the email is verified.
    val fromEmail = idp("carol@example.com", Map("email" -> "carol@example.com"))
    deniedWith(signIn.afterIdp("sso", fromEmail, blob), AuthorizeError.NoAccount)
  }

  it should "bind the row of the user name, before any email's" in {
    val dave = idp("dave", Map("email" -> "carol@example.com", "email_verified" -> "true"))
    signedOf(
      World().signIn.afterIdp("sso", dave, codec.signPending(requestFor("sso")))
    ).userId shouldBe
      "u-dave"
  }

  it should "stop at a disabled row of the user name, never falling back to the email's" in {
    val erin = idp("erin", Map("email" -> "erin@example.com", "email_verified" -> "true"))
    deniedWith(
      World().signIn.afterIdp("sso", erin, codec.signPending(requestFor("sso"))),
      AuthorizeError.NoAccount
    )
  }

  it should "apply the unverified-email rule whatever the profile's authMethod reads" in {
    // An SSO profile's authMethod is its issuer's host, which a tenant admin picks: an identity
    // provider at host "database" gets no exemption from the rule.
    val atDatabase = AuthenticatedProfile(
      "carol@example.com",
      "user",
      Set.empty,
      Map("email" -> "carol@example.com"),
      DatabaseAuthenticator.AuthMethod
    )
    deniedWith(
      World().signIn.afterIdp("sso", atDatabase, codec.signPending(requestFor("sso"))),
      AuthorizeError.NoAccount
    )
  }

  it should "refuse a tenant whose sign-in changed, closed or vanished since the request" in {
    val blob            = codec.signPending(requestFor("sso"))
    def after(w: World) = w.signIn.afterIdp("sso", idp("dave"), blob)
    signedOf(after(World())).userId shouldBe "u-dave"
    deniedWith(
      after(World(modes = Modes + ("sso" -> Right(ManagementAuthMode.Db)))),
      AuthorizeError.SignInChanged
    )
    deniedWith(after(World(disabled = Set("sso"))), AuthorizeError.TenantClosed)
    deniedWith(after(World(optedOut = Set("sso"))), AuthorizeError.TenantClosed)
    deniedWith(after(World(modes = Modes - "sso")), AuthorizeError.TenantNotFound)
    deniedWith(
      after(World(modes = Modes + ("sso" -> Left(ModeError.MisconfiguredOidc)))),
      AuthorizeError.SignInNotConfigured
    )
  }

  it should "answer a page, never a redirect, for a blob it cannot trust" in {
    val signIn = World().signIn
    signIn.afterIdp("acme", idp("alice"), "garbage").location shouldBe
      "/oauth/error?reason=invalid"
    signIn.afterIdp("globex", idp("alice"), codec.signPending(requestFor())).location shouldBe
      "/oauth/error?reason=invalid"
    signIn.idpFailed("garbage").location shouldBe "/oauth/error?reason=invalid"
  }

  "idpFailed" should "send the client back with access_denied" in
    deniedWith(
      World().signIn.idpFailed(codec.signPending(requestFor())),
      AuthorizeError.IdpFailed
    )

  "afterIdp, idpFailed and refused" should "answer a client the allow-list does not list with this server's page" in {
    // The provider may sign a user in with no click: nothing before the consent page sends an
    // untrusted client's redirect URI a visitor.
    val blob            = codec.signPending(requestFor("sso"))
    def after(w: World) = w.signIn.afterIdp("sso", idp("dave"), blob)
    pageFor(
      World(settings = Untrusted).signIn.afterIdp("sso", idp("nobody"), blob),
      AuthorizeError.NoAccount
    )
    pageFor(
      after(World(settings = Untrusted, modes = Modes + ("sso" -> Right(ManagementAuthMode.Db)))),
      AuthorizeError.SignInChanged
    )
    pageFor(after(World(settings = Untrusted, optedOut = Set("sso"))), AuthorizeError.TenantClosed)
    pageFor(
      after(World(settings = Untrusted, modes = Modes - "sso")),
      AuthorizeError.TenantNotFound
    )
    pageFor(
      World(settings = Untrusted).signIn.afterIdp("sso", idp(LongName), blob),
      AuthorizeError.TooLarge
    )
    pageFor(World(settings = Untrusted).signIn.idpFailed(blob), AuthorizeError.IdpFailed)
    pageFor(
      World(settings = Untrusted).signIn.refused(blob, AuthorizeError.SignInNotConfigured),
      AuthorizeError.SignInNotConfigured
    )
    // A row that binds still reaches the consent page, whose click is the user's.
    signedOf(after(World(settings = Untrusted))).userId shouldBe "u-dave"
  }

  it should "send a listed client back with the same refusals" in {
    val blob = codec.signPending(requestFor("sso"))
    deniedWith(World().signIn.afterIdp("sso", idp("nobody"), blob), AuthorizeError.NoAccount)
    deniedWith(World().signIn.afterIdp("sso", idp(LongName), blob), AuthorizeError.TooLarge)
  }

  "McpOAuthConsentAudit" should "record approve and deny with the client and the access" in {
    val recorded     = new RecordingTelemetryStore
    val audit        = new McpOAuthConsentAudit(new AuditRecorder(recorded, _ => None))
    val cookieDigest = McpOAuthCookie.digestOf(McpOAuthRequestCodec.freshNonce())
    val signed       = SignedIn(requestFor(), "u-alice", "alice", "acme", cookieDigest)
    audit.denied(signed, "RO")
    val deny = recorded.events.find(_.action == "auth.oauth.deny").get
    (deny.actor, deny.tenant, deny.outcome) shouldBe ("alice", Some("acme"), "ok")
    deny.detail shouldBe Map("clientId" -> signed.request.clientId, "access" -> "RO")
    deny.detail.values.mkString should not include cookieDigest
    deny.target shouldBe None
    val grant = OAuthGrantStore.Grant(
      "g-1",
      "u-alice",
      "alice",
      "acme",
      signed.request.clientId,
      "claude.ai",
      Some("Claude"),
      Redirect,
      "/mcp/t/acme",
      "RW",
      Instant.now(),
      None,
      None,
      None,
      None,
      live = true
    )
    audit.approved(grant)
    val approve = recorded.events.find(_.action == "auth.oauth.approve").get
    (approve.actor, approve.tenant, approve.outcome) shouldBe ("alice", Some("acme"), "ok")
    (approve.target, approve.patId) shouldBe (Some("g-1"), Some("g-1"))
    approve.detail shouldBe Map("clientId" -> grant.clientId, "access" -> "RW")
  }
