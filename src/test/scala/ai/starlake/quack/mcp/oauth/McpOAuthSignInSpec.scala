package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.auth.{AuthenticatedProfile, DatabaseAuthenticator}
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

  private val Settings = McpOAuthSettings("https://qod.example.com", Nil)
  private val codec    = new McpOAuthRequestCodec("test-secret")
  private val Redirect = "https://claude.ai/api/mcp/auth_callback"

  private val rows = List(
    RbacUser("u-alice", Some("acme"), "alice", "user"),
    RbacUser("u-admin", Some("acme"), "boss", "admin"),
    RbacUser("u-off", Some("acme"), "off", "user", enabled = false),
    RbacUser("u-mail", Some("acme"), "carol@example.com", "user"),
    RbacUser("u-bob", Some("globex"), "bob", "user")
  )
  private val users = new McpOAuthUsers(
    (t, n) => rows.find(r => r.tenant == t && r.username == n).map(_.id),
    id => rows.find(_.id == id)
  )

  private var modes: Map[String, Either[ModeError, ManagementAuthMode]] = Map(
    "acme"   -> Right(ManagementAuthMode.Db),
    "sso"    -> Right(ManagementAuthMode.Oidc),
    "broken" -> Left(ModeError.MisconfiguredOidc)
  )
  private var closed = Set.empty[String]

  private val tenants = new McpOAuthTenants(
    t => modes.getOrElse(t, Left(ModeError.TenantNotFound)),
    t => closed.contains(t),
    t => !closed.contains(t)
  )
  private val signIn = new McpOAuthSignIn(Settings, codec, tenants, users)

  private def pending(tenant: String = "acme") = PendingRequest(
    "https://claude.ai/oauth/mcp-oauth-client-metadata",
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

  private def blobOf(next: McpOAuthSignIn.Next): String =
    next.location should startWith(McpOAuthPages.ConsentPath + "?request=")
    URLDecoder.decode(next.location.substring(next.location.indexOf('=') + 1), UTF_8)

  private def signedOf(next: McpOAuthSignIn.Next): SignedIn =
    codec.signedIn(blobOf(next)).toOption.get

  "McpOAuthTenants.check" should "answer unknown, closed, misconfigured and open in that order" in {
    tenants.check("nobody") shouldBe TenantCheck.Unknown
    tenants.check("broken") shouldBe TenantCheck.Misconfigured
    tenants.check("acme") shouldBe TenantCheck.Open(ManagementAuthMode.Db)
    closed = Set("acme", "broken")
    tenants.check("acme") shouldBe TenantCheck.Closed
    tenants.check("broken") shouldBe TenantCheck.Closed
    closed = Set.empty
  }

  "afterPassword" should "bind the row the database verified, with a fresh cookie nonce" in {
    val next   = signIn.afterPassword(pending(), "acme", db("alice"))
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
    signedOf(signIn.afterPassword(pending(), "acme", db("boss"))).userId shouldBe "u-admin"
  }

  it should "send the client back with access_denied for a row that cannot bind" in
    List(db("off"), db("bob"), db("nobody"), db(" ")).foreach { p =>
      withClue(s"${p.username}: ") {
        val next = signIn.afterPassword(pending(), "acme", p)
        next.location should startWith(Redirect + "?error=access_denied")
        next.location should include("state=st-1")
        next.cookieNonce shouldBe None
      }
    }

  "afterIdp" should "bind by user name, then by a verified email only" in {
    val sso      = pending("sso")
    modes = modes + ("sso" -> Right(ManagementAuthMode.Oidc))
    val ssoUsers = new McpOAuthUsers(
      (t, n) => if t.contains("sso") && n == "carol@example.com" then Some("u-carol") else None,
      id =>
        Option.when(id == "u-carol")(RbacUser("u-carol", Some("sso"), "carol@example.com", "user"))
    )
    val s        = new McpOAuthSignIn(Settings, codec, tenants, ssoUsers)
    val verified = idp("carol", Map("email" -> "carol@example.com", "email_verified" -> "true"))
    signedOf(s.afterIdp("sso", verified, codec.signPending(sso))).userId shouldBe "u-carol"
    val unverified = idp("carol", Map("email" -> "carol@example.com"))
    s.afterIdp("sso", unverified, codec.signPending(sso)).location should include("access_denied")
    // A name that came from the email claim binds only when the email is verified.
    val fromEmail = idp("carol@example.com", Map("email" -> "carol@example.com"))
    s.afterIdp("sso", fromEmail, codec.signPending(sso)).location should include("access_denied")
  }

  it should "refuse a tenant whose sign-in changed, closed or vanished since the request" in {
    val sso = codec.signPending(pending("sso"))
    modes = modes + ("sso" -> Right(ManagementAuthMode.Db))
    signIn.afterIdp("sso", idp("carol"), sso).location should include(
      RedirectUris.encoded(AuthorizeError.SignInChanged.description)
    )
    modes = modes + ("sso" -> Right(ManagementAuthMode.Oidc))
    closed = Set("sso")
    signIn.afterIdp("sso", idp("carol"), sso).location should include(
      RedirectUris.encoded(AuthorizeError.TenantClosed.description)
    )
    closed = Set.empty
    modes = modes - "sso"
    signIn.afterIdp("sso", idp("carol"), sso).location should include(
      RedirectUris.encoded(AuthorizeError.TenantNotFound.description)
    )
    modes = modes + ("sso" -> Right(ManagementAuthMode.Oidc))
  }

  it should "answer a page, never a redirect, for a blob it cannot trust" in {
    signIn.afterIdp("acme", idp("alice"), "garbage").location shouldBe
      "/oauth/error?reason=invalid"
    signIn.afterIdp("globex", idp("alice"), codec.signPending(pending())).location shouldBe
      "/oauth/error?reason=invalid"
    signIn.idpFailed("garbage").location shouldBe "/oauth/error?reason=invalid"
  }

  "idpFailed" should "send the client back with access_denied" in {
    signIn.idpFailed(codec.signPending(pending())).location should startWith(
      Redirect + "?error=access_denied"
    )
  }

  "McpOAuthConsentAudit" should "record approve and deny with the client and the access" in {
    val recorded = new RecordingTelemetryStore
    val audit    = new McpOAuthConsentAudit(new AuditRecorder(recorded, _ => None))
    val signed   = SignedIn(pending(), "u-alice", "alice", "acme", "zz-cookie-nonce")
    audit.denied(signed, "RO")
    val deny = recorded.events.find(_.action == "auth.oauth.deny").get
    (deny.actor, deny.tenant, deny.outcome) shouldBe ("alice", Some("acme"), "ok")
    deny.detail shouldBe Map("clientId" -> signed.request.clientId, "access" -> "RO")
    deny.detail.values.mkString should not include "zz-cookie-nonce"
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
