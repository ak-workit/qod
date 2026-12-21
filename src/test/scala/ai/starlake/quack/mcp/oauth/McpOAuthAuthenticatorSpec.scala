package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.ondemand.state.OAuthGrantStore.{Access, Grant}
import ai.starlake.quack.ondemand.state.RbacUser
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

class McpOAuthAuthenticatorSpec extends AnyFlatSpec with Matchers:

  private val Expires  = Instant.parse("2030-01-01T00:00:00Z")
  private val Resource = "https://qod.example.com/mcp/t/acme"
  private val Token    = "qod_oat_alice"

  private def grant(ceiling: String) = Grant(
    id = "oag-" + "1" * 32,
    userId = "u-1",
    username = "alice",
    tenant = "acme",
    clientId = "https://claude.ai/oauth/mcp-oauth-client-metadata",
    clientHost = "claude.ai",
    clientName = Some("Claude"),
    redirectUri = "https://claude.ai/api/mcp/auth_callback",
    resource = Resource,
    verbCeiling = ceiling,
    createdAt = Instant.parse("2026-12-21T00:00:00Z"),
    lastUsedAt = None,
    capAt = None,
    revokedAt = None,
    revokedReason = None,
    live = true
  )

  private val alice =
    RbacUser(id = "u-1", tenant = Some("acme"), username = "alice", kind = "admin")

  private def auth(
      ceiling: String = "RO",
      user: Option[RbacUser] = Some(alice),
      disabled: Set[String] = Set.empty,
      asked: collection.mutable.Buffer[String] = collection.mutable.Buffer.empty
  ) =
    new McpOAuthAuthenticator(
      admitAccess = { (t, r) =>
        asked += r
        Option.when(t == Token && r == Resource)(Access(grant(ceiling), Expires))
      },
      peekAccess = t => Option.when(t == Token)(Access(grant(ceiling), Expires)),
      userById = id => user.filter(_.id == id),
      tenantDisabled = disabled.contains
    )

  "admit" should "give the owner's tenant scope, the grant's ceiling and no admin standing" in {
    val p = auth().admit(Token, Resource).get
    p.user.username shouldBe "alice"
    p.patId shouldBe grant("RO").id
    p.isAdmin shouldBe false
    p.scope.superuser shouldBe false
    p.scope.manageableTenants shouldBe empty
    p.restriction.verbCeiling shouldBe Some("RO")
    p.restriction.dropAdmin shouldBe true
    p.restriction.dropsAdmin shouldBe true
    p.restriction.expiresAt shouldBe Some(Expires)
    p.restriction.readOnly shouldBe true
    auth(ceiling = "RW").admit(Token, Resource).get.restriction.readOnly shouldBe false
  }

  it should "pass the request's MCP URL to the store, and resolve none elsewhere" in {
    val asked = collection.mutable.Buffer.empty[String]
    auth(asked = asked).admit(Token, "https://qod.example.com/mcp") shouldBe None
    asked.toList shouldBe List("https://qod.example.com/mcp")
  }

  it should "refuse a disabled owner, an owner of another tenant and a disabled tenant" in {
    auth(user = Some(alice.copy(enabled = false))).admit(Token, Resource) shouldBe None
    auth(user = Some(alice.copy(tenant = Some("globex")))).admit(Token, Resource) shouldBe None
    auth(user = None).admit(Token, Resource) shouldBe None
    auth(disabled = Set("acme")).admit(Token, Resource) shouldBe None
  }

  "sessionOf" should "be a tenant user's session, read-only at RO, the grant's id as its token" in {
    val s = auth().sessionOf(Token).get
    s.profile.username shouldBe "alice"
    s.profile.role shouldBe "user"
    s.profile.tenant shouldBe Some("acme")
    s.profile.authMethod shouldBe McpOAuthAuthenticator.AuthMethod
    s.scope.superuser shouldBe false
    s.readOnly shouldBe true
    s.pat.map(_.id) shouldBe Some(grant("RO").id)
    auth().sessionOf("qod_oat_other") shouldBe None
  }
