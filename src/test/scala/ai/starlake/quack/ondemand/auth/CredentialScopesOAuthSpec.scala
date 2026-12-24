package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.mcp.oauth.McpOAuthAuthenticator
import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.state.RbacUser
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

/** An OAuth access token (issue #496) resolves in MCP's view only (Q13). */
class CredentialScopesOAuthSpec extends AnyFlatSpec with Matchers:

  private val Token = "qod_oat_alice"

  private val session = McpOAuthAuthenticator.sessionFor(
    PatPrincipal(
      user = RbacUser(id = "u-1", tenant = Some("acme"), username = "alice", kind = "user"),
      patId = "oag-" + "1" * 32,
      scope = SessionScope(superuser = false, manageableTenants = Set.empty),
      isAdmin = false,
      restriction = McpOAuthAuthenticator.restrictionOf("RO", Instant.parse("2030-01-01T00:00:00Z"))
    )
  )

  private val scopes = new CredentialScopes(
    new SessionTokenStore(),
    None,
    _ => None,
    TestAccounts.everyone(),
    oauthSessionOf = t => Option.when(t == Token)(session)
  )

  "an OAuth access token" should "resolve in MCP's view" in {
    scopes.mcpSessionOf(Token).map(_.profile.username) shouldBe Some("alice")
  }

  it should "resolve nowhere in the management API's view" in {
    scopes.sessionOf(Token) shouldBe None
    scopes.platformCallerOf(Some(Token)) shouldBe None
  }
