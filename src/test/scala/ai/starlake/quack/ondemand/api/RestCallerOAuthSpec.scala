package ai.starlake.quack.ondemand.api

import ai.starlake.quack.mcp.oauth.McpOAuthAuthenticator
import ai.starlake.quack.ondemand.auth.{PatPrincipal, SessionScope}
import ai.starlake.quack.ondemand.state.RbacUser
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

class RestCallerOAuthSpec extends AnyFlatSpec with Matchers:

  private val Token = "qod_oat_alice"
  private val p     = PatPrincipal(
    user = RbacUser(id = "u-1", tenant = Some("acme"), username = "alice", kind = "user"),
    patId = "oag-" + "1" * 32,
    scope = SessionScope(superuser = false, manageableTenants = Set.empty),
    isAdmin = false,
    restriction = McpOAuthAuthenticator.restrictionOf("RW", Instant.parse("2030-01-01T00:00:00Z"))
  )

  "an OAuth access token" should "run as its owner, under its grant's ceiling and id" in {
    val caller = RestCaller(oauthOf = t => Option.when(t == Token)(p))
    val exec   = caller("mcp-x", Some(Token)).toOption.get
    exec.patId shouldBe Some(p.patId)
    exec.superuserAdmissible shouldBe false
    exec.restriction.verbCeiling shouldBe Some("RW")
  }

  it should "be refused with no OAuth lookup wired" in {
    RestCaller()("mcp-x", Some(Token)).isLeft shouldBe true
  }
