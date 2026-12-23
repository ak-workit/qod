package ai.starlake.quack.mcp

import ai.starlake.quack.ondemand.state.RbacUser
import ai.starlake.quack.ondemand.auth.{PatPrincipal, SessionScope, TokenRestriction}
import io.circe.{Json, JsonObject}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** The tenant a tool call acts in ([[McpToolArgs.tenantOf]]). */
class McpToolArgsTenantSpec extends AnyFlatSpec with Matchers:

  private val acme: McpPrincipal = new McpPrincipal.Pat(
    PatPrincipal(
      user = RbacUser(id = "u1", tenant = Some("acme"), username = "ann", kind = "admin"),
      patId = "pat-1",
      scope = SessionScope(superuser = false, manageableTenants = Set("acme")),
      isAdmin = true,
      restriction = TokenRestriction.Unrestricted
    ),
    "qod_pat_fixture"
  )

  private def named(tenant: String): JsonObject = JsonObject("tenant" -> Json.fromString(tenant))

  "A tenant's token" should "act in its own tenant, named by its id in any letter case or not at all" in
    List(JsonObject.empty, named("acme"), named("ACME")).foreach { args =>
      withClue(s"$args: ")(McpToolArgs.tenantOf(acme, args) shouldBe Right("acme"))
    }

  it should "be refused any other tenant" in {
    McpToolArgs.tenantOf(acme, named("globex")).isLeft shouldBe true
  }
