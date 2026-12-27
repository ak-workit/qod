package ai.starlake.quack.boot

import ai.starlake.quack.{McpConfig, McpOAuthConfig}
import org.scalatest.EitherValues
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class BootPreflightMcpOAuthSpec extends AnyFlatSpec with Matchers with EitherValues:

  private val On = McpConfig(oauth = McpOAuthConfig(enabled = true))

  "checkMcpOAuth" should "pass while OAuth is off, whatever the base URL" in {
    BootPreflight.checkMcpOAuth(McpConfig(), "") shouldBe Right(())
  }

  it should "pass with OAuth on and an https origin" in {
    BootPreflight.checkMcpOAuth(On, "https://qod.example.com") shouldBe Right(())
  }

  it should "refuse OAuth on with no public base URL, naming the setting" in {
    BootPreflight.checkMcpOAuth(On, "").left.value should include(
      "QOD_MGMT_PUBLIC_BASE_URL"
    )
  }

  "checkMcpMaxResultBytes" should "refuse a limit under 1024, naming the setting" in {
    BootPreflight.checkMcpMaxResultBytes(McpConfig().maxResultBytes) shouldBe Right(())
    BootPreflight.checkMcpMaxResultBytes(1024) shouldBe Right(())
    for v <- List(-1L, 0L, 1023L) do
      BootPreflight.checkMcpMaxResultBytes(v).left.value should include("QOD_MCP_MAX_RESULT_BYTES")
  }

  "mcpOAuthLine" should "name the issuer, the URL chat clients add and the allow-list" in {
    val open = ai.starlake.quack.mcp.oauth.McpOAuthSettings("https://qod.example.com", Nil)
    BootPreflight.mcpOAuthLine(open) shouldBe
      "MCP OAuth: on, issuer https://qod.example.com; chat clients add " +
      "https://qod.example.com/mcp/t/<tenant id>; any client may ask, behind consent " +
      "(QOD_MCP_OAUTH_ALLOWED_CLIENTS is empty)"
    val listed = open.copy(allowedClients = List("https://claude.ai/a", "https://claude.ai/b"))
    BootPreflight.mcpOAuthLine(listed) should endWith(
      "; 2 allowed client IDs (QOD_MCP_OAUTH_ALLOWED_CLIENTS)"
    )
    BootPreflight.mcpOAuthLine(open.copy(allowedClients = List("https://claude.ai/a"))) should
      endWith("; 1 allowed client ID (QOD_MCP_OAUTH_ALLOWED_CLIENTS)")
  }
