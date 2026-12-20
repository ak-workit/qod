package ai.starlake.quack

import ai.starlake.quack.ondemand.api.ConfigRegistry
import com.typesafe.config.{ConfigFactory, ConfigResolveOptions}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import pureconfig.ConfigSource

class McpOAuthConfigSpec extends AnyFlatSpec with Matchers:
  import Main.given

  private def load(env: Map[String, String] = Map.empty): ManagerConfig =
    val overlay = ConfigFactory.parseString(env.map((k, v) => s"$k = \"$v\"").mkString("\n"))
    val conf    = overlay
      .withFallback(ConfigFactory.parseResources("application.conf"))
      .resolve(ConfigResolveOptions.noSystem())
    ConfigSource.fromConfig(conf).at("quack-on-demand").loadOrThrow[ManagerConfig]

  "mcp.oauth" should "be off with an empty allow-list by default" in {
    load().mcp.oauth shouldBe McpOAuthConfig(enabled = false, allowedClients = "")
  }

  it should "take QOD_MCP_OAUTH_ENABLED and QOD_MCP_OAUTH_ALLOWED_CLIENTS" in {
    val c = load(
      Map(
        "QOD_MCP_OAUTH_ENABLED"         -> "true",
        "QOD_MCP_OAUTH_ALLOWED_CLIENTS" -> "https://claude.ai/oauth/mcp-oauth-client-metadata"
      )
    ).mcp.oauth
    c shouldBe McpOAuthConfig(
      enabled = true,
      allowedClients = "https://claude.ai/oauth/mcp-oauth-client-metadata"
    )
  }

  it should "be listed in the config registry under its env vars" in {
    val reg = ConfigRegistry.collect(List("quack-on-demand" -> classOf[ManagerConfig]))
    reg.find(_.path == "quack-on-demand.mcp.oauth.enabled").map(_.envVar) shouldBe
      Some("QOD_MCP_OAUTH_ENABLED")
    reg.find(_.path == "quack-on-demand.mcp.oauth.allowedClients").map(_.envVar) shouldBe
      Some("QOD_MCP_OAUTH_ALLOWED_CLIENTS")
  }
