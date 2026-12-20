package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.{McpConfig, McpOAuthConfig}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class McpOAuthSettingsSpec extends AnyFlatSpec with Matchers:

  private def cfg(oauth: Boolean = true, mcp: Boolean = true, clients: String = ""): McpConfig =
    McpConfig(enabled = mcp, oauth = McpOAuthConfig(enabled = oauth, allowedClients = clients))

  private val Origin = "https://qod.example.com"

  "McpOAuthSettings.from" should "be None while OAuth is off, whatever else is set" in {
    McpOAuthSettings.from(cfg(oauth = false), "") shouldBe Right(None)
    McpOAuthSettings.from(cfg(oauth = false), "ftp://x") shouldBe Right(None)
    McpOAuthSettings.from(cfg(oauth = false, clients = "nonsense"), "") shouldBe Right(None)
  }

  it should "take an https origin as the issuer, minus one trailing slash" in {
    McpOAuthSettings.from(cfg(), "https://qod.example.com/") shouldBe
      Right(Some(McpOAuthSettings("https://qod.example.com", Nil)))
    McpOAuthSettings.from(cfg(), " https://qod.example.com:8443 ") shouldBe
      Right(Some(McpOAuthSettings("https://qod.example.com:8443", Nil)))
  }

  it should "take an http origin on a loopback host, for local testing" in
    List("http://localhost:20900", "http://127.0.0.1:20900", "http://[::1]:20900").foreach { u =>
      withClue(s"$u: ") {
        McpOAuthSettings.from(cfg(), u).map(_.map(_.issuer)) shouldBe Right(Some(u))
      }
    }

  it should "refuse anything but an origin, naming both settings" in
    List(
      "",
      "http://qod.example.com",
      "http://127.0.0.1.example.com",
      "https://qod.example.com/quack",
      "https://qod.example.com//",
      "https://u:p@qod.example.com",
      "https://qod.example.com?x=1",
      "https://qod.example.com#f",
      "qod.example.com",
      "HTTPS://qod.example.com"
    ).foreach { u =>
      withClue(s"'$u': ") {
        val err = McpOAuthSettings.from(cfg(), u).left.toOption.get
        err should include("QOD_MGMT_PUBLIC_BASE_URL")
        err should include("QOD_MCP_OAUTH_ENABLED")
      }
    }

  it should "refuse OAuth while MCP is off" in {
    McpOAuthSettings.from(cfg(mcp = false), Origin).left.toOption.get should include(
      "QOD_MCP_ENABLED"
    )
  }

  it should "read the allow-list, trimmed, without empty or repeated entries" in {
    val raw = " https://claude.ai/oauth/mcp-oauth-client-metadata , " +
      "https://chatgpt.com/oauth/client.json,,https://chatgpt.com/oauth/client.json"
    McpOAuthSettings.from(cfg(clients = raw), Origin).map(_.map(_.allowedClients)) shouldBe
      Right(
        Some(
          List(
            "https://claude.ai/oauth/mcp-oauth-client-metadata",
            "https://chatgpt.com/oauth/client.json"
          )
        )
      )
  }

  it should "refuse an allow-list entry that is no client ID URL, naming it" in
    List(
      "http://claude.ai/x",
      "https://claude.ai",
      "https://claude.ai/",
      "https://claude.ai/a#f",
      "https://claude.ai/a?b=1",
      "https://u@claude.ai/a",
      "https://claude.ai/./a",
      "https://claude.ai/a/../b",
      "claude.ai/x"
    ).foreach { bad =>
      withClue(s"$bad: ") {
        val err = McpOAuthSettings.from(cfg(clients = bad), Origin).left.toOption.get
        err should include("QOD_MCP_OAUTH_ALLOWED_CLIENTS")
        err should include(bad)
      }
    }

  "ClientIdUrl.valid" should "take the clients' own client IDs" in
    List(
      "https://claude.ai/oauth/mcp-oauth-client-metadata",
      "https://claude.ai/oauth/claude-code-client-metadata",
      "https://chatgpt.com/oauth/client.json"
    ).foreach(id => withClue(s"$id: ")(ClientIdUrl.valid(id) shouldBe true))
