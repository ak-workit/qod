package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.{McpConfig, McpOAuthConfig}
import org.scalatest.EitherValues
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class McpOAuthSettingsSpec extends AnyFlatSpec with Matchers with EitherValues:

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
    List(
      "http://localhost:20900",
      "http://127.0.0.1:20900",
      "http://[::1]:20900",
      "http://localhost"
    ).foreach { u =>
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
      "HTTPS://qod.example.com",
      "https://QOD.Example.com",
      "https://qod.example.com:443",
      "https://qod.example.com:",
      "https://qod.example.com:99999",
      "https://qod.example.com:0",
      "https://qod.example.com:08443",
      "https://qod.example.com.",
      "http://localhost:80",
      "http://[::2]:20900",
      "https:qod.example.com"
    ).foreach { u =>
      withClue(s"'$u': ") {
        val err = McpOAuthSettings.from(cfg(), u).left.value
        err should include("QOD_MGMT_PUBLIC_BASE_URL")
        err should include("QOD_MCP_OAUTH_ENABLED")
      }
    }

  it should "refuse OAuth while MCP is off" in {
    McpOAuthSettings.from(cfg(mcp = false), Origin).left.value should include("QOD_MCP_ENABLED")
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
      "https://claude.ai/./a",
      "https://claude.ai/a/../b",
      "claude.ai/x",
      "https://claude.ai/a/%2e%2e/b",
      "https://claude.ai/%2E/x",
      "https://claude.ai/a/.%2E/b",
      "https://claude.ai//",
      "https://claude.ai/a//b",
      "https://Claude.ai/x",
      "https://claude.ai./x",
      "https://claude.ai:443/x",
      "https://claude.ai:/x",
      "HTTPS://claude.ai/x"
    ).foreach { bad =>
      withClue(s"$bad: ") {
        val err = McpOAuthSettings.from(cfg(clients = bad), Origin).left.value
        err should include("QOD_MCP_OAUTH_ALLOWED_CLIENTS")
        err should include(bad)
      }
    }

  it should "never print a refused value holding @" in {
    val entry = McpOAuthSettings.from(cfg(clients = "https://u@claude.ai/a"), Origin).left.value
    entry should include("QOD_MCP_OAUTH_ALLOWED_CLIENTS")
    entry should include("a value holding '@' (not shown)")
    entry should not include "u@"
    List(
      "https://u:p@qod.example.com",
      "https://u:p@ss@qod.example.com",
      "https://u:p/ss@qod.example.com",
      "https://u:p?ss@qod.example.com",
      "https://u:p#ss@qod.example.com",
      "u:p@qod.example.com"
    ).foreach { base =>
      withClue(s"'$base': ") {
        val err = McpOAuthSettings.from(cfg(), base).left.value
        err should include("QOD_MGMT_PUBLIC_BASE_URL")
        err should include("a value holding '@' (not shown)")
        err should not include "u:p"
        err.replace("'@'", "") should not include "@"
      }
    }
  }

  "McpOAuthSettings.admitsClient" should "take a client ID URL, on the allow-list when one is set" in {
    val open = McpOAuthSettings("https://qod.example.com", Nil)
    open.admitsClient("https://claude.ai/oauth/x") shouldBe true
    open.admitsClient("https://127.0.0.1/x") shouldBe false
    val listed = McpOAuthSettings("https://qod.example.com", List("https://claude.ai/oauth/x"))
    listed.admitsClient("https://claude.ai/oauth/x") shouldBe true
    listed.admitsClient("https://chatgpt.com/oauth/client.json") shouldBe false
  }

  "McpOAuthSettings.trusts" should "hold only for a client a set allow-list lists" in {
    val open = McpOAuthSettings("https://qod.example.com", Nil)
    open.trusts("https://claude.ai/oauth/x") shouldBe false
    val listed = McpOAuthSettings("https://qod.example.com", List("https://claude.ai/oauth/x"))
    listed.trusts("https://claude.ai/oauth/x") shouldBe true
    listed.trusts("https://claude.ai/oauth/x/") shouldBe false
    listed.trusts("https://chatgpt.com/oauth/client.json") shouldBe false
  }

  "McpOAuthSettings.secureCookies" should "be off only on a plain-HTTP loopback issuer" in {
    McpOAuthSettings("https://qod.example.com", Nil).secureCookies shouldBe true
    McpOAuthSettings("http://127.0.0.1:20900", Nil).secureCookies shouldBe false
  }

  "ClientIdUrl.valid" should "take the clients' own client IDs" in
    List(
      "https://claude.ai/oauth/mcp-oauth-client-metadata",
      "https://claude.ai/oauth/claude-code-client-metadata",
      "https://chatgpt.com/oauth/client.json",
      "https://claude.ai/a/",
      "https://clients.example.com:8443/meta.json"
    ).foreach(id => withClue(s"$id: ")(ClientIdUrl.valid(id) shouldBe true))
