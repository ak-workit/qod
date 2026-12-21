package ai.starlake.quack.mcp.oauth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class McpResourceSpec extends AnyFlatSpec with Matchers:

  "McpResource.tenant" should "take a lowercase tenant id" in {
    McpResource.tenant("acme") shouldBe Some(McpResource.Tenant("acme"))
    McpResource.tenant("acme_2") shouldBe Some(McpResource.Tenant("acme_2"))
    McpResource.tenant("a" * 128) shouldBe Some(McpResource.Tenant("a" * 128))
  }

  it should "refuse every other segment" in
    List("", "Acme", "_acme", "-acme", "ac.me", "ac/me", "acme ", "a" * 129).foreach { s =>
      withClue(s"'$s': ")(McpResource.tenant(s) shouldBe None)
    }

  "path" should "render the MCP URL path" in {
    McpResource.Bare.path shouldBe "/mcp"
    McpResource.Tenant("acme").path shouldBe "/mcp/t/acme"
  }

  "fromPath" should "read back what path renders, and nothing else" in {
    List(McpResource.Bare, McpResource.Tenant("acme")).foreach { r =>
      McpResource.fromPath(r.path) shouldBe Some(r)
    }
    List("/mcp/", "/mcp/t/", "/mcp/t/acme/", "/mcp/t/acme/x", "/api/mcp", "mcp", "/MCP").foreach {
      p => withClue(s"$p: ")(McpResource.fromPath(p) shouldBe None)
    }
  }
