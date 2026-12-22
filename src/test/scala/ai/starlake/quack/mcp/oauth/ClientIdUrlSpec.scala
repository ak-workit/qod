package ai.starlake.quack.mcp.oauth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** The one client ID rule of the authorization endpoint, the token endpoint and the allow-list
  * (issue #496): what a fetch may follow and a string comparison may trust.
  */
class ClientIdUrlSpec extends AnyFlatSpec with Matchers:

  "ClientIdUrl.valid" should "refuse every escape, a NUL, a slash and a letter alike" in
    List(
      "https://claude.ai/%61",
      "https://claude.ai/a%2fb",
      "https://claude.ai/a%2Fb",
      "https://claude.ai/a%00",
      "https://claude.ai/a/%2e%2e/b",
      "https://claude.ai/%"
    ).foreach(id => withClue(s"$id: ")(ClientIdUrl.valid(id) shouldBe false))

  it should "refuse anything but printable ASCII" in
    List(
      "https://cl\u0430ude.ai/x",
      "https://claude.ai/\u202ex",
      "https://claude.ai/a b",
      "https://claude.ai/a\tb",
      "https://claude.ai/caf\u00e9"
    ).foreach(id => withClue(s"$id: ")(ClientIdUrl.valid(id) shouldBe false))

  it should "refuse an IP address and a single-label host" in
    List(
      "https://127.0.0.1/x",
      "https://10.0.0.1/x",
      "https://8.8.8.8/x",
      "https://[::1]/x",
      "https://[2001:db8::1]/x",
      "https://localhost/x",
      "https://intranet/x",
      "https://a.123/x",
      "https://-a.example.com/x",
      "https://a-.example.com/x",
      "https://a_b.example.com/x"
    ).foreach(id => withClue(s"$id: ")(ClientIdUrl.valid(id) shouldBe false))

  it should "refuse a client ID longer than 512 characters" in {
    val base = "https://claude.ai/"
    ClientIdUrl.valid(base + "a" * (ClientIdUrl.MaxChars - base.length)) shouldBe true
    ClientIdUrl.valid(base + "a" * (ClientIdUrl.MaxChars - base.length + 1)) shouldBe false
  }

  it should "keep taking the clients' own client IDs" in
    List(
      "https://claude.ai/oauth/mcp-oauth-client-metadata",
      "https://claude.ai/oauth/claude-code-client-metadata",
      "https://chatgpt.com/oauth/client.json",
      "https://clients.example.com:8443/meta.json",
      "https://a1.b-2.example.co/x/y/"
    ).foreach(id => withClue(s"$id: ")(ClientIdUrl.valid(id) shouldBe true))

  "ClientIdUrl.hostOf" should "give the host and port as written" in {
    ClientIdUrl.hostOf("https://claude.ai/oauth/x") shouldBe "claude.ai"
    ClientIdUrl.hostOf(
      "https://clients.example.com:8443/m.json"
    ) shouldBe "clients.example.com:8443"
  }
