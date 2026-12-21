package ai.starlake.quack.mcp.oauth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** Redirect URIs of the authorization endpoint (issue #496, Q23). */
class RedirectUrisSpec extends AnyFlatSpec with Matchers:

  "RedirectUris.usable" should "take https, loopback http and an app's own scheme" in
    List(
      "https://claude.ai/api/mcp/auth_callback",
      "https://chatgpt.com/connector_platform_oauth_redirect?x=1",
      "http://127.0.0.1:33418/callback",
      "http://[::1]:8080/cb",
      "http://localhost/callback",
      "cursor://anysphere.cursor-retrieval/oauth/callback"
    ).foreach(u => withClue(s"$u: ")(RedirectUris.usable(u) shouldBe true))

  it should "refuse plain http elsewhere, the browser's own schemes and malformed values" in
    List(
      "http://claude.ai/cb",
      "http://10.0.0.1/cb",
      "javascript:alert(1)",
      "data:text/html,x",
      "file:///etc/passwd",
      "about:blank",
      "HTTPS://claude.ai/cb",
      "https://claude.ai/cb#frag",
      "https://u:p@claude.ai/cb",
      "/relative/cb",
      "https://claude.ai/caf\u00e9",
      "https://claude.ai/a b",
      "https://claude.ai/" + "a" * RedirectUris.MaxChars
    ).foreach(u => withClue(s"$u: ")(RedirectUris.usable(u) shouldBe false))

  "RedirectUris.matches" should "compare as strings, but any port on the same loopback host" in {
    RedirectUris.matches("https://claude.ai/cb", "https://claude.ai/cb") shouldBe true
    RedirectUris.matches("https://claude.ai/cb", "https://claude.ai/cb/") shouldBe false
    RedirectUris.matches("https://claude.ai:8443/cb", "https://claude.ai/cb") shouldBe false
    RedirectUris.matches("http://127.0.0.1:51234/cb", "http://127.0.0.1/cb") shouldBe true
    RedirectUris.matches("http://127.0.0.1:51234/cb", "http://127.0.0.1:3000/cb") shouldBe true
    RedirectUris.matches("http://[::1]:51234/cb", "http://[::1]/cb") shouldBe true
    RedirectUris.matches("http://localhost:51234/cb", "http://localhost/cb") shouldBe true
    RedirectUris.matches("http://localhost:51234/cb", "http://127.0.0.1/cb") shouldBe false
    RedirectUris.matches("http://127.0.0.1:51234/other", "http://127.0.0.1/cb") shouldBe false
    RedirectUris.matches("http://127.0.0.1:5/cb?a=1", "http://127.0.0.1/cb?a=2") shouldBe false
    RedirectUris.matches("http://evil.example:5/cb", "http://evil.example/cb") shouldBe false
  }

  it should "never take another port for https, nor http for https" in {
    RedirectUris.matches("https://127.0.0.1:5/cb", "https://127.0.0.1/cb") shouldBe false
    RedirectUris.matches("https://localhost:5/cb", "https://localhost:6/cb") shouldBe false
    RedirectUris.matches("http://127.0.0.1:5/cb", "https://127.0.0.1/cb") shouldBe false
    RedirectUris.matches("https://127.0.0.1:5/cb", "http://127.0.0.1/cb") shouldBe false
    RedirectUris.matches("http://127.0.0.1/cb", "https://127.0.0.1/cb") shouldBe false
  }

  "RedirectUris.cspSource" should "name the redirect URI's origin" in {
    RedirectUris.cspSource("https://claude.ai/api/mcp/auth_callback") shouldBe "https://claude.ai"
    RedirectUris.cspSource("http://127.0.0.1:33418/cb") shouldBe "http://127.0.0.1:33418"
    RedirectUris.cspSource("cursor://anysphere.cursor-retrieval/cb") shouldBe "cursor:"
  }

  "RedirectUris.formActionSource" should "name an app's own scheme and no http(s) origin" in {
    List(
      "https://claude.ai/cb",
      "https://claude.ai/api/mcp/auth_callback",
      "http://127.0.0.1:3000/cb",
      "http://localhost:3000/cb",
      "http://[::1]:3000/cb",
      "https://192.0.2.10/cb"
    ).foreach(u => withClue(s"$u: ")(RedirectUris.formActionSource(u) shouldBe None))
    RedirectUris.formActionSource("cursor://cb") shouldBe Some("cursor:")
    RedirectUris.formActionSource("cursor://anysphere.cursor-retrieval/cb") shouldBe
      Some("cursor:")
  }

  "RedirectUris.withParams" should "encode each value and join an existing query" in {
    RedirectUris.withParams(
      "https://c.example/cb",
      List("error" -> "a b", "state" -> "x&y")
    ) shouldBe
      "https://c.example/cb?error=a%20b&state=x%26y"
    RedirectUris.withParams("https://c.example/cb?k=v", List("code" -> "c1")) shouldBe
      "https://c.example/cb?k=v&code=c1"
  }
