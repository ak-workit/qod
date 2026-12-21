package ai.starlake.quack.mcp.oauth

import org.scalatest.EitherValues
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** The query of `GET /oauth/authorize` (issue #496): what step 1 refuses with a page and step 2
  * with a redirect, in the spec's order.
  */
class AuthorizeQuerySpec extends AnyFlatSpec with Matchers with EitherValues:

  private val Settings      = McpOAuthSettings("https://qod.example.com", Nil)
  private val ClientId      = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  private val Callback      = "https://claude.ai/api/mcp/auth_callback"
  private val CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

  private val good: AuthorizeQuery.Pairs = Vector(
    "response_type"         -> Some("code"),
    "client_id"             -> Some(ClientId),
    "redirect_uri"          -> Some(Callback),
    "code_challenge"        -> Some(CodeChallenge),
    "code_challenge_method" -> Some("S256"),
    "state"                 -> Some("st-1"),
    "scope"                 -> Some("anything")
  )

  private def without(name: String)        = good.filterNot(_._1 == name)
  private def set(name: String, v: String) = without(name) :+ (name -> Some(v))

  "AuthorizeQuery.client" should "read the client and its redirect URI" in {
    AuthorizeQuery.client(good, Settings).value shouldBe
      AuthorizeQuery.ClientPart(ClientId, Some(Callback))
  }

  it should "read a missing or empty redirect URI as none (OAuth 2.1 4.1.1, RFC 6749 3.1)" in {
    AuthorizeQuery.client(without("redirect_uri"), Settings).value shouldBe
      AuthorizeQuery.ClientPart(ClientId, None)
    AuthorizeQuery.client(set("redirect_uri", ""), Settings).value shouldBe
      AuthorizeQuery.ClientPart(ClientId, None)
    AuthorizeQuery
      .client(without("redirect_uri") :+ ("redirect_uri" -> None), Settings)
      .value shouldBe AuthorizeQuery.ClientPart(ClientId, None)
  }

  it should "answer a page for a missing, empty or repeated client or a repeated redirect URI" in {
    import AuthorizeQuery.PageError.*
    AuthorizeQuery.client(without("client_id"), Settings).left.value shouldBe Client
    AuthorizeQuery.client(set("client_id", ""), Settings).left.value shouldBe Client
    AuthorizeQuery.client(good :+ ("client_id" -> Some(ClientId)), Settings).left.value shouldBe
      Client
    AuthorizeQuery.client(good :+ ("redirect_uri" -> Some(Callback)), Settings).left.value shouldBe
      Redirect
    AuthorizeQuery.client(good :+ ("redirect_uri" -> Some("")), Settings).left.value shouldBe
      Redirect
    AuthorizeQuery.client(set("redirect_uri", Callback + "\u0000"), Settings).left.value shouldBe
      Redirect
  }

  it should "refuse a client the settings do not admit and an unusable redirect URI" in {
    import AuthorizeQuery.PageError.*
    AuthorizeQuery.client(set("client_id", "https://10.0.0.1/x"), Settings).left.value shouldBe
      ClientNotAllowed
    val listed = McpOAuthSettings("https://qod.example.com", List("https://chatgpt.com/c.json"))
    AuthorizeQuery.client(good, listed).left.value shouldBe ClientNotAllowed
    AuthorizeQuery.client(set("redirect_uri", "javascript:alert(1)"), Settings).left.value shouldBe
      RedirectUnusable
  }

  "AuthorizeQuery.redirectOf" should "use a sent redirect URI only when the document lists it" in {
    val sent = AuthorizeQuery.ClientPart(ClientId, Some(Callback))
    AuthorizeQuery.redirectOf(sent, List("https://claude.ai/other", Callback)).value shouldBe
      Callback
    AuthorizeQuery.redirectOf(sent, List("https://claude.ai/other")).left.value shouldBe
      AuthorizeQuery.PageError.RedirectUnregistered
    val loopback = AuthorizeQuery.ClientPart(ClientId, Some("http://127.0.0.1:51234/cb"))
    AuthorizeQuery.redirectOf(loopback, List("http://127.0.0.1/cb")).value shouldBe
      "http://127.0.0.1:51234/cb"
  }

  it should "refuse a sent redirect URI that is not usable, even one the document lists" in {
    val script = AuthorizeQuery.ClientPart(ClientId, Some("javascript:alert(1)"))
    AuthorizeQuery.redirectOf(script, List("javascript:alert(1)")).left.value shouldBe
      AuthorizeQuery.PageError.RedirectUnusable
  }

  it should "take the document's only usable entry when none is sent, never one of many" in {
    val none = AuthorizeQuery.ClientPart(ClientId, None)
    AuthorizeQuery.redirectOf(none, List(Callback)).value shouldBe Callback
    AuthorizeQuery.redirectOf(none, List("javascript:alert(1)")).left.value shouldBe
      AuthorizeQuery.PageError.RedirectUnusable
    AuthorizeQuery.redirectOf(none, List(Callback, "https://claude.ai/other")).left.value shouldBe
      AuthorizeQuery.PageError.RedirectRequired
    AuthorizeQuery.redirectOf(none, Nil).left.value shouldBe
      AuthorizeQuery.PageError.Metadata(ClientMetadata.BadRedirectUris)
  }

  it should "count a document listing its one redirect URI twice as listing one" in {
    val none = AuthorizeQuery.ClientPart(ClientId, None)
    AuthorizeQuery.redirectOf(none, List(Callback, Callback)).value shouldBe Callback
  }

  "AuthorizeQuery.request" should "read a bare request as the bare MCP URL" in {
    AuthorizeQuery.request(good, Settings).value shouldBe
      AuthorizeQuery.Request(CodeChallenge, McpResource.Bare, Some("st-1"))
  }

  it should "read a request that names no redirect URI (OAuth 2.1 4.1.1)" in {
    AuthorizeQuery.request(without("redirect_uri"), Settings).value shouldBe
      AuthorizeQuery.Request(CodeChallenge, McpResource.Bare, Some("st-1"))
  }

  it should "read a resource of this issuer only" in {
    AuthorizeQuery
      .request(set("resource", "https://qod.example.com/mcp"), Settings)
      .value
      .resource shouldBe McpResource.Bare
    AuthorizeQuery
      .request(set("resource", "https://qod.example.com/mcp/t/acme"), Settings)
      .value
      .resource shouldBe McpResource.Tenant("acme")
    List(
      "https://evil.example.com/mcp",
      "https://qod.example.com/mcp/",
      "https://qod.example.com/mcp/t/ACME",
      "https://qod.example.com/mcp/t/acme?x=1",
      "https://qod.example.com.evil.example/mcp",
      "https://qod.example.com/other"
    ).foreach(r =>
      withClue(s"$r: ")(
        AuthorizeQuery.request(set("resource", r), Settings).left.value shouldBe
          AuthorizeError.Resource
      )
    )
  }

  it should "refuse each broken rule with its error" in {
    import AuthorizeError.*
    AuthorizeQuery
      .request(good :+ ("state" -> Some("again")), Settings)
      .left
      .value shouldBe Repeated
    AuthorizeQuery.request(good :+ ("scope" -> Some("x")), Settings).left.value shouldBe Repeated
    AuthorizeQuery.request(without("response_type"), Settings).left.value shouldBe NoResponseType
    AuthorizeQuery.request(set("response_type", "token"), Settings).left.value shouldBe ResponseType
    AuthorizeQuery.request(set("code_challenge_method", "plain"), Settings).left.value shouldBe
      ChallengeMethod
    AuthorizeQuery.request(without("code_challenge_method"), Settings).left.value shouldBe
      ChallengeMethod
    List("a" * 42, "a" * 129, CodeChallenge.dropRight(1) + "+").foreach(c =>
      AuthorizeQuery.request(set("code_challenge", c), Settings).left.value shouldBe Challenge
    )
    AuthorizeQuery.request(set("state", "s" * 513), Settings).left.value shouldBe StateTooLong
    AuthorizeQuery.request(set("state", "a\u0000b"), Settings).left.value shouldBe ControlCharacter
  }

  "AuthorizeQuery.stateOf" should "give the client's state only when it was sent once" in {
    AuthorizeQuery.stateOf(good) shouldBe Some("st-1")
    AuthorizeQuery.stateOf(good :+ ("state" -> Some("again"))) shouldBe None
    AuthorizeQuery.stateOf(without("state")) shouldBe None
  }

  "McpOAuthRedirects" should "carry the error, its fixed description, the state and iss" in {
    McpOAuthRedirects.error(
      Callback,
      AuthorizeError.ResponseType,
      Some("st-1"),
      Settings.issuer
    ) shouldBe
      s"$Callback?error=unsupported_response_type" +
      "&error_description=only%20the%20code%20response%20type%20is%20supported" +
      "&state=st-1&iss=https%3A%2F%2Fqod.example.com"
    McpOAuthRedirects.code(Callback, "qod_oac_x", None, Settings.issuer) shouldBe
      s"$Callback?code=qod_oac_x&iss=https%3A%2F%2Fqod.example.com"
  }

  "AuthorizeError" should "hold only descriptions RFC 6749 allows" in
    AuthorizeError.values.foreach(e =>
      withClue(s"$e: ")(
        e.description.forall(c => c >= ' ' && c <= '~' && c != '"' && c != '\\') shouldBe true
      )
    )
