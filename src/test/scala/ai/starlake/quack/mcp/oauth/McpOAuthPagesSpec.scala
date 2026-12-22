package ai.starlake.quack.mcp.oauth

import cats.effect.unsafe.implicits.global
import org.http4s.{Response, Status}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

import java.nio.file.{Files, Paths}
import cats.effect.IO

/** The OAuth pages (issue #496): their security headers, no script, escaping, what the consent page
  * leads with, and the stylesheet's tokens against the console's.
  */
class McpOAuthPagesSpec extends AnyFlatSpec with Matchers:

  private def body(r: Response[IO]): String                         = r.as[String].unsafeRunSync()
  private def header(r: Response[IO], name: String): Option[String] =
    r.headers.get(CIString(name)).map(_.head.value)

  private val request = PendingRequest(
    "https://claude.ai/oauth/mcp-oauth-client-metadata",
    Some("<script>alert(1)</script> Claude"),
    "https://claude.ai/api/mcp/auth_callback",
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    Some("st"),
    "/mcp/t/acme",
    Some("acme"),
    "n",
    0L
  )
  private val signed = SignedIn(request, "u-1", "alice", "acme", "c")
  // An https redirect URI: its pages' form-action names this server alone.
  private val formTo = RedirectUris.formActionSource(request.redirectUri)

  private val pages = List(
    "error"    -> McpOAuthPages.error(Status.BadRequest, "x"),
    "tenant"   -> McpOAuthPages.tenant("blob", "claude.ai", None, formTo),
    "password" -> McpOAuthPages
      .password("blob", "claude.ai", "acme", None, Status.Ok, formTo, None),
    "consent"  -> McpOAuthPages.consent("blob", signed, formTo),
    "continue" -> McpOAuthPages.continueTo("https://idp.example.com/authorize?a=1&b=2"),
    "return"   -> McpOAuthPages.returnTo("http://[::1]:49152/cb?code=c&state=s", "claude.ai")
  )

  "every page" should "carry the security headers and no script" in
    pages.foreach { case (name, r) =>
      withClue(s"$name: ") {
        // no-transform: a proxy that rewrites HTML (Cloudflare's Email Address Obfuscation) must
        // leave the page as written, else the consent page's user reads "[email protected]".
        header(r, "Cache-Control") shouldBe Some("no-store, no-transform")
        header(r, "Referrer-Policy") shouldBe Some("no-referrer")
        header(r, "X-Frame-Options") shouldBe Some("DENY")
        header(r, "X-Content-Type-Options") shouldBe Some("nosniff")
        val csp = header(r, "Content-Security-Policy").get
        csp should include("default-src 'none'")
        csp should include("style-src 'self'")
        csp should include("frame-ancestors 'none'")
        csp should include("base-uri 'none'")
        csp should include("form-action 'self'")
        header(r, "Content-Type").get should startWith("text/html")
        body(r).toLowerCase should not include "<script"
        body(r) should include(McpOAuthPages.StylesheetPath)
      }
    }

  "a page with a form" should "post only to this server for every http(s) redirect URI" in {
    formTo shouldBe None
    List(
      "https://claude.ai/api/mcp/auth_callback",
      "http://127.0.0.1:49152/cb",
      "http://[::1]:49152/cb"
    ).foreach { uri =>
      val to     = RedirectUris.formActionSource(uri)
      val pinned = SignedIn(request.copy(redirectUri = uri), "u-1", "alice", "acme", "c")
      List(
        "tenant"   -> McpOAuthPages.tenant("blob", "claude.ai", None, to),
        "password" -> McpOAuthPages.password(
          "blob",
          "claude.ai",
          "acme",
          None,
          Status.Ok,
          to,
          None
        ),
        "consent" -> McpOAuthPages.consent("blob", pinned, to)
      ).foreach { case (name, r) =>
        withClue(s"$uri, $name: ") {
          val csp = header(r, "Content-Security-Policy").get
          csp should endWith("form-action 'self'")
          csp should not include RedirectUris.cspSource(uri)
        }
      }
    }
  }

  it should "post to this server and an app's own scheme for an app's redirect URI" in {
    val uri    = "cursor://anysphere.cursor-retrieval/cb"
    val to     = RedirectUris.formActionSource(uri)
    val pinned = SignedIn(request.copy(redirectUri = uri), "u-1", "alice", "acme", "c")
    List(
      "tenant"   -> McpOAuthPages.tenant("blob", "claude.ai", None, to),
      "password" -> McpOAuthPages.password("blob", "claude.ai", "acme", None, Status.Ok, to, None),
      "consent"  -> McpOAuthPages.consent("blob", pinned, to)
    ).foreach { case (name, r) =>
      withClue(s"$name: ") {
        header(r, "Content-Security-Policy").get should endWith("form-action 'self' cursor:")
      }
    }
  }

  "the consent page" should "lead with the client's host, escape its name and default to RO" in {
    val html = body(McpOAuthPages.consent("blob.sig", signed, formTo))
    html.indexOf("claude.ai") should be < html.indexOf("Claude")
    html should include("&lt;script&gt;alert(1)&lt;/script&gt; Claude")
    html should include("""value="RO" checked""")
    html should include("""name="request" value="blob.sig"""")
    html should include("acme")
    html should include("alice")
    html should include("no CREATE, DROP or ALTER")
  }

  "the interstitial" should "go on to the identity provider without a script" in {
    val html = body(McpOAuthPages.continueTo("https://idp.example.com/authorize?a=1&b=2"))
    html should include(
      """<meta http-equiv="refresh" content="0; url=https://idp.example.com/authorize?a=1&amp;b=2">"""
    )
    html should include("""href="https://idp.example.com/authorize?a=1&amp;b=2"""")
  }

  "the page back to the client" should "go on to its redirect URI and say nothing of signing in" in {
    val r    = McpOAuthPages.returnTo("http://[::1]:49152/cb?code=c&state=s", "<i>claude.ai</i>")
    val html = body(r)
    r.status shouldBe Status.Ok
    html should include(
      """<meta http-equiv="refresh" content="0; url=http://[::1]:49152/cb?code=c&amp;state=s">"""
    )
    html should include("""href="http://[::1]:49152/cb?code=c&amp;state=s"""")
    html should include("Return to the application")
    html should include("Returning you to &lt;i&gt;claude.ai&lt;/i&gt;.")
    html should not include "<i>"
    html.toLowerCase should not include "sign"
    html.toLowerCase should not include "identity provider"
    header(r, "Content-Security-Policy") shouldBe Some(McpOAuthPages.csp(None))
  }

  "the password page" should "point to the console when the password must change" in {
    val html = body(
      McpOAuthPages.password(
        "b",
        "claude.ai",
        "acme",
        Some(McpOAuthPages.MustChange),
        Status.Ok,
        formTo,
        Some("acme")
      )
    )
    html should include("""href="/ui/?tenant=acme"""")
    html should include(McpOAuthPages.MustChange)
  }

  "the error texts" should "follow the reason" in {
    McpOAuthPages.errorText("expired") shouldBe McpOAuthPages.ExpiredText
    McpOAuthPages.errorText("unavailable") shouldBe McpOAuthPages.NotServedText
    McpOAuthPages.errorText("other-browser") shouldBe McpOAuthPages.OtherBrowserSignInText
    // `qod_oidc_state` is one cookie: the text covers another browser and a later sign-in here.
    McpOAuthPages.OtherBrowserSignInText shouldBe
      "This sign-in cannot be matched to this browser: it was started in another browser, or a " +
      "sign-in started since replaced it. Start again from the application."
    McpOAuthPages.OtherBrowserLocation shouldBe "/oauth/error?reason=other-browser"
    McpOAuthPages.errorText("<x>") shouldBe McpOAuthPages.InvalidText
    McpOAuthPages.errorLocation(McpOAuthRequestCodec.BlobError.Expired) shouldBe
      "/oauth/error?reason=expired"
  }

  "the stylesheet" should "be served as CSS and hold the console's tokens" in {
    val css = McpOAuthPages.stylesheet
    header(css, "Content-Type").get should startWith("text/css")
    def tokens(text: String): Map[String, String] =
      val root = text.substring(text.indexOf(":root"), text.indexOf("}", text.indexOf(":root")))
      "--([a-z-]+)\\s*:\\s*([^;]+);".r
        .findAllMatchIn(root)
        .map(m => m.group(1) -> m.group(2).trim.replaceAll("\\s+", " "))
        .toMap
    val console  = tokens(Files.readString(Paths.get("ui/src/styles.css")))
    val ours     = tokens(body(css))
    val contract = List(
      "bg",
      "bg-elev",
      "bg-card",
      "border",
      "text",
      "text-mute",
      "text-soft",
      "accent",
      "accent-fg",
      "good",
      "warn",
      "bad",
      "link",
      "shadow",
      "radius",
      "mono",
      "sans"
    )
    contract.foreach(t => withClue(s"--$t: ")(ours.get(t) shouldBe console.get(t)))
    contract.foreach(t => withClue(s"--$t: ")(console.get(t) should not be None))
  }
