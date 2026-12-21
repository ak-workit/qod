package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.mcp.oauth.McpOAuthRequestCodec.BlobError
import io.circe.{parser, Decoder}
import org.http4s.SameSite
import org.scalatest.EitherValues
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.charset.StandardCharsets.UTF_8
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** The signed pending and signed-in requests (issue #496, Q28) and the `qod_oauth` cookie. */
class McpOAuthRequestCodecSpec extends AnyFlatSpec with Matchers with EitherValues:

  private val secret = "test-secret"
  private var clock  = 1_000_000_000L
  private val codec  = new McpOAuthRequestCodec(secret, () => clock)

  private val request = PendingRequest(
    clientId = "https://claude.ai/oauth/mcp-oauth-client-metadata",
    clientName = Some("Claude"),
    redirectUri = "https://claude.ai/api/mcp/auth_callback",
    codeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    clientState = Some("st-1"),
    resource = "/mcp/t/acme",
    tenant = Some("acme"),
    nonce = McpOAuthRequestCodec.freshNonce(),
    issuedAtMs = 1_000_000_000L
  )

  /** A request with every field at the longest the authorization endpoint admits. */
  private val longest = request.copy(
    clientId = "https://claude.ai/" + "a" * (ClientIdUrl.MaxChars - 18),
    redirectUri = "https://claude.ai/" + "b" * (RedirectUris.MaxChars - 18),
    clientState = Some("s" * AuthorizeQuery.MaxStateChars),
    clientName = Some("n" * 64)
  )

  private val cookieNonce = McpOAuthRequestCodec.freshNonce()
  private val signedIn    =
    SignedIn(request, "u-1", "alice", "acme", McpOAuthCookie.digestOf(cookieNonce))

  private def bodyOf(blob: String): String =
    new String(Base64.getUrlDecoder.decode(blob.split('.')(0)), UTF_8)

  /** What `blob` reads as with no cap: its body decoded, when its signature is the one Q28's format
    * gives it under `prefix` and the spec's secret, else None.
    */
  private def uncapped[A: Decoder](prefix: String, blob: String): Option[A] =
    blob.split("\\.", -1) match
      case Array(body, sig) =>
        val m = Mac.getInstance("HmacSHA256")
        m.init(new SecretKeySpec(secret.getBytes(UTF_8), "HmacSHA256"))
        val expected = Base64.getUrlEncoder
          .withoutPadding()
          .encodeToString(m.doFinal(s"$prefix.$body".getBytes(UTF_8)))
        if sig == expected then parser.decode[A](bodyOf(blob)).toOption else None
      case _ => None

  "the codec" should "read back what it signed" in {
    codec.pending(codec.signPending(request)).value shouldBe request
    codec.signedIn(codec.signSignedIn(signedIn)).value shouldBe signedIn
    request.clientHost shouldBe "claude.ai"
    request.mcpResource shouldBe Some(McpResource.Tenant("acme"))
  }

  it should "refuse a blob tampered with, signed under another secret or of the other kind" in {
    val blob             = codec.signPending(request)
    val Array(body, sig) = blob.split('.')
    codec.pending(body.reverse + "." + sig).left.value shouldBe BlobError.Invalid
    codec.pending(body + "." + sig.reverse).left.value shouldBe BlobError.Invalid
    codec.pending(body).left.value shouldBe BlobError.Invalid
    codec.pending(blob + ".x").left.value shouldBe BlobError.Invalid
    new McpOAuthRequestCodec("other", () => clock).pending(blob).left.value shouldBe
      BlobError.Invalid
    codec.signedIn(blob).left.value shouldBe BlobError.Invalid
    codec.pending(codec.signSignedIn(signedIn)).left.value shouldBe BlobError.Invalid
  }

  it should "read each blob in one spelling only, refusing one with a dot added at either end" in {
    val p = codec.signPending(request)
    val s = codec.signSignedIn(signedIn)
    codec.pending(p + ".").left.value shouldBe BlobError.Invalid
    codec.pending(p + "..").left.value shouldBe BlobError.Invalid
    codec.pending("." + p).left.value shouldBe BlobError.Invalid
    codec.signedIn(s + ".").left.value shouldBe BlobError.Invalid
  }

  it should "expire both blobs 10 minutes after the request, and refuse one from the future" in {
    val p = codec.signPending(request)
    val s = codec.signSignedIn(signedIn)
    clock = request.issuedAtMs + McpOAuthRequestCodec.LifetimeMs
    codec.pending(p).isRight shouldBe true
    codec.signedIn(s).isRight shouldBe true
    clock += 1
    codec.pending(p).left.value shouldBe BlobError.Expired
    codec.signedIn(s).left.value shouldBe BlobError.Expired
    clock = request.issuedAtMs - McpOAuthRequestCodec.SkewMs
    codec.pending(p).isRight shouldBe true
    clock -= 1
    codec.pending(p).left.value shouldBe BlobError.Expired
    clock = request.issuedAtMs
  }

  it should "refuse a blob past its cap before reading it" in {
    codec.pending("a" * (McpOAuthRequestCodec.MaxPendingChars + 1)).left.value shouldBe
      BlobError.Invalid
    codec.signedIn("a" * (McpOAuthRequestCodec.MaxSignedInChars + 1)).left.value shouldBe
      BlobError.Invalid
    // Correctly signed and fresh, so only the cap refuses them.
    val p = codec.signPending(longest)
    p.length should be > McpOAuthRequestCodec.MaxPendingChars
    uncapped[PendingRequest](McpOAuthRequestCodec.PendingPrefix, p) shouldBe Some(longest)
    codec.pending(p).left.value shouldBe BlobError.Invalid
    val large = signedIn.copy(username = "u" * 3500)
    val s     = codec.signSignedIn(large)
    s.length should be > McpOAuthRequestCodec.MaxSignedInChars
    uncapped[SignedIn](McpOAuthRequestCodec.SignedInPrefix, s) shouldBe Some(large)
    codec.signedIn(s).left.value shouldBe BlobError.Invalid
  }

  it should "sign a request at its longest past the pending cap, and a usual one well under it" in {
    // Too large for the cap: the endpoint answers invalid_request (Task 10).
    codec.signPending(longest).length should be > McpOAuthRequestCodec.MaxPendingChars
    codec.signPending(request).length should be < McpOAuthRequestCodec.MaxPendingChars
  }

  it should "carry the cookie nonce's digest in the signed-in blob, never the nonce" in {
    val blob = codec.signSignedIn(signedIn)
    bodyOf(blob) should not include cookieNonce
    bodyOf(blob) should include(McpOAuthCookie.digestOf(cookieNonce))
    McpOAuthCookie.matches(Some(cookieNonce), codec.signedIn(blob).value.cookieDigest) shouldBe
      true
  }

  "PendingRequest.nameShown" should "drop control and format characters and cut at 64" in {
    PendingRequest.nameShown("Cla\u202eude\u0007") shouldBe Some("Claude")
    PendingRequest.nameShown("\u00e9" * 70) shouldBe Some("\u00e9" * 64)
    PendingRequest.nameShown("   ") shouldBe None
    PendingRequest.nameShown("\u200b") shouldBe None
  }

  it should "drop line and paragraph separators and trim space separators at both ends" in {
    PendingRequest.nameShown("\u2028Claude\u2029") shouldBe Some("Claude")
    PendingRequest.nameShown("\u00a0Claude Desktop\u3000") shouldBe Some("Claude Desktop")
    PendingRequest.nameShown("\u00a0\u3000") shouldBe None
    // The cut leaves a space at the end, which goes too.
    PendingRequest.nameShown("a" * 63 + " b") shouldBe Some("a" * 63)
    PendingRequest.nameShown("\u00a0" * 3 + "c" * 64) shouldBe Some("c" * 64)
  }

  "McpOAuthRequestCodec.freshNonce" should "be 32 random bytes in base64url" in {
    val a = McpOAuthRequestCodec.freshNonce()
    a should fullyMatch regex "[A-Za-z0-9_-]{43}"
    a should not be McpOAuthRequestCodec.freshNonce()
  }

  "McpOAuthCookie" should "be HttpOnly, SameSite=Lax, 10 minutes, on /oauth only" in {
    val c = McpOAuthCookie.http4s("n1", secure = true)
    (c.name, c.content, c.path, c.maxAge, c.httpOnly, c.secure, c.sameSite) shouldBe
      ("qod_oauth", "n1", Some("/oauth"), Some(600L), true, true, Some(SameSite.Lax))
    McpOAuthCookie.http4s("n1", secure = false).secure shouldBe false
    McpOAuthCookie.cleared(secure = true).maxAge shouldBe Some(0L)
    val t = McpOAuthCookie.fromTapir(McpOAuthCookie.Name, McpOAuthCookie.tapir("n1", true))
    (t.name, t.content, t.path, t.maxAge, t.httpOnly, t.secure, t.sameSite) shouldBe
      ("qod_oauth", "n1", Some("/oauth"), Some(600L), true, true, Some(SameSite.Lax))
  }

  it should "digest a nonce as the base64url SHA-256 of its UTF-8 bytes" in {
    McpOAuthCookie.digestOf("abc") shouldBe "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
  }

  it should "match only a cookie whose digest is the one given" in {
    val d = McpOAuthCookie.digestOf("n1")
    McpOAuthCookie.matches(Some("n1"), d) shouldBe true
    McpOAuthCookie.matches(Some("n2"), d) shouldBe false
    McpOAuthCookie.matches(Some(""), McpOAuthCookie.digestOf("")) shouldBe false
    McpOAuthCookie.matches(None, d) shouldBe false
    // The digest is no cookie: only the nonce it was made from matches.
    McpOAuthCookie.matches(Some(d), d) shouldBe false
    McpOAuthCookie.matches(Some("n1"), "n1") shouldBe false
  }
