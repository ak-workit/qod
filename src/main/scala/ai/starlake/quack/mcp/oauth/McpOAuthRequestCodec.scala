package ai.starlake.quack.mcp.oauth

import io.circe.generic.semiauto.deriveCodec
import io.circe.syntax.*
import io.circe.{parser, Codec, Decoder}

import java.nio.charset.StandardCharsets.UTF_8
import java.security.{MessageDigest, SecureRandom}
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import scala.util.Try

/** An authorization request waiting for its sign-in (issue #496, step 3 of the spec): what the
  * consent and the code need, and nothing the server must remember. `resource` is the MCP URL's
  * path ([[McpResource.path]]); `tenant` is known once the resource names one or the tenant page
  * was answered; `nonce` makes every request's blob distinct; `issuedAtMs` starts the one 10-minute
  * window of the whole flow.
  */
final case class PendingRequest(
    clientId: String,
    clientName: Option[String],
    redirectUri: String,
    codeChallenge: String,
    clientState: Option[String],
    resource: String,
    tenant: Option[String],
    nonce: String,
    issuedAtMs: Long
):
  /** The client ID's host and port, the consent page's first line. */
  def clientHost: String = ClientIdUrl.hostOf(clientId)

  def mcpResource: Option[McpResource] = McpResource.fromPath(resource)

object PendingRequest:
  given Codec[PendingRequest] = deriveCodec

  private val MaxNameCodePoints = 64

  /** A client's `client_name` as the consent page may show it: control, format, private-use,
    * unassigned and lone surrogate code points dropped (so no bidirectional override), and line and
    * paragraph separators (`U+2028`, `U+2029`) too; space separators (a space, `U+00A0`, `U+3000`,
    * ...) trimmed from both ends, kept between words; cut at 64 code points and trimmed again, so a
    * cut never leaves a space at the end; None when nothing is left.
    */
  def nameShown(raw: String): Option[String] =
    val kept = raw.codePoints().toArray.filter { cp =>
      val t = Character.getType(cp)
      t != Character.CONTROL && t != Character.FORMAT && t != Character.PRIVATE_USE &&
      t != Character.UNASSIGNED && t != Character.SURROGATE &&
      t != Character.LINE_SEPARATOR && t != Character.PARAGRAPH_SEPARATOR
    }
    val cps = trimSpaces(trimSpaces(kept).take(MaxNameCodePoints))
    Option(new String(cps, 0, cps.length)).filter(_.nonEmpty)

  private def trimSpaces(cps: Array[Int]): Array[Int] =
    def space(cp: Int) = Character.getType(cp) == Character.SPACE_SEPARATOR
    cps.dropWhile(space).reverse.dropWhile(space).reverse

/** A pending request whose user signed in (spec step 6): the user row it binds, and the digest
  * ([[McpOAuthCookie.digestOf]]) of the nonce the `qod_oauth` cookie holds, never the nonce. The
  * blob is signed, not encrypted, and travels in the consent page's URL, which a reverse proxy's
  * access log, the browser's history and a pasted link all keep: whoever reads the URL can read
  * what the blob holds. Only the browser that signed in holds the nonce, in its `HttpOnly` cookie,
  * so consent stays bound to that browser and not to whoever holds the URL.
  */
final case class SignedIn(
    request: PendingRequest,
    userId: String,
    username: String,
    tenant: String,
    cookieDigest: String
)

object SignedIn:
  given Codec[SignedIn] = deriveCodec

/** The pending and signed-in blobs (Q28): `base64url(json).base64url(HMAC-SHA256(secret, prefix +
  * "." + base64url(json)))` under the session secret, each kind with its own domain prefix so one
  * is never read as the other or as any other token the secret signs. Both expire 10 minutes after
  * the request was made ([[PendingRequest.issuedAtMs]]), with [[SkewMs]] allowed for a request
  * another replica stamped. A blob past its kind's cap is refused before it is decoded.
  */
final class McpOAuthRequestCodec(
    secret: String,
    nowMs: () => Long = () => System.currentTimeMillis()
):
  import McpOAuthRequestCodec.*

  def now(): Long = nowMs()

  def signPending(p: PendingRequest): String = sign(PendingPrefix, p.asJson.noSpaces)

  def signSignedIn(s: SignedIn): String = sign(SignedInPrefix, s.asJson.noSpaces)

  def pending(blob: String): Either[BlobError, PendingRequest] =
    read[PendingRequest](PendingPrefix, blob, MaxPendingChars).flatMap(p =>
      fresh(p.issuedAtMs).map(_ => p)
    )

  def signedIn(blob: String): Either[BlobError, SignedIn] =
    read[SignedIn](SignedInPrefix, blob, MaxSignedInChars).flatMap(s =>
      fresh(s.request.issuedAtMs).map(_ => s)
    )

  private def sign(prefix: String, json: String): String =
    val body = b64(json.getBytes(UTF_8))
    s"$body.${mac(prefix, body)}"

  private def read[A: Decoder](prefix: String, blob: String, max: Int): Either[BlobError, A] =
    if blob.length > max then Left(BlobError.Invalid)
    else
      // A limit of -1 keeps trailing empty parts, so a blob with a dot added is refused.
      blob.split("\\.", -1) match
        case Array(body, sig)
            if MessageDigest.isEqual(mac(prefix, body).getBytes(UTF_8), sig.getBytes(UTF_8)) =>
          Try(new String(Base64.getUrlDecoder.decode(body), UTF_8)).toOption
            .flatMap(json => parser.decode[A](json).toOption)
            .toRight(BlobError.Invalid)
        case _ => Left(BlobError.Invalid)

  private def mac(prefix: String, body: String): String =
    val m = Mac.getInstance("HmacSHA256")
    m.init(new SecretKeySpec(secret.getBytes(UTF_8), "HmacSHA256"))
    b64(m.doFinal(s"$prefix.$body".getBytes(UTF_8)))

  private def fresh(issuedAtMs: Long): Either[BlobError, Unit] =
    val t = nowMs()
    if issuedAtMs > t + SkewMs || t - issuedAtMs > LifetimeMs then Left(BlobError.Expired)
    else Right(())

object McpOAuthRequestCodec:

  val PendingPrefix    = "qod-mcp-oauth-request/v1"
  val SignedInPrefix   = "qod-mcp-oauth-consent/v1"
  val LifetimeMs       = 600_000L
  val SkewMs           = 60_000L
  val MaxPendingChars  = 1536
  val MaxSignedInChars = 4096

  enum BlobError:
    case Invalid, Expired

  private val random = new SecureRandom()

  /** 32 random bytes in base64url: a request's nonce, the cookie's value. */
  def freshNonce(): String =
    val bytes = new Array[Byte](32)
    random.nextBytes(bytes)
    b64(bytes)

  private def b64(bytes: Array[Byte]): String =
    Base64.getUrlEncoder.withoutPadding().encodeToString(bytes)
