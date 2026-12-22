package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.ondemand.state.PatStore

import java.security.SecureRandom
import java.util.Base64

/** The opaque values OAuth on MCP hands out (issue #496): an access token, a refresh token and an
  * authorization code, each 32 random bytes in base64url behind a prefix no other credential of QoD
  * carries, stored only as their SHA-256 like a personal access token.
  */
object OAuthTokens:
  val AccessPrefix: String  = "qod_oat_"
  val RefreshPrefix: String = "qod_ort_"
  val CodePrefix: String    = "qod_oac_"

  /** The three prefixes: what [[isOAuthValue]] reads, and
    * [[ai.starlake.quack.edge.auth.CredentialNames.Prefixes]] beside the PAT's.
    */
  val Prefixes: List[String] = List(AccessPrefix, RefreshPrefix, CodePrefix)

  private val random = new SecureRandom()

  def mint(prefix: String): String =
    val bytes = new Array[Byte](32)
    random.nextBytes(bytes)
    prefix + Base64.getUrlEncoder.withoutPadding.encodeToString(bytes)

  /** What a value is stored as: `PatStore.sha256Hex`, the PAT's own hash. */
  def hash(value: String): String = PatStore.sha256Hex(value)

  /** Whether `value` is one of the three: good on MCP's token endpoint and `/mcp` only, so the
    * management API, the REST data edge and FlightSQL refuse it outright (Q13).
    */
  def isOAuthValue(value: String): Boolean = Prefixes.exists(value.startsWith)

/** A token answer: the raw values, shown once, and the access token's remaining life. Its
  * `toString` names neither value, so no log line or error message can carry one.
  */
final case class IssuedTokens(access: String, refresh: String, expiresInSec: Long):
  override def toString: String = s"IssuedTokens(<redacted>, <redacted>, $expiresInSec)"
