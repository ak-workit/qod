package ai.starlake.quack.edge.auth

import ai.starlake.quack.edge.config.JwtAuthConfig
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.util.Date

/** The token's validity window: `exp` and `nbf` (RFC 7519 4.1.4 / 4.1.5). */
class JwtBearerAuthenticatorTimeSpec extends AnyFlatSpec with Matchers:

  private val secret = "0123456789abcdef0123456789abcdef0123456789abcdef"
  private val auth   = new JwtBearerAuthenticator(
    JwtAuthConfig(secretKey = secret, publicKeyPath = "", issuer = "qod-test", audience = "qod"),
    roleClaim = "role"
  )

  private def token(customize: JWTClaimsSet.Builder => JWTClaimsSet.Builder): String =
    val claims = customize(
      new JWTClaimsSet.Builder()
        .issuer("qod-test")
        .audience("qod")
        .subject("alice")
        .claim("preferred_username", "alice")
        .expirationTime(new Date(System.currentTimeMillis() + 3600_000L))
    ).build()
    val jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims)
    jwt.sign(new MACSigner(secret))
    jwt.serialize()

  "JwtBearerAuthenticator" should "accept a token with no nbf" in {
    auth.authenticate(token(identity)).map(_.username) shouldBe Right("alice")
  }

  it should "accept a token whose nbf has passed" in {
    auth
      .authenticate(token(_.notBeforeTime(new Date(System.currentTimeMillis() - 60_000L))))
      .map(_.username) shouldBe Right("alice")
  }

  it should "refuse a token that is not valid yet" in {
    val tomorrow = new Date(System.currentTimeMillis() + 86_400_000L)
    val out      = auth.authenticate(token(_.notBeforeTime(tomorrow)))
    out.isLeft shouldBe true
    out.left.toOption.get should include("not valid yet")
  }

  it should "accept a token whose nbf is within the clock skew allowance" in {
    val soon = new Date(System.currentTimeMillis() + 10_000L)
    auth.authenticate(token(_.notBeforeTime(soon))).map(_.username) shouldBe Right("alice")
  }

  it should "refuse an expired token" in {
    val out =
      auth.authenticate(token(_.expirationTime(new Date(System.currentTimeMillis() - 1000L))))
    out.left.toOption.get should include("expired")
  }

  // GHSA-6jgf-mwgm-8wxv: a token with no `exp` never expired, so one leaked signing of it stayed a
  // credential for good.

  it should "refuse a token with no exp" in {
    val out = auth.authenticate(token(_.expirationTime(null)))
    out.left.toOption.get should include("no expiry")
  }

  /** The authenticator with `JWT_MAX_LIFETIME_SEC` at `seconds`. */
  private def bounded(seconds: Long) = new JwtBearerAuthenticator(
    JwtAuthConfig(
      secretKey = secret,
      publicKeyPath = "",
      issuer = "qod-test",
      audience = "qod",
      maxLifetimeSec = seconds
    ),
    roleClaim = "role"
  )

  it should "refuse a token that expires further away than the maximum lifetime" in {
    val inTwoHours = new Date(System.currentTimeMillis() + 7_200_000L)
    val out        = bounded(3600).authenticate(token(_.expirationTime(inTwoHours)))
    out.left.toOption.get should include("JWT_MAX_LIFETIME_SEC")
  }

  it should "accept a token that expires within the maximum lifetime" in {
    val inHalfAnHour = new Date(System.currentTimeMillis() + 1_800_000L)
    bounded(3600).authenticate(token(_.expirationTime(inHalfAnHour))).map(_.username) shouldBe
      Right("alice")
  }

  it should "bound no lifetime when the maximum is 0" in {
    val inTenYears = new Date(System.currentTimeMillis() + 10L * 365 * 86_400_000L)
    bounded(0).authenticate(token(_.expirationTime(inTenYears))).map(_.username) shouldBe
      Right("alice")
  }
