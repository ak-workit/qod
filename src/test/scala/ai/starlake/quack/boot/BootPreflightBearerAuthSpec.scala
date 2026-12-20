package ai.starlake.quack.boot

import ai.starlake.quack.edge.config.AuthenticationConfig
import com.typesafe.config.ConfigFactory
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** What boot says of the data plane's bearer providers (GHSA-6jgf-mwgm-8wxv): a superuser sign-in
  * through them is the operator's explicit choice, and an external JWT provider that checks no
  * issuer or audience accepts any token its key signed.
  */
class BootPreflightBearerAuthSpec extends AnyFlatSpec with Matchers:

  import ai.starlake.quack.Main.given

  private val none = AuthenticationConfig.disabled

  private def jwt(secret: String = "", publicKey: String = "", iss: String = "", aud: String = "") =
    none.copy(jwt =
      none.jwt.copy(secretKey = secret, publicKeyPath = publicKey, issuer = iss, audience = aud)
    )

  "bearerAuthWarnings" should "say nothing when no bearer provider is on" in {
    BootPreflight.bearerAuthWarnings(none, sessionSecret = "") shouldBe Nil
    BootPreflight.bearerAuthWarnings(none.copy(bearerSuperuser = true), "") shouldBe Nil
  }

  it should "name both claims an external JWT provider does not check" in {
    val List(line) = BootPreflight.bearerAuthWarnings(jwt(secret = "k"), sessionSecret = "s")
    line should include("JWT_ISSUER")
    line should include("JWT_AUDIENCE")
  }

  it should "name only the claim it does not check" in {
    val List(line) = BootPreflight.bearerAuthWarnings(jwt(secret = "k", iss = "i"), "s")
    line should include("JWT_AUDIENCE")
    line should not include "JWT_ISSUER"
    BootPreflight.bearerAuthWarnings(jwt(publicKey = "/k.pem", iss = "i", aud = "a"), "") shouldBe
      Nil
  }

  it should "not ask for an issuer or audience in the Starflow pairing, whose sessions carry neither" in {
    BootPreflight.bearerAuthWarnings(jwt(secret = "shared"), sessionSecret = "shared") shouldBe Nil
  }

  it should "warn when a bearer may sign in as a superuser" in {
    val google     = none.copy(google = none.google.copy(enabled = true), bearerSuperuser = true)
    val List(line) = BootPreflight.bearerAuthWarnings(google, "")
    line should include("QOD_AUTH_BEARER_SUPERUSER")
  }

  "checkJwtMaxLifetime" should "take 0 and a positive bound, and refuse a negative one by name" in {
    BootPreflight.checkJwtMaxLifetime(0) shouldBe Right(())
    BootPreflight.checkJwtMaxLifetime(3600) shouldBe Right(())
    BootPreflight.checkJwtMaxLifetime(-1).left.toOption.get should include("JWT_MAX_LIFETIME_SEC")
  }

  "the settings" should "default to no superuser through a bearer and no lifetime bound" in {
    val auth = pureconfig.ConfigSource
      .fromConfig(ConfigFactory.load())
      .at("quack-flightsql.auth")
      .loadOrThrow[AuthenticationConfig]
    auth.bearerSuperuser shouldBe false
    auth.jwt.maxLifetimeSec shouldBe 0L
  }
