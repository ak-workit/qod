package ai.starlake.quack

import ai.starlake.quack.ondemand.api.ConfigRegistry
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import pureconfig.ConfigSource

/** Pins the sign-in throttle's defaults (on), its camelCase keys and its variables. */
class SignInThrottleConfigSpec extends AnyFlatSpec with Matchers:
  import Main.given

  "SignInThrottleConfig" should "be on by default, from application.conf" in:
    val cfg = ConfigSource.default.at("quack-on-demand").loadOrThrow[ManagerConfig]
    cfg.auth.signInThrottle shouldBe SignInThrottleConfig(maxFailures = 5, maxLockSec = 900)
    cfg.auth.signInThrottle.on shouldBe true

  it should "honor camelCase overlays, and read 0 as off" in:
    val cfg = ConfigSource
      .string("quack-on-demand.auth.signInThrottle { maxFailures = 0, maxLockSec = 60 }")
      .withFallback(ConfigSource.default)
      .at("quack-on-demand")
      .loadOrThrow[ManagerConfig]
    cfg.auth.signInThrottle shouldBe SignInThrottleConfig(maxFailures = 0, maxLockSec = 60)
    cfg.auth.signInThrottle.on shouldBe false

  it should "list both variables in the config registry" in:
    val entries = ConfigRegistry.collect(List("quack-on-demand" -> classOf[ManagerConfig]))
    entries.map(e => e.path -> e.envVar) should contain allOf (
      "quack-on-demand.auth.signInThrottle.maxFailures" -> "QOD_AUTH_THROTTLE_MAX_FAILURES",
      "quack-on-demand.auth.signInThrottle.maxLockSec"  -> "QOD_AUTH_THROTTLE_MAX_LOCK_SEC"
    )
