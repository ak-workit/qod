package ai.starlake.quack.boot

import ai.starlake.quack.ManagerConfig
import ai.starlake.quack.ondemand.api.ConfigRegistry
import com.typesafe.config.ConfigFactory
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class BootPreflightPatCeilingSpec extends AnyFlatSpec with Matchers:

  "checkPatMaxTtl" should "accept 0 and one hour or more" in {
    BootPreflight.checkPatMaxTtl(0) shouldBe Right(())
    BootPreflight.checkPatMaxTtl(3600) shouldBe Right(())
    BootPreflight.checkPatMaxTtl(7776000) shouldBe Right(())
  }

  it should "refuse a negative value and one from 1 to 3599, naming the setting" in {
    for v <- List(-1L, 1L, 3599L) do
      BootPreflight.checkPatMaxTtl(v).left.toOption.get should include("QOD_PAT_MAX_TTL_SEC")
  }

  "patCeilingLine" should "name the value and where it came from" in {
    BootPreflight.patCeilingLine(0, _ => None) should include("no ceiling")
    val fromEnv = BootPreflight.patCeilingLine(
      7776000,
      k => Option.when(k == "QOD_PAT_MAX_TTL_SEC")("7776000")
    )
    fromEnv should include("90d")
    fromEnv should include("from QOD_PAT_MAX_TTL_SEC")
    BootPreflight.patCeilingLine(7776000, _ => None) should include(
      "quack-on-demand.pat.maxTtlSec"
    )
  }

  "the setting" should "read QOD_PAT_MAX_TTL_SEC and default to 0" in {
    val base = ConfigFactory.load()
    pureconfig.ConfigSource
      .fromConfig(base)
      .at("quack-on-demand.pat.maxTtlSec")
      .loadOrThrow[Long] shouldBe 0L
    val keys = ConfigRegistry.collect(List("quack-on-demand" -> classOf[ManagerConfig]))
    keys.map(_.envVar) should contain("QOD_PAT_MAX_TTL_SEC")
  }
