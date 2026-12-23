package ai.starlake.quack

import ai.starlake.quack.ondemand.api.ConfigRegistry
import com.typesafe.config.{ConfigFactory, ConfigResolveOptions}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import pureconfig.ConfigSource
import pureconfig.error.ConfigReaderException

/** Pins `telemetry.accessDecisions` (issue #491): statement history records why a statement was
  * allowed only when the operator turns it on.
  */
class AccessDecisionsConfigSpec extends AnyFlatSpec with Matchers:
  import Main.given

  private def load(env: Map[String, String] = Map.empty): ManagerConfig =
    val conf = ConfigFactory
      .parseString(env.map((k, v) => s"$k = \"$v\"").mkString("\n"))
      .withFallback(ConfigFactory.parseResources("application.conf"))
      .resolve(ConfigResolveOptions.noSystem())
    ConfigSource.fromConfig(conf).at("quack-on-demand").loadOrThrow[ManagerConfig]

  "telemetry.accessDecisions" should "be off by default" in {
    TelemetryConfig().accessDecisions shouldBe false
    load().telemetry.accessDecisions shouldBe false
  }

  it should "turn on from QOD_STMT_HISTORY_ACCESS_DECISIONS" in {
    load(Map("QOD_STMT_HISTORY_ACCESS_DECISIONS" -> "true")).telemetry.accessDecisions shouldBe
      true
    load(Map("QOD_STMT_HISTORY_ACCESS_DECISIONS" -> "false")).telemetry.accessDecisions shouldBe
      false
  }

  it should "be refused at config load when it is no boolean" in {
    a[ConfigReaderException[?]] should be thrownBy
      load(Map("QOD_STMT_HISTORY_ACCESS_DECISIONS" -> "maybe"))
  }

  it should "register under its variable, not sensitive" in {
    ConfigRegistry
      .collect(List("quack-on-demand" -> classOf[ManagerConfig]))
      .find(_.path == "quack-on-demand.telemetry.accessDecisions")
      .map(e => (e.envVar, e.sensitive)) shouldBe
      Some(("QOD_STMT_HISTORY_ACCESS_DECISIONS", false))
  }

  "the boot warning" should "be printed only when the setting has no store to write to" in {
    import ai.starlake.quack.boot.BootPreflight.accessDecisionsWarning
    accessDecisionsWarning(accessDecisions = true, storeEnabled = false).get should include(
      "QOD_STMT_HISTORY_ACCESS_DECISIONS"
    )
    accessDecisionsWarning(accessDecisions = true, storeEnabled = true) shouldBe None
    accessDecisionsWarning(accessDecisions = false, storeEnabled = false) shouldBe None
  }
