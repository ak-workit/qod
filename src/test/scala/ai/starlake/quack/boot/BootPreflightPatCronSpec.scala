package ai.starlake.quack.boot

import ai.starlake.quack.ManagerConfig
import ai.starlake.quack.ondemand.api.ConfigRegistry
import com.typesafe.config.ConfigFactory
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

/** `QOD_PAT_EXPIRY_MAIL_CRON`: on when it fires, off when empty or when it never fires, refused at
  * boot only when it does not parse.
  */
class BootPreflightPatCronSpec extends AnyFlatSpec with Matchers:

  private val Now = Instant.parse("2026-12-17T10:00:00Z")

  private def schedule(cron: String) = BootPreflight.patExpirySchedule(cron, Now)

  "patExpirySchedule" should "turn the job on for the default and for a range or a list" in {
    schedule("0 8 * * *").toOption.get shouldBe a[PatExpirySchedule.On]
    schedule(" 0 8,14 * * 1-5 ").toOption.get match
      case PatExpirySchedule.On(_, text) => text shouldBe "0 8,14 * * 1-5"
      case other                         => fail(s"expected On, got $other")
  }

  it should "turn the job off, without refusing boot, for an empty value" in
    List("", "   ").foreach { v =>
      schedule(v).toOption.get match
        case PatExpirySchedule.Off(reason) => reason should include("empty")
        case other                         => fail(s"expected Off, got $other")
    }

  it should "turn the job off, without refusing boot, for a schedule that never fires" in {
    schedule("0 0 31 2 *").toOption.get match
      case PatExpirySchedule.Off(reason) =>
        reason should include("0 0 31 2 *")
        reason should include("within a year")
      case other => fail(s"expected Off, got $other")
  }

  it should "refuse a value that does not parse, naming the setting and the value" in {
    val err = schedule("every day").left.toOption.get
    err should include("QOD_PAT_EXPIRY_MAIL_CRON")
    err should include("every day")
  }

  "patExpiryLine" should "say whether the email runs, and why not" in {
    val on = schedule("0 8 * * *").toOption.get
    BootPreflight.patExpiryLine(on, smtpOn = true) shouldBe
      "personal access token expiry email: on, schedule '0 8 * * *' (UTC)"
    BootPreflight.patExpiryLine(on, smtpOn = false) shouldBe
      "personal access token expiry email: off (no SMTP relay: QOD_SMTP_HOST is unset)"
    BootPreflight.patExpiryLine(schedule("").toOption.get, smtpOn = true) should
      startWith("personal access token expiry email: off (QOD_PAT_EXPIRY_MAIL_CRON is empty")
  }

  "the default configuration" should "schedule the mail daily at 08:00 UTC" in {
    ai.starlake.quack.PatConfig().expiryMailCron shouldBe "0 8 * * *"
  }

  it should "read the bundled application.conf and be listed among the settings" in {
    pureconfig.ConfigSource
      .fromConfig(ConfigFactory.load())
      .at("quack-on-demand.pat.expiryMailCron")
      .loadOrThrow[String] shouldBe "0 8 * * *"
    val keys = ConfigRegistry.collect(List("quack-on-demand" -> classOf[ManagerConfig]))
    keys.map(_.envVar) should contain("QOD_PAT_EXPIRY_MAIL_CRON")
  }
