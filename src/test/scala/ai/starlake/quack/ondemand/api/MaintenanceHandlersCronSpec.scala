package ai.starlake.quack.ondemand.api

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** A maintenance policy takes the cron forms `CronExpr` reads: ranges and lists too. */
class MaintenanceHandlersCronSpec extends AnyFlatSpec with Matchers:

  "a maintenance policy's cron" should "accept a range and a list, and refuse a reversed range" in {
    MaintenanceHandlers.cronError("0 2 * * 1-5") shouldBe None
    MaintenanceHandlers.cronError("15,45 */6 1,15 * *") shouldBe None
    MaintenanceHandlers.cronError("0 5-2 * * *").map(_._1) shouldBe Some("invalid_cron")
  }
