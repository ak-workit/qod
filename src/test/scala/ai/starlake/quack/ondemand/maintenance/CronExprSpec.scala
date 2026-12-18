package ai.starlake.quack.ondemand.maintenance

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

class CronExprSpec extends AnyFlatSpec with Matchers:

  "parse" should "accept the 5-field subset and reject junk" in {
    CronExpr.parse("0 3 * * *").isRight shouldBe true
    CronExpr.parse("*/15 * * * *").isRight shouldBe true
    CronExpr.parse("bogus").isLeft shouldBe true
    CronExpr.parse("0 3 * *").isLeft shouldBe true
  }

  "due" should "fire when a matching instant lies in (lastRun, now]" in {
    val cron      = "0 3 * * *" // daily 03:00 UTC
    val yesterday = Instant.parse("2026-07-07T10:00:00Z")
    val now       = Instant.parse("2026-07-08T10:00:00Z")
    CronExpr.due(cron, offsetMinutes = 0, lastRun = Some(yesterday), now = now) shouldBe true
    // already ran after today's 03:00
    CronExpr.due(cron, 0, Some(Instant.parse("2026-07-08T03:30:00Z")), now) shouldBe false
    // never ran -> due
    CronExpr.due(cron, 0, None, now) shouldBe true
    // stagger pushes the trigger past `now`
    CronExpr.due(
      cron,
      offsetMinutes = 30,
      lastRun = Some(Instant.parse("2026-07-08T02:00:00Z")),
      now = Instant.parse("2026-07-08T03:10:00Z")
    ) shouldBe false
  }

  it should "recur weekly: due again once the next week's match passes" in {
    val cron    = "0 3 * * 0" // Sundays 03:00 UTC; 2026-07-05 and 2026-07-12 are Sundays
    val lastRun = Some(Instant.parse("2026-07-05T03:00:30Z"))
    CronExpr.due(cron, 0, lastRun, Instant.parse("2026-07-11T23:59:00Z")) shouldBe false
    CronExpr.due(cron, 0, lastRun, Instant.parse("2026-07-12T02:59:00Z")) shouldBe false
    CronExpr.due(cron, 0, lastRun, Instant.parse("2026-07-12T03:00:00Z")) shouldBe true
    CronExpr.due(cron, 0, lastRun, Instant.parse("2026-07-14T10:00:00Z")) shouldBe true
  }

  it should "recur monthly: due again once the next month's match passes" in {
    val cron    = "0 3 1 * *" // the 1st, 03:00 UTC
    val lastRun = Some(Instant.parse("2026-07-01T03:01:00Z"))
    CronExpr.due(cron, 0, lastRun, Instant.parse("2026-07-31T23:00:00Z")) shouldBe false
    CronExpr.due(cron, 0, lastRun, Instant.parse("2026-08-01T03:00:00Z")) shouldBe true
  }

  it should "apply the stagger to a weekly match" in {
    val cron    = "0 3 * * 0"
    val lastRun = Some(Instant.parse("2026-07-05T03:30:00Z"))
    CronExpr.due(cron, 30, lastRun, Instant.parse("2026-07-12T03:10:00Z")) shouldBe false
    CronExpr.due(cron, 30, lastRun, Instant.parse("2026-07-12T03:30:00Z")) shouldBe true
  }

  it should "keep a frequent cadence's window exclusive of the last run's minute" in {
    val cron = "*/15 * * * *"
    val last = Some(Instant.parse("2026-07-08T10:00:10Z"))
    CronExpr.due(cron, 0, last, Instant.parse("2026-07-08T10:14:59Z")) shouldBe false
    CronExpr.due(cron, 0, last, Instant.parse("2026-07-08T10:15:00Z")) shouldBe true
  }

  // ---- ranges, lists and next (PR 2 of the token lifetime work) ----

  private def at(s: String): java.time.Instant = java.time.Instant.parse(s)

  "CronExpr.parse" should "read a range and a list in every field" in {
    val e = CronExpr.parse("0,30 8-17 1-5,15 1-12 1-5").toOption.get
    e.minute shouldBe CronField.Many(List(CronField.Exact(0), CronField.Exact(30)))
    e.hour shouldBe CronField.Range(8, 17)
    e.dom shouldBe CronField.Many(List(CronField.Range(1, 5), CronField.Exact(15)))
    e.dow shouldBe CronField.Range(1, 5)
  }

  it should "refuse a reversed range, an empty list item and a dangling dash" in {
    CronExpr.parse("0 17-8 * * *").isLeft shouldBe true
    CronExpr.parse("0,,30 * * * *").isLeft shouldBe true
    CronExpr.parse("0, * * * *").isLeft shouldBe true
    CronExpr.parse("0 8- * * *").isLeft shouldBe true
    CronExpr.parse("0 -8 * * *").isLeft shouldBe true
  }

  "CronField" should "match a range inclusively and a list by any item" in {
    CronField.Range(8, 17).matches(8) shouldBe true
    CronField.Range(8, 17).matches(17) shouldBe true
    CronField.Range(8, 17).matches(18) shouldBe false
    CronField.Many(List(CronField.Exact(8), CronField.Step(5))).matches(10) shouldBe true
    CronField.Many(List(CronField.Exact(8), CronField.Step(5))).matches(9) shouldBe false
  }

  "CronExpr.next" should "give the next matching minute strictly after the given one" in {
    val daily = CronExpr.parse("0 8 * * *").toOption.get
    daily.next(at("2026-12-17T07:59:30Z")) shouldBe Some(at("2026-12-17T08:00:00Z"))
    daily.next(at("2026-12-17T08:00:00Z")) shouldBe Some(at("2026-12-18T08:00:00Z"))
    daily.next(at("2026-12-17T08:00:59Z")) shouldBe Some(at("2026-12-18T08:00:00Z"))
  }

  it should "follow ranges and lists across days" in {
    // Weekdays at 08:00 and 14:00. 2026-12-18 is a Friday.
    val e = CronExpr.parse("0 8,14 * * 1-5").toOption.get
    e.next(at("2026-12-18T09:00:00Z")) shouldBe Some(at("2026-12-18T14:00:00Z"))
    e.next(at("2026-12-18T14:00:00Z")) shouldBe Some(at("2026-12-21T08:00:00Z"))
  }

  it should "find a yearly time and nothing for a date that never comes" in {
    CronExpr.parse("0 0 1 1 *").toOption.get.next(at("2026-12-17T00:00:00Z")) shouldBe
      Some(at("2027-01-01T00:00:00Z"))
    CronExpr.parse("0 0 31 2 *").toOption.get.next(at("2026-12-17T00:00:00Z")) shouldBe None
  }

  "CronExpr.due" should "fire on a range and a list as on the simple forms" in {
    val last = at("2026-12-18T08:00:00Z")
    CronExpr.due("0 8,14 * * 1-5", 0, Some(last), at("2026-12-18T13:59:00Z")) shouldBe false
    CronExpr.due("0 8,14 * * 1-5", 0, Some(last), at("2026-12-18T14:00:00Z")) shouldBe true
  }
