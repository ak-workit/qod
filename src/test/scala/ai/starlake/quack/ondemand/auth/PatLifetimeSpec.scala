package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.ondemand.state.PatRecord
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.{Duration, Instant}

class PatLifetimeSpec extends AnyFlatSpec with Matchers:

  private val Day  = 86400L
  private val Now  = Instant.parse("2026-12-17T10:00:00Z")
  private val Week = Some(PatMaximum(7 * Day, PatLimit.Tenant))

  "maximum" should "be absent with no value anywhere" in {
    PatLifetime.maximum(0, None, None, tenantLess = false) shouldBe None
  }

  it should "take the tenant's value, then the user's in its place, longer or shorter" in {
    PatLifetime.maximum(0, Some(7 * Day), None, tenantLess = false) shouldBe
      Some(PatMaximum(7 * Day, PatLimit.Tenant))
    PatLifetime.maximum(0, Some(7 * Day), Some(90 * Day), tenantLess = false) shouldBe
      Some(PatMaximum(90 * Day, PatLimit.User))
    PatLifetime.maximum(0, Some(7 * Day), Some(Day), tenantLess = false) shouldBe
      Some(PatMaximum(Day, PatLimit.User))
    PatLifetime.maximum(0, None, Some(Day), tenantLess = false) shouldBe
      Some(PatMaximum(Day, PatLimit.User))
  }

  it should "cap every value at the global ceiling" in {
    PatLifetime.maximum(30 * Day, None, None, tenantLess = false) shouldBe
      Some(PatMaximum(30 * Day, PatLimit.Global))
    PatLifetime.maximum(30 * Day, Some(7 * Day), None, tenantLess = false) shouldBe
      Some(PatMaximum(7 * Day, PatLimit.Tenant))
    PatLifetime.maximum(30 * Day, Some(90 * Day), None, tenantLess = false) shouldBe
      Some(PatMaximum(30 * Day, PatLimit.Global))
    PatLifetime.maximum(30 * Day, Some(7 * Day), Some(90 * Day), tenantLess = false) shouldBe
      Some(PatMaximum(30 * Day, PatLimit.Global))
    PatLifetime.maximum(30 * Day, Some(30 * Day), None, tenantLess = false) shouldBe
      Some(PatMaximum(30 * Day, PatLimit.Tenant))
  }

  it should "give a tenant-less row only the global ceiling" in {
    PatLifetime.maximum(0, Some(7 * Day), Some(Day), tenantLess = true) shouldBe None
    PatLifetime.maximum(30 * Day, None, Some(Day), tenantLess = true) shouldBe
      Some(PatMaximum(30 * Day, PatLimit.Global))
  }

  it should "cap a value above MaxSec at MaxSec, keeping its source" in {
    val huge = 10000000000000L
    PatLifetime.maximum(0, Some(huge), None, tenantLess = false) shouldBe
      Some(PatMaximum(PatLifetime.MaxSec, PatLimit.Tenant))
    PatLifetime.maximum(0, None, Some(huge), tenantLess = false) shouldBe
      Some(PatMaximum(PatLifetime.MaxSec, PatLimit.User))
    PatLifetime.maximum(huge, None, None, tenantLess = true) shouldBe
      Some(PatMaximum(PatLifetime.MaxSec, PatLimit.Global))
  }

  "valueError" should "accept 0 and one hour or more within the ceiling" in {
    PatLifetime.valueError(0, 0) shouldBe None
    PatLifetime.valueError(3600, 0) shouldBe None
    PatLifetime.valueError(90 * Day, 90 * Day) shouldBe None
  }

  it should "refuse a negative value, one under an hour and one above the ceiling" in {
    PatLifetime.valueError(-1, 0).map(_._1) shouldBe Some("invalid_pat_ttl")
    PatLifetime.valueError(1, 0).map(_._1) shouldBe Some("invalid_pat_ttl")
    PatLifetime.valueError(3599, 0).map(_._1) shouldBe Some("invalid_pat_ttl")
    PatLifetime.valueError(91 * Day, 90 * Day).map(_._1) shouldBe Some("pat_ttl_above_ceiling")
    PatLifetime.valueError(91 * Day, 90 * Day).map(_._2).get should include("90d")
  }

  "ceilingError" should "refuse a negative ceiling and one from 1 to 3599" in {
    PatLifetime.ceilingError(0) shouldBe None
    PatLifetime.ceilingError(3600) shouldBe None
    PatLifetime.ceilingError(-5).get should include("QOD_PAT_MAX_TTL_SEC")
    PatLifetime.ceilingError(3599).get should include("QOD_PAT_MAX_TTL_SEC")
  }

  "rootExpiry" should "give the bound when none is asked, and nothing without a maximum" in {
    PatLifetime.rootExpiry(None, Now, Week) shouldBe Right(Some(Now.plusSeconds(7 * Day)))
    PatLifetime.rootExpiry(None, Now, None) shouldBe Right(None)
    PatLifetime.rootExpiry(Some(Now.plusSeconds(400 * Day)), Now, None) shouldBe
      Right(Some(Now.plusSeconds(400 * Day)))
  }

  it should "keep an expiry at or before the bound" in {
    val bound = Now.plusSeconds(7 * Day)
    PatLifetime.rootExpiry(Some(bound), Now, Week) shouldBe Right(Some(bound))
    PatLifetime.rootExpiry(Some(Now.plusSeconds(Day)), Now, Week) shouldBe
      Right(Some(Now.plusSeconds(Day)))
  }

  it should "clamp an expiry within five minutes past the bound" in {
    val bound = Now.plusSeconds(7 * Day)
    PatLifetime.rootExpiry(Some(bound.plusSeconds(1)), Now, Week) shouldBe Right(Some(bound))
    PatLifetime.rootExpiry(Some(bound.plus(Duration.ofMinutes(5))), Now, Week) shouldBe
      Right(Some(bound))
  }

  it should "refuse one further past, naming the maximum and the latest instant" in {
    val bound = Now.plusSeconds(7 * Day)
    val asked = bound.plus(Duration.ofMinutes(5)).plusSeconds(1)
    PatLifetime.rootExpiry(Some(asked), Now, Week) match
      case Left((code, msg)) =>
        code shouldBe "pat_ttl_exceeded"
        msg should include("7d")
        msg should include(bound.toString)
      case other => fail(s"expected a refusal, got $other")
  }

  "childExpiry" should "end with the parent or the chain's bound, whichever comes first" in {
    val chainStart = Now.minusSeconds(6 * Day)
    val bound      = chainStart.plusSeconds(7 * Day)
    PatLifetime.childExpiry(None, chainStart, Week) shouldBe Some(bound)
    PatLifetime.childExpiry(Some(Now.plusSeconds(3600)), chainStart, Week) shouldBe
      Some(Now.plusSeconds(3600))
    PatLifetime.childExpiry(Some(bound.plusSeconds(Day)), chainStart, Week) shouldBe Some(bound)
    PatLifetime.childExpiry(Some(Now.plusSeconds(Day)), chainStart, None) shouldBe
      Some(Now.plusSeconds(Day))
    PatLifetime.childExpiry(None, chainStart, None) shouldBe None
  }

  "show" should "print days, hours, minutes or seconds" in {
    PatLifetime.show(90 * Day) shouldBe "90d"
    PatLifetime.show(12 * 3600) shouldBe "12h"
    PatLifetime.show(45 * 60) shouldBe "45m"
    PatLifetime.show(3601) shouldBe "3601s"
  }

  "PatLimit" should "read its wire names back" in {
    PatLimit.values.foreach(l => PatLimit.fromWire(l.wire) shouldBe Some(l))
    PatLimit.fromWire("nope") shouldBe None
  }

  // ---- expiry warnings (PR 2) ----

  private val T0 = Instant.parse("2026-12-01T00:00:00Z")
  private val Hr = 3600L
  private val Dy = 86400L

  private def life(
      lifetimeSec: Long,
      limitedBy: Option[PatLimit] = Some(PatLimit.Tenant),
      stored: Option[Long] = None,
      usedAt: Option[Instant] = Some(T0),
      revoked: Boolean = false
  ): PatLife =
    val exp = T0.plusSeconds(lifetimeSec)
    PatLife(T0, Some(exp), stored.map(T0.plusSeconds).orElse(Some(exp)), limitedBy, usedAt, revoked)

  "PatLifetime.expiring" should "start 42 hours before a 7-day token ends" in {
    val l = life(7 * Dy)
    PatLifetime.expiring(l, T0.plusSeconds(7 * Dy - 42 * Hr - 60)) shouldBe false
    PatLifetime.expiring(l, T0.plusSeconds(7 * Dy - 42 * Hr + 60)) shouldBe true
  }

  it should "start 7 days before a 90-day token ends" in {
    val l = life(90 * Dy)
    PatLifetime.expiring(l, T0.plusSeconds(83 * Dy - 60)) shouldBe false
    PatLifetime.expiring(l, T0.plusSeconds(83 * Dy + 60)) shouldBe true
  }

  it should "start 6 hours before a one-day token ends" in {
    val l = life(Dy)
    PatLifetime.expiring(l, T0.plusSeconds(18 * Hr - 60)) shouldBe false
    PatLifetime.expiring(l, T0.plusSeconds(18 * Hr + 60)) shouldBe true
  }

  it should "say no for a token past its expiry, a revoked one and one without expiry" in {
    PatLifetime.expiring(life(7 * Dy), T0.plusSeconds(8 * Dy)) shouldBe false
    PatLifetime.expiring(life(7 * Dy, revoked = true), T0.plusSeconds(6 * Dy)) shouldBe false
    PatLifetime.expiring(PatLife(T0, None, None, None, Some(T0), false), T0) shouldBe false
  }

  "PatLifetime.worthWarning" should "want a day of life and a use in the last 7 days" in {
    val now = T0.plusSeconds(6 * Dy)
    PatLifetime.worthWarning(life(7 * Dy, usedAt = Some(T0)), now) shouldBe true
    PatLifetime.worthWarning(life(7 * Dy, usedAt = None), now) shouldBe false
    PatLifetime.worthWarning(
      life(30 * Dy, usedAt = Some(T0)),
      T0.plusSeconds(8 * Dy)
    ) shouldBe false
    PatLifetime.worthWarning(life(12 * Hr), T0.plusSeconds(Hr)) shouldBe false
    PatLifetime.worthWarning(life(7 * Dy, revoked = true), now) shouldBe false
  }

  "PatLifetime.warnAt" should "warn a token that becomes expiring before the next run" in {
    // A 7-day token, daily runs: warned with 42 to 66 hours left.
    val l                    = life(7 * Dy, usedAt = Some(T0.plusSeconds(4 * Dy)))
    val exp                  = T0.plusSeconds(7 * Dy)
    def run(leftHours: Long) =
      val r = exp.minusSeconds(leftHours * Hr)
      PatLifetime.warnAt(l, r, r.plusSeconds(Dy))
    run(67) shouldBe false
    run(65) shouldBe true
    run(43) shouldBe true
    run(30) shouldBe true
  }

  it should "not warn a token already past its expiry" in {
    val l = life(7 * Dy, usedAt = Some(T0.plusSeconds(6 * Dy)))
    PatLifetime.warnAt(l, T0.plusSeconds(7 * Dy), T0.plusSeconds(8 * Dy)) shouldBe false
  }

  "PatLifetime.stoppedByMaximum" should "tell a maximum's stop from a natural end" in {
    val after = T0.plusSeconds(10 * Dy)
    // Stored 90 days, stopped at 7 by the tenant's maximum.
    PatLifetime.stoppedByMaximum(life(7 * Dy, stored = Some(90 * Dy)), after) shouldBe true
    // No stored expiry, stopped by the tenant's maximum.
    PatLifetime.stoppedByMaximum(
      PatLife(T0, Some(T0.plusSeconds(7 * Dy)), None, Some(PatLimit.Tenant), Some(T0), false),
      after
    ) shouldBe true
    // Created under the maximum, stored its bound, reached it: a natural end.
    PatLifetime.stoppedByMaximum(life(7 * Dy), after) shouldBe false
    // Its own expiry.
    PatLifetime.stoppedByMaximum(
      life(7 * Dy, limitedBy = Some(PatLimit.Token)),
      after
    ) shouldBe false
    // Still live.
    PatLifetime.stoppedByMaximum(life(7 * Dy, stored = Some(90 * Dy)), T0.plusSeconds(Dy)) shouldBe
      false
  }

  "PatLifetime.reportStopped" should "report a stop only for a token worth a warning" in {
    val after = T0.plusSeconds(8 * Dy)
    PatLifetime.reportStopped(
      life(7 * Dy, stored = Some(90 * Dy), usedAt = Some(T0.plusSeconds(6 * Dy))),
      after
    ) shouldBe true
    PatLifetime.reportStopped(life(7 * Dy, stored = Some(90 * Dy), usedAt = None), after) shouldBe
      false
  }

  "PatNotices.of" should "list the expiring and the stopped tokens worth a warning" in {
    val now = T0.plusSeconds(6 * Dy)
    def rec(id: String, exp: Long, stored: Option[Long], usedAt: Option[Instant]) =
      PatRecord(
        id = id,
        userId = "u1",
        name = s"n-$id",
        createdAt = T0,
        expiresAt = Some(T0.plusSeconds(exp)),
        lastUsedAt = usedAt,
        revokedAt = None,
        limitedBy = Some(PatLimit.Tenant),
        storedExpiresAt = stored.map(T0.plusSeconds)
      )
    val notices = PatNotices.of(
      List(
        rec("expiring", 7 * Dy, Some(7 * Dy), Some(T0.plusSeconds(5 * Dy))),
        rec("stopped", 5 * Dy, Some(90 * Dy), Some(T0.plusSeconds(4 * Dy))),
        rec("unused", 7 * Dy, Some(7 * Dy), None),
        rec("far", 30 * Dy, Some(30 * Dy), Some(T0.plusSeconds(5 * Dy)))
      ),
      now
    )
    notices.expiring.map(_.id) shouldBe List("expiring")
    notices.stopped.map(_.id) shouldBe List("stopped")
  }

  it should "leave out a token made from a token, and one already replaced" in {
    val now  = T0.plusSeconds(6 * Dy)
    val used = Some(T0.plusSeconds(5 * Dy))
    def rec(
        id: String,
        name: String,
        created: Instant,
        exp: Option[Instant],
        parent: Option[String] = None,
        revoked: Boolean = false
    ) =
      PatRecord(
        id = id,
        userId = "u1",
        name = name,
        createdAt = created,
        expiresAt = exp,
        lastUsedAt = used,
        revokedAt = Option.when(revoked)(T0),
        parentId = parent,
        limitedBy = Some(PatLimit.Tenant),
        storedExpiresAt = exp
      )
    val ends    = Some(T0.plusSeconds(7 * Dy))
    val records = List(
      rec("child", "agent", T0, ends, parent = Some("root")),
      rec("old", "etl", T0, ends),
      rec("new", "etl", T0.plusSeconds(5 * Dy), Some(T0.plusSeconds(12 * Dy))),
      rec("kept", "app", T0, ends),
      // A later token of the same name that is revoked, or that ends sooner, replaces nothing.
      rec("app-revoked", "app", T0.plusSeconds(Dy), Some(T0.plusSeconds(30 * Dy)), revoked = true),
      rec("app-sooner", "app", T0.plusSeconds(Dy), Some(T0.plusSeconds(6 * Dy + Hr))),
      // Names compare exactly.
      rec("APP", "App", T0.plusSeconds(Dy), Some(T0.plusSeconds(30 * Dy)))
    )
    PatNotices.of(records, now).expiring.map(_.id) shouldBe List("app-sooner", "kept")
    PatNotices.replaced(records(1), records, now) shouldBe true
    PatNotices.replaced(records(3), records, now) shouldBe false
    PatNotices.warnable(records.head, records, now) shouldBe false
  }

  it should "count a replacement that never ends" in {
    val now = T0.plusSeconds(6 * Dy)
    val old = PatRecord("old", "u1", "etl", T0, Some(T0.plusSeconds(7 * Dy)), Some(now), None)
    val neu = PatRecord("new", "u1", "etl", T0.plusSeconds(Dy), None, None, None)
    PatNotices.replaced(old, List(old, neu), now) shouldBe true
  }
