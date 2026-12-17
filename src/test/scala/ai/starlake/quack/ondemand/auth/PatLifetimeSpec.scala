package ai.starlake.quack.ondemand.auth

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
