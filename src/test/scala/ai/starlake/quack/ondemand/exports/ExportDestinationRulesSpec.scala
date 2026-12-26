package ai.starlake.quack.ondemand.exports

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class ExportDestinationRulesSpec extends AnyFlatSpec with Matchers:
  import ExportDestinationRules.*

  private val limits = Limits(
    allowedEndpoints = List("http://127.0.0.1:9000"),
    maxBytes = 536870912L,
    maxLinkSec = 3600,
    managedBucket = Some("qod-managed")
  )

  private def in(
      name: String = "Finance",
      location: String = "s3://exports/finance",
      endpoint: Option[String] = None,
      maxBytes: Option[Long] = None,
      linkSeconds: Option[Int] = None
  ) = Input(name, location, "AKIAEXAMPLE", "s3cr3t", None, endpoint, None, maxBytes, linkSeconds)

  "validate" should "normalize the name and the folder, with 900 s links by default" in {
    val a = validate(in(), limits).toOption.get
    (a.name, a.location, a.linkSeconds, a.maxBytes) shouldBe
      ("finance", "s3://exports/finance/", 900, None)
  }

  it should "refuse a bucket's root, a glob, a dot segment and an alias" in
    List(
      "s3://exports/",
      "s3://exports",
      "s3://exports/a*/",
      "s3://exports/a/../b/",
      "https://exports/a/",
      "s3://Exports/a/",
      "s3://exports-s3alias/a/"
    ).foreach(l =>
      validate(in(location = l), limits).left.map(_._1) shouldBe Left("invalid_location")
    )

  it should "refuse the managed storage bucket" in {
    validate(in(location = "s3://qod-managed/exports/"), limits).left.map(_._1) shouldBe
      Left("managed_bucket")
  }

  it should "refuse an endpoint the operator does not list" in {
    validate(in(endpoint = Some("http://10.0.0.5:9000")), limits).left.map(_._1) shouldBe
      Left("endpoint_not_allowed")
    validate(in(endpoint = Some("http://127.0.0.1:9000")), limits).isRight shouldBe true
  }

  it should "refuse a bad name" in
    List("", "-x", "a b", "a/b", "x" * 64).foreach { n =>
      validate(in(name = n), limits).left.map(_._1) shouldBe Left("invalid_name")
    }

  it should "hold the size and link limits to the manager's" in {
    validate(in(maxBytes = Some(0)), limits).left.map(_._1) shouldBe Left("invalid_max_bytes")
    validate(in(maxBytes = Some(536870913L)), limits).left.map(_._1) shouldBe
      Left("invalid_max_bytes")
    validate(in(maxBytes = Some(1024L)), limits).map(_.maxBytes) shouldBe Right(Some(1024L))
    validate(in(linkSeconds = Some(3601)), limits).left.map(_._1) shouldBe
      Left("invalid_link_seconds")
    validate(in(linkSeconds = Some(0)), limits).map(_.linkSeconds) shouldBe Right(0)
    validate(in(), limits.copy(maxLinkSec = 60)).map(_.linkSeconds) shouldBe Right(60)
  }

  it should "never print the secret" in {
    in().toString should not include "s3cr3t"
    validate(in(), limits).toOption.get.toString should not include "s3cr3t"
  }

  "normalizeName" should "read a name as the store keeps it" in {
    List("Finance", "  FINANCE ", "finance", "Fin_Ance-2").foreach { raw =>
      normalizeName(raw) shouldBe ExportDestination.storedName(raw.trim)
    }
    normalizeName("  FINANCE ") shouldBe "finance"
  }
