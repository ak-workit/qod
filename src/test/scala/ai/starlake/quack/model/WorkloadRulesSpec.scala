package ai.starlake.quack.model

import io.circe.Json
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class WorkloadRulesSpec extends AnyFlatSpec with Matchers:

  private def regions(rs: String*): Json =
    Json.obj("regions" -> Json.fromValues(rs.map(Json.fromString)))
  private def code[A](e: Either[String, A]): String =
    e.fold(_.takeWhile(_ != ':'), a => fail(s"expected a refusal, got Right($a)"))

  "name" should "take 1 to 63 letters, digits, '_' or '-', starting with a letter" in {
    WorkloadRules.name(" corp-aws ") shouldBe Right("corp-aws")
    WorkloadRules.name("a" * 63) shouldBe Right("a" * 63)
    List("", "1aws", "a" * 64, "corp aws", "corp.aws", "é").foreach(n =>
      withClue(n)(code(WorkloadRules.name(n)) shouldBe "invalid_name")
    )
  }

  "kind" should "take aws, and name the kinds this release does not verify yet" in {
    WorkloadRules.kind("AWS") shouldBe Right(WorkloadKind.Aws)
    List("azure", "gcp", "oidc").foreach(k =>
      withClue(k)(code(WorkloadRules.kind(k)) shouldBe "unsupported_kind")
    )
    code(WorkloadRules.kind("iam")) shouldBe "invalid_kind"
  }

  "audience" should "read blank as the deployment's" in {
    WorkloadRules.audience(None) shouldBe Right(None)
    WorkloadRules.audience(Some("  ")) shouldBe Right(None)
    WorkloadRules.audience(Some(" warehouse.example.com ")) shouldBe Right(
      Some("warehouse.example.com")
    )
    WorkloadRules.audience(Some("https://qod.example.com/flight")) shouldBe
      Right(Some("https://qod.example.com/flight"))
    List("a b", "a\nb", "x" * 256, "a;b").foreach(a =>
      withClue(a)(code(WorkloadRules.audience(Some(a))) shouldBe "invalid_audience")
    )
  }

  "awsConfig" should "store the regions sorted and distinct, keyed by their partition" in {
    WorkloadRules.awsConfig(regions("eu-west-3", "eu-west-1", "eu-west-3")) shouldBe
      Right((regions("eu-west-1", "eu-west-3"), "aws:aws"))
    WorkloadRules.awsConfig(regions("cn-north-1")) shouldBe Right(
      (regions("cn-north-1"), "aws:aws-cn")
    )
    WorkloadRules.awsConfig(regions("eusc-de-east-1")).map(_._2) shouldBe Right("aws:aws-eusc")
  }

  it should "refuse anything else" in
    List(
      Json.obj(),
      Json.fromString("eu-west-3"),
      regions(),
      regions((1 to 33).map(i => s"eu-west-$i")*),
      regions("eu-west-3", "cn-north-1"),
      regions("us-iso-east-1"),
      regions("EU-WEST-3"),
      // botocore's `\w+` places these in `aws`: only the lowercase region pattern refuses them
      regions("us-EAST-1"),
      regions("us-east_x-1"),
      Json.obj("regions" -> Json.arr(Json.fromInt(1))),
      Json.obj("regions" -> Json.arr(Json.fromString("eu-west-3")), "extra" -> Json.True)
    ).foreach(c => withClue(c.noSpaces)(code(WorkloadRules.awsConfig(c)) shouldBe "invalid_config"))

  "config" should "refuse a kind this release does not verify" in {
    code(WorkloadRules.config(WorkloadKind.Azure, Json.obj())) shouldBe "unsupported_kind"
  }

  "subject" should "read a role ARN as the role without its path, its name lowercased" in {
    WorkloadRules.subject(
      WorkloadKind.Aws,
      "aws:aws",
      "arn:aws:iam::123456789012:role/etl/Loader"
    ) shouldBe
      Right("arn:aws:iam::123456789012:role/loader")
    WorkloadRules.subject(
      WorkloadKind.Aws,
      "aws:aws",
      "arn:aws:sts::123456789012:assumed-role/Loader/i-0abc"
    ) shouldBe Right("arn:aws:iam::123456789012:role/loader")
    WorkloadRules.subject(
      WorkloadKind.Aws,
      "aws:aws-cn",
      "arn:aws-cn:iam::123456789012:role/x"
    ) shouldBe
      Right("arn:aws-cn:iam::123456789012:role/x")
  }

  it should "refuse another partition, a user, the root and garbage" in
    List(
      "arn:aws-cn:iam::123456789012:role/loader",
      "arn:aws:iam::123456789012:user/alice",
      "arn:aws:iam::123456789012:root",
      "arn:aws:iam::12345:role/loader",
      "loader",
      ""
    ).foreach(s =>
      withClue(s)(
        code(WorkloadRules.subject(WorkloadKind.Aws, "aws:aws", s)) shouldBe "invalid_subject"
      )
    )

  "newId" should "be 32 lowercase hex digits" in {
    WorkloadRules.newId() should fullyMatch regex "[0-9a-f]{32}"
  }
