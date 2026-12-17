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

  "kind" should "take aws, azure and gcp, and name the kind this release does not verify yet" in {
    WorkloadRules.kind("AWS") shouldBe Right(WorkloadKind.Aws)
    WorkloadRules.kind(" Azure ") shouldBe Right(WorkloadKind.Azure)
    WorkloadRules.kind("GCP") shouldBe Right(WorkloadKind.Gcp)
    code(WorkloadRules.kind("oidc")) shouldBe "unsupported_kind"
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
    code(WorkloadRules.config(WorkloadKind.Oidc, Json.obj())) shouldBe "unsupported_kind"
    code(WorkloadRules.subject(WorkloadKind.Oidc, "oidc:x", "sub")) shouldBe "unsupported_kind"
  }

  private val Tid            = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
  private def entra(v: Json) = Json.obj("entraTenantId" -> v)

  "azureConfig" should "take one Entra tenant id, stored lowercase and keyed azure:<id>" in {
    WorkloadRules.config(
      WorkloadKind.Azure,
      entra(Json.fromString(s" ${Tid.toUpperCase} "))
    ) shouldBe
      Right((entra(Json.fromString(Tid)), s"azure:$Tid"))
    List(
      Json.obj(),
      entra(Json.fromString("")),
      entra(Json.fromString("contoso.onmicrosoft.com")),
      entra(Json.fromString(s"{$Tid}")),
      entra(Json.fromString(Tid.replace("-", ""))),
      entra(Json.fromInt(1)),
      Json.obj("tenantId"      -> Json.fromString(Tid)),
      Json.obj("entraTenantId" -> Json.fromString(Tid), "extra" -> Json.True),
      Json.fromString(Tid)
    ).foreach(c =>
      withClue(c.noSpaces)(code(WorkloadRules.azureConfig(c)) shouldBe "invalid_config")
    )
  }

  "subject" should "read an Azure object id as its GUID, lowercased" in {
    val oid = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9"
    WorkloadRules.subject(WorkloadKind.Azure, s"azure:$Tid", s" ${oid.toUpperCase} ") shouldBe
      Right(oid)
    List("not-a-guid", "", "arn:aws:iam::123456789012:role/r", s"$oid-x").foreach(s =>
      withClue(s)(
        code(WorkloadRules.subject(WorkloadKind.Azure, s"azure:$Tid", s)) shouldBe "invalid_subject"
      )
    )
  }

  "gcpConfig" should "take only an empty object, keyed gcp" in {
    WorkloadRules.config(WorkloadKind.Gcp, Json.obj()) shouldBe Right((Json.obj(), "gcp"))
    List(
      Json.obj("projectId" -> Json.fromString("acme-prod")),
      Json.obj("regions"   -> Json.arr()),
      Json.arr(),
      Json.Null,
      Json.fromString("{}")
    ).foreach(c => withClue(c.noSpaces)(code(WorkloadRules.gcpConfig(c)) shouldBe "invalid_config"))
  }

  "subject" should "read a gcp subject as a service account's unique id, its digits only" in {
    val id = "112233445566778899001"
    WorkloadRules.subject(WorkloadKind.Gcp, "gcp", s" $id ") shouldBe Right(id)
    WorkloadRules.subject(WorkloadKind.Gcp, "gcp", "1") shouldBe Right("1")
    WorkloadRules.subject(WorkloadKind.Gcp, "gcp", "1" * 32) shouldBe Right("1" * 32)
    List(
      "",
      "loader@acme-prod.iam.gserviceaccount.com",
      "serviceAccount:loader@acme-prod.iam.gserviceaccount.com",
      s"$id-x",
      "1" * 33,
      "-112233",
      "１２３" // full-width digits: not ASCII
    ).foreach(s =>
      withClue(s)(
        code(WorkloadRules.subject(WorkloadKind.Gcp, "gcp", s)) shouldBe "invalid_subject"
      )
    )
    WorkloadRules
      .subject(WorkloadKind.Gcp, "gcp", "loader@acme-prod.iam.gserviceaccount.com")
      .left
      .toOption
      .get should include("uniqueId")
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
