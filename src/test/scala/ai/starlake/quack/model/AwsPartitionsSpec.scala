package ai.starlake.quack.model

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class AwsPartitionsSpec extends AnyFlatSpec with Matchers:

  "forRegion" should "place each region in its partition" in
    List(
      "us-east-1"      -> "aws",
      "eu-west-3"      -> "aws",
      "il-central-1"   -> "aws",
      "mx-central-1"   -> "aws",
      "cn-north-1"     -> "aws-cn",
      "us-gov-west-1"  -> "aws-us-gov",
      "eusc-de-east-1" -> "aws-eusc"
    ).foreach((region, id) =>
      withClue(region)(AwsPartitions.forRegion(region).map(_.id) shouldBe Some(id))
    )

  it should "place no isolated or malformed region" in
    List(
      "us-iso-east-1",
      "us-isob-east-1",
      "eu-isoe-west-1",
      "us-isof-south-1",
      "eusc-fr-east-1",
      "",
      "us-east",
      "US-EAST-1",
      "us-east-1a"
    ).foreach(region => withClue(region)(AwsPartitions.forRegion(region) shouldBe None))

  "stsEndpoint" should "use each partition's domain" in {
    def endpoint(region: String) = AwsPartitions.forRegion(region).get.stsEndpoint(region)
    endpoint("us-east-1") shouldBe "https://sts.us-east-1.amazonaws.com/"
    endpoint("cn-north-1") shouldBe "https://sts.cn-north-1.amazonaws.com.cn/"
    endpoint("us-gov-west-1") shouldBe "https://sts.us-gov-west-1.amazonaws.com/"
    endpoint("eusc-de-east-1") shouldBe "https://sts.eusc-de-east-1.amazonaws.eu/"
  }

  "byId" should "find the four partitions and nothing else" in {
    AwsPartitions.all.map(_.id) shouldBe List("aws", "aws-cn", "aws-us-gov", "aws-eusc")
    AwsPartitions.byId("aws-iso") shouldBe None
  }
