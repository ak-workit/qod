package ai.starlake.quack.edge.workload

import ai.starlake.quack.model.AwsPartitions
import io.circe.parser.parse
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.URLDecoder
import java.net.http.HttpRequest
import java.nio.charset.StandardCharsets.UTF_8
import java.time.{Clock, Instant, ZoneOffset}
import java.util.Base64
import scala.io.Source

object AwsWorkloadVerifierSpec:
  val Subject   = "arn:aws:iam::123456789012:role/examplereader"
  val CallerArn = "arn:aws:sts::123456789012:assumed-role/ExampleReader/session"
  val Audience  = "warehouse.example.com"
  val Region    = "us-east-1"
  val Now       = Clock.fixed(Instant.parse("2026-01-02T03:04:30Z"), ZoneOffset.UTC)
  val Query     =
    "Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Algorithm=AWS4-HMAC-SHA256" +
      "&X-Amz-Credential=EXAMPLEACCESSKEY0001%2F20260102%2Fus-east-1%2Fsts%2Faws4_request" +
      "&X-Amz-Date=20260102T030400Z&X-Amz-Expires=60" +
      "&X-Amz-SignedHeaders=host%3Bx-qod-workload-audience&X-Amz-Security-Token=example%2B%2F%3D" +
      s"&X-Amz-Signature=${"a" * 64}"

  def proof(query: String = Query): String =
    AwsWorkloadVerifier.Prefix + Base64.getUrlEncoder
      .withoutPadding()
      .encodeToString(query.getBytes(UTF_8))

  def identity(arn: String = CallerArn, account: String = "123456789012"): String =
    s"""{"GetCallerIdentityResponse":{"GetCallerIdentityResult":{"Account":"$account","Arn":"$arn","UserId":"AROA:session"}}}"""

  def stsAnswering(body: String): HttpRequest => Either[String, (Int, String)] = _ =>
    Right(200 -> body)

class AwsWorkloadVerifierSpec extends AnyFlatSpec with Matchers:
  import AwsWorkloadVerifierSpec.*

  private val noSts: HttpRequest => Either[String, (Int, String)] = _ => fail("unexpected STS call")

  "readProof" should "read the region and partition of a well-formed proof" in {
    val p = new AwsWorkloadVerifier(Now, noSts).readProof(proof()).toOption.get
    (p.rawQuery, p.region, p.partition.id) shouldBe ((Query, Region, "aws"))
  }

  it should "refuse a malformed, ambiguous or wrongly scoped proof" in {
    val v = new AwsWorkloadVerifier(Now, noSts)
    List(
      "https://example.com/?" + Query,
      Query + "&Action=GetCallerIdentity",
      Query + "&action=GetCallerIdentity",
      Query + "&%41ction=GetCallerIdentity",
      Query + "&extra=1",
      Query.replace("GetCallerIdentity", "AssumeRole"),
      Query.replace("%2Fsts%2F", "%2Fiam%2F"),
      Query.replace("%2F20260102%2F", "%2F20260101%2F"),
      Query.replace("20260102T030400Z", "20260132T030400Z"),
      Query.replace("Expires=60", "Expires=61"),
      Query.replace("Expires=60", "Expires=0"),
      Query.replace("host%3Bx-qod-workload-audience", "host"),
      Query.replace("x-qod-workload-audience", "x-qod-iam-audience"),
      Query.replace("example%2B", "example%ZZ"),
      Query.replace("example%2B", s"${"x" * 13000}%2B")
    ).foreach(q =>
      withClue(q.take(120))(v.readProof(proof(q)) shouldBe Left(WorkloadCategory.MalformedProof))
    )
    v.readProof(AwsWorkloadVerifier.Prefix + "!") shouldBe Left(WorkloadCategory.MalformedProof)
    v.readProof("qod_wi_v1_jwt_x") shouldBe Left(WorkloadCategory.MalformedProof)
  }

  it should "refuse a region botocore's patterns admit that is no plain lowercase region" in {
    // botocore's region patterns read `\w`, so `us-EAST-1` and `us-ea_st-1` place in `aws`; only
    // a lowercase region of letters, digits and '-' reaches an endpoint's host name.
    AwsPartitions.forRegion("us-EAST-1").map(_.id) shouldBe Some("aws")
    AwsPartitions.forRegion("us-ea_st-1").map(_.id) shouldBe Some("aws")
    val v = new AwsWorkloadVerifier(Now, noSts)
    List("us-EAST-1", "us-ea_st-1", "us-east-1.example.com").foreach { region =>
      val q = Query.replace("%2Fus-east-1%2F", s"%2F$region%2F")
      withClue(region)(v.readProof(proof(q)) shouldBe Left(WorkloadCategory.MalformedProof))
    }
  }

  it should "refuse an expired proof and one signed more than five minutes ahead" in {
    val v = new AwsWorkloadVerifier(Now, noSts)
    v.readProof(proof(Query.replace("030400Z", "030330Z"))) shouldBe Left(
      WorkloadCategory.ExpiredProof
    )
    v.readProof(proof(Query.replace("030400Z", "030931Z"))) shouldBe Left(
      WorkloadCategory.ExpiredProof
    )
    v.readProof(proof(Query.replace("030400Z", "030930Z"))).isRight shouldBe true
  }

  it should "refuse a region of no supported partition" in {
    val q = Query.replace("%2Fus-east-1%2F", "%2Fus-iso-east-1%2F")
    new AwsWorkloadVerifier(Now, noSts).readProof(proof(q)) shouldBe Left(
      WorkloadCategory.RegionNotAllowed
    )
  }

  "verify" should "send the signed query to the region's STS endpoint with the audience header" in {
    val v = new AwsWorkloadVerifier(
      Now,
      request => {
        request.method() shouldBe "GET"
        request.uri().toString shouldBe s"https://sts.$Region.amazonaws.com/?$Query"
        request
          .headers()
          .firstValue(AwsWorkloadVerifier.AudienceHeader)
          .orElseThrow() shouldBe Audience
        request.headers().firstValue("Accept").orElseThrow() shouldBe "application/json"
        Right(200 -> identity())
      }
    )
    v.verify(v.readProof(proof()).toOption.get, Audience) shouldBe Right(
      AwsCaller(Subject, CallerArn)
    )
  }

  it should "use the partition's own domain" in {
    val q = Query.replace("%2Fus-east-1%2F", "%2Fcn-north-1%2F")
    val v = new AwsWorkloadVerifier(
      Now,
      request => {
        request.uri().toString should startWith("https://sts.cn-north-1.amazonaws.com.cn/?")
        Right(200 -> identity("arn:aws-cn:sts::123456789012:assumed-role/Loader/s"))
      }
    )
    v.verify(v.readProof(proof(q)).toOption.get, Audience) shouldBe
      Right(
        AwsCaller(
          "arn:aws-cn:iam::123456789012:role/loader",
          "arn:aws-cn:sts::123456789012:assumed-role/Loader/s"
        )
      )
  }

  it should "accept only an assumed role of the proof's partition and the answer's own account" in
    List(
      identity("arn:aws:iam::123456789012:user/ExampleReader"),
      identity("arn:aws:iam::123456789012:root"),
      identity("arn:aws-cn:sts::123456789012:assumed-role/ExampleReader/session"),
      identity(account = "000000000000"),
      "{}",
      "not json"
    ).foreach { body =>
      val v = new AwsWorkloadVerifier(Now, stsAnswering(body))
      withClue(body)(
        v.verify(v.readProof(proof()).toOption.get, Audience) shouldBe
          Left(AwsFailure.Refused(WorkloadCategory.NotARole))
      )
    }

  it should "tell a refusal from an outage, quoting nothing of the answer" in {
    def run(exchange: HttpRequest => Either[String, (Int, String)]) =
      val v = new AwsWorkloadVerifier(Now, exchange)
      v.verify(v.readProof(proof()).toOption.get, Audience)
    run(_ => Right(403 -> "signature failure")) shouldBe Left(
      AwsFailure.Refused(WorkloadCategory.RejectedBySts)
    )
    run(_ => Right(302 -> "redirect")) shouldBe Left(
      AwsFailure.Refused(WorkloadCategory.RejectedBySts)
    )
    run(_ => Right(429 -> "throttled")) shouldBe Left(AwsFailure.Unavailable("STS answered 429"))
    run(_ => Right(503 -> "server error")) shouldBe Left(AwsFailure.Unavailable("STS answered 503"))
    run(_ => Left("transport error")) shouldBe Left(AwsFailure.Unavailable("transport error"))
  }

  it should "read a 400 naming a throttling code as an outage, and any other 400 as a refusal" in {
    // STS throttles with HTTP 400 (its CommonErrors: ThrottlingException is `Throttling`, 400),
    // and under `Accept: application/json` its error answer is {"Error":{"Code":...},...}.
    def run(body: String) =
      val v = new AwsWorkloadVerifier(Now, _ => Right(400 -> body))
      v.verify(v.readProof(proof()).toOption.get, Audience)
    def error(code: String) =
      s"""{"Error":{"Code":"$code","Message":"Rate exceeded for 123456789012","Type":"Sender"},""" +
        """"RequestId":"b5c256d0-39df-4719-afb7-5421a652532c"}"""
    // botocore 1.44.23's retries/standard.py, ThrottledRetryableChecker._THROTTLED_ERROR_CODES.
    List(
      "Throttling",
      "ThrottlingException",
      "ThrottledException",
      "RequestThrottledException",
      "TooManyRequestsException",
      "ProvisionedThroughputExceededException",
      "TransactionInProgressException",
      "RequestLimitExceeded",
      "BandwidthLimitExceeded",
      "LimitExceededException",
      "RequestThrottled",
      "SlowDown",
      "PriorRequestNotComplete",
      "EC2ThrottledException"
    ).foreach(code =>
      withClue(code)(run(error(code)) shouldBe Left(AwsFailure.Unavailable("STS throttled")))
    )
    List(
      error("InvalidClientTokenId"),
      error("SignatureDoesNotMatch"),
      error("throttling"),
      "<ErrorResponse><Error><Code>Throttling</Code></Error></ErrorResponse>",
      "Throttling",
      """{"Code":"Throttling"}""",
      """{"Error":{"Code":["Throttling"]}}""",
      ""
    ).foreach(body =>
      withClue(body)(
        run(body) shouldBe Left(AwsFailure.Refused(WorkloadCategory.RejectedBySts))
      )
    )
  }

  "an AwsProof" should "print neither its query, its token nor its signature" in {
    val p = new AwsWorkloadVerifier(Now, noSts).readProof(proof()).toOption.get
    p.toString shouldBe "AwsProof(rawQuery=***REDACTED***,region=us-east-1,partition=aws)"
    List(Query, "example%2B%2F%3D", "example+/=", "a" * 64, "EXAMPLEACCESSKEY0001").foreach(s =>
      withClue(s)(p.toString should not include s)
    )
  }

  "the fixture the qod CLI signs" should "read, and reach STS as signed" in {
    val src  = Source.fromResource("workload/aws-proof-fixture.json")(using scala.io.Codec.UTF8)
    val json =
      try parse(src.mkString).toOption.get
      finally src.close()
    def field(k: String) = json.hcursor.get[String](k).toOption.get
    val at               = Clock.fixed(Instant.parse(field("now")), ZoneOffset.UTC)
    val bearer           = field("authorization").stripPrefix("Bearer ")
    val signed           =
      new String(Base64.getUrlDecoder.decode(bearer.stripPrefix(AwsWorkloadVerifier.Prefix)), UTF_8)
    val v = new AwsWorkloadVerifier(
      at,
      request => {
        request.uri().toString shouldBe s"https://sts.${field("region")}.amazonaws.com/?$signed"
        request
          .headers()
          .firstValue(AwsWorkloadVerifier.AudienceHeader)
          .orElseThrow() shouldBe field("audience")
        Right(200 -> identity())
      }
    )
    val p = v.readProof(bearer).toOption.get
    p.region shouldBe field("region")
    URLDecoder.decode(signed, UTF_8) should include(s"${field("region")}/sts/aws4_request")
    v.verify(p, field("audience")).isRight shouldBe true
    AwsPartitions.forRegion(field("region")).map(_.id) shouldBe Some("aws")
  }
