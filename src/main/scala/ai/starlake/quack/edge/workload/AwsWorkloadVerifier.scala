package ai.starlake.quack.edge.workload

import ai.starlake.quack.edge.BoundedHttp
import ai.starlake.quack.model.{AwsPartition, AwsPartitions, FederatedSecret, WorkloadRules}

import java.net.{URI, URLDecoder}
import java.net.http.HttpRequest
import java.nio.charset.StandardCharsets.UTF_8
import java.time.format.{DateTimeFormatter, ResolverStyle}
import java.time.{Clock, Instant}
import java.util.Base64
import scala.util.Try

/** An AWS proof as read: the presigned query, the region its credential scope names, and that
  * region's partition.
  */
final case class AwsProof(rawQuery: String, region: String, partition: AwsPartition):
  /** Prints the query as [[FederatedSecret.RedactedMarker]]: it holds the session token and the
    * signature, which STS takes again for the same audience until the proof expires, so no log line
    * built from a proof carries them. Equality and `copy` are untouched.
    */
  override def toString: String =
    s"AwsProof(rawQuery=${FederatedSecret.RedactedMarker},region=$region,partition=${partition.id})"

/** Who STS said signed the proof: the role as stored in a mapping, and the assumed-role ARN. */
final case class AwsCaller(subject: String, callerArn: String)

sealed trait AwsFailure
object AwsFailure:
  /** The proof does not sign in; `category` is a [[WorkloadCategory]]. */
  final case class Refused(category: String) extends AwsFailure

  /** STS could not answer; the caller may retry. */
  final case class Unavailable(cause: String) extends AwsFailure

/** Verifies `qod_wi_v1_aws_<base64url of a presigned STS GetCallerIdentity query>` (PR #482 by
  * Daniel Zurawski): the query is checked for shape before any call, then sent to the regional STS
  * endpoint of its own region with the audience header it signed, and the answer must name an
  * assumed role of the answer's own account.
  */
final class AwsWorkloadVerifier private[quack] (
    clock: Clock,
    exchange: HttpRequest => Either[String, (Int, String)]
):
  import AwsWorkloadVerifier.*

  /** The proof's query, region and partition, or a [[WorkloadCategory]]; no network call. */
  def readProof(proof: String): Either[String, AwsProof] =
    val shape = for
      encoded <- Option.when(proof.startsWith(Prefix) && proof.length <= MaxProofChars)(
        proof.stripPrefix(Prefix)
      )
      if encoded.matches("[A-Za-z0-9_-]+")
      raw <- Try(new String(Base64.getUrlDecoder.decode(encoded), UTF_8)).toOption
      if raw.matches("[A-Za-z0-9._~%=&/-]+")
      params <- parseQuery(raw)
      if params.keySet == RequiredParams || params.keySet == RequiredParams + "X-Amz-Security-Token"
      if params("Action") == "GetCallerIdentity" && params("Version") == "2011-06-15"
      if params("X-Amz-Algorithm") == "AWS4-HMAC-SHA256"
      if params("X-Amz-SignedHeaders") == s"host;$AudienceHeader"
      if params("X-Amz-Signature").matches("[a-f0-9]{64}")
      date = params("X-Amz-Date")
      if date.matches("[0-9]{8}T[0-9]{6}Z")
      region   <- credentialRegion(params("X-Amz-Credential"), date)
      signedAt <- Try(Instant.from(SigningTime.parse(date))).toOption
      seconds  <- params("X-Amz-Expires").toIntOption.filter(s => s >= 1 && s <= MaxExpiresSec)
    yield (raw, region, signedAt, seconds)
    shape match
      case None                                   => Left(WorkloadCategory.MalformedProof)
      case Some((raw, region, signedAt, seconds)) =>
        val now = clock.instant()
        if signedAt.isAfter(now.plusSeconds(ClockSkewSec)) ||
          !now.isBefore(signedAt.plusSeconds(seconds.toLong))
        then Left(WorkloadCategory.ExpiredProof)
        else
          AwsPartitions.forRegion(region) match
            case None            => Left(WorkloadCategory.RegionNotAllowed)
            case Some(partition) => Right(AwsProof(raw, region, partition))

  /** Ask STS who signed `proof` for `audience`. */
  def verify(proof: AwsProof, audience: String): Either[AwsFailure, AwsCaller] =
    val request = HttpRequest
      .newBuilder(URI.create(s"${proof.partition.stsEndpoint(proof.region)}?${proof.rawQuery}"))
      .header(AudienceHeader, audience)
      .header("Accept", "application/json")
      .GET()
      .build()
    exchange(request) match
      case Left(cause)        => Left(AwsFailure.Unavailable(cause))
      case Right((200, body)) =>
        callerOf(body, proof.partition.id).toRight(AwsFailure.Refused(WorkloadCategory.NotARole))
      case Right((status, _)) if status == 429 || status >= 500 =>
        Left(AwsFailure.Unavailable(s"STS answered $status"))
      case Right((400, body)) if throttled(body) => Left(AwsFailure.Unavailable("STS throttled"))
      case Right(_) => Left(AwsFailure.Refused(WorkloadCategory.RejectedBySts))

object AwsWorkloadVerifier:
  val Prefix         = "qod_wi_v1_aws_"
  val AudienceHeader = "x-qod-workload-audience"

  /** The longest proof read, prefix included: a role session's security token is about 2 KiB,
    * base64 adds a third.
    */
  val MaxProofChars = 12288

  /** The longest `X-Amz-Expires` taken: a proof is good for at most a minute. */
  val MaxExpiresSec = 60

  /** How far ahead of this server's clock a proof may be signed. */
  val ClockSkewSec = 300L

  /** STS exchanges in flight at once, past which a sign-in is answered unavailable at once. One
    * origin takes at most half of them ([[BoundedHttp.Exchanges]]), so at most 16 go to any one
    * regional STS host at once.
    */
  val MaxExchanges   = 32
  val MaxAnswerBytes = 8192
  val TimeoutMs      = 5000L

  private val SigningTime =
    DateTimeFormatter.ofPattern("uuuuMMdd'T'HHmmssX").withResolverStyle(ResolverStyle.STRICT)
  private val RequiredParams = Set(
    "Action",
    "Version",
    "X-Amz-Algorithm",
    "X-Amz-Credential",
    "X-Amz-Date",
    "X-Amz-Expires",
    "X-Amz-SignedHeaders",
    "X-Amz-Signature"
  )

  /** The error codes that say a request was throttled: botocore 1.44.23's (`retries/standard.py`,
    * `ThrottledRetryableChecker._THROTTLED_ERROR_CODES`), the union of the codes its services
    * answer for throttling. STS answers throttling with HTTP 400, not 429.
    */
  private val ThrottlingCodes = Set(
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
  )
  // The ARN STS answers with for a role session: arn:<partition>:sts::<account>:assumed-role/<role>/<session>.
  private val AssumedRole =
    """arn:([a-z][a-z-]*):sts::([0-9]{12}):assumed-role/([A-Za-z0-9_+=,.@-]{1,64})/([A-Za-z0-9_+=,.@-]{1,64})""".r

  /** The production verifier: STS through [[BoundedHttp]], the query kept out of any error text. */
  def apply(): AwsWorkloadVerifier =
    val exchanges = new BoundedHttp.Exchanges(MaxExchanges)
    new AwsWorkloadVerifier(
      Clock.systemUTC(),
      request =>
        BoundedHttp.send(
          request,
          MaxAnswerBytes,
          TimeoutMs,
          "AWS STS",
          exchanges,
          secret = Some(request.uri().getRawQuery)
        )
    )

  private def credentialRegion(credential: String, date: String): Option[String] =
    credential.split("/", -1).toList match
      case key :: day :: region :: "sts" :: "aws4_request" :: Nil
          if key.matches("[A-Z0-9]{16,128}") && day == date.take(8) &&
            region.matches("[a-z0-9-]{1,32}") =>
        Some(region)
      case _ => None

  private def parseQuery(raw: String): Option[Map[String, String]] =
    val pairs = raw.split("&", -1).toList.map(_.split("=", 2))
    if !pairs.forall(pair => pair.length == 2 && pair(1).nonEmpty) then None
    else
      Try(pairs.map(pair => pair(0) -> URLDecoder.decode(pair(1), UTF_8)).toMap).toOption
        .filter(_.size == pairs.size)

  /** True when an STS error answer names a throttling code. Under `Accept: application/json` STS
    * answers an error as
    * `{"Error":{"Code":"...","Message":"...","Type":"Sender"},"RequestId":"..."}` (checked against
    * sts.us-east-1); a body that is not that JSON is no throttling. Only the code is read, and
    * nothing of the body is passed on.
    */
  private def throttled(body: String): Boolean =
    io.circe.parser
      .parse(body)
      .toOption
      .flatMap(_.hcursor.downField("Error").get[String]("Code").toOption)
      .exists(ThrottlingCodes)

  private def callerOf(body: String, partition: String): Option[AwsCaller] =
    for
      json <- io.circe.parser.parse(body).toOption
      identity = json.hcursor
        .downField("GetCallerIdentityResponse")
        .downField("GetCallerIdentityResult")
      account <- identity.get[String]("Account").toOption
      arn     <- identity.get[String]("Arn").toOption
      caller  <- arn match
        case AssumedRole(p, `account`, role, _) if p == partition =>
          Some(AwsCaller(WorkloadRules.awsRoleSubject(p, account, role), arn))
        case _ => None
    yield caller
