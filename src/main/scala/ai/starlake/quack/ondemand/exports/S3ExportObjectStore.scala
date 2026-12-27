package ai.starlake.quack.ondemand.exports

import software.amazon.awssdk.auth.credentials.{AwsBasicCredentials, StaticCredentialsProvider}
import software.amazon.awssdk.awscore.AwsRequestOverrideConfiguration
import software.amazon.awssdk.awscore.exception.AwsServiceException
import software.amazon.awssdk.core.checksums.{
  RequestChecksumCalculation,
  ResponseChecksumValidation
}
import software.amazon.awssdk.core.client.config.ClientOverrideConfiguration
import software.amazon.awssdk.core.exception.{AbortedException, SdkClientException}
import software.amazon.awssdk.core.sync.RequestBody
import software.amazon.awssdk.profiles.ProfileFile
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.s3.model.*
import software.amazon.awssdk.services.s3.presigner.S3Presigner
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest
import software.amazon.awssdk.services.s3.{S3Client, S3Configuration}

import java.io.ByteArrayInputStream
import java.net.URI
import java.time.Duration
import scala.concurrent.duration.FiniteDuration
import scala.jdk.CollectionConverters.*
import scala.jdk.DurationConverters.*
import scala.util.control.NonFatal

/** [[ExportObjectStore]] over the AWS SDK's synchronous client, with the destination's own keys:
  * never the manager's, the instance's credential chain or a user's. The SDK retries a part itself;
  * what it still answers past its retries comes back as a [[StoreFailure]].
  *
  * Every SDK failure is turned into a [[StoreFailure]] here and the exception dropped: its message
  * can quote the store's answer (a bucket policy, an account, a key id), so none is logged,
  * rethrown or kept. An interrupted call (a cancel or a kill) is never transient, as a stopped
  * export is not run again; the SDK leaves the thread's interrupt flag set.
  *
  * Only the destination says where the store is and how to sign: both the client and the presigner
  * get an explicit endpoint (AWS's own for the region when the destination names none, so no
  * `AWS_ENDPOINT_URL*` variable or `aws.endpointUrl*` property moves it), explicit keys and region,
  * FIPS and dual-stack off, and an empty profile file in place of `~/.aws/config` and
  * `~/.aws/credentials`. A store other than AWS gets checksums only where an operation requires
  * one, as many such stores refuse the SDK's default trailing checksums.
  */
final class S3ExportObjectStore(d: ExportDestination) extends ExportObjectStore:

  private val credentials =
    StaticCredentialsProvider.create(AwsBasicCredentials.create(d.accessKeyId, d.secretAccessKey))
  private val region    = Region.of(d.region.getOrElse("us-east-1"))
  private val endpoint  = S3ExportObjectStore.endpointOf(d.endpoint, region)
  private val pathStyle = d.urlStyle.contains("path")
  private val noProfile = ProfileFile.aggregator().build()

  private val client: S3Client =
    val b = S3Client
      .builder()
      .region(region)
      .endpointOverride(endpoint)
      .credentialsProvider(credentials)
      .forcePathStyle(pathStyle)
      .fipsEnabled(false)
      .dualstackEnabled(false)
      .overrideConfiguration(
        ClientOverrideConfiguration
          .builder()
          .defaultProfileFile(noProfile)
          .apiCallAttemptTimeout(Duration.ofMinutes(2))
          .apiCallTimeout(ExportObjectStore.CallBound.toJava)
          .build()
      )
    val checked =
      if d.endpoint.isEmpty then b
      else
        b.requestChecksumCalculation(RequestChecksumCalculation.WHEN_REQUIRED)
          .responseChecksumValidation(ResponseChecksumValidation.WHEN_REQUIRED)
    checked.build()

  private val presigner: S3Presigner =
    S3Presigner
      .builder()
      .region(region)
      .endpointOverride(endpoint)
      .credentialsProvider(credentials)
      .fipsEnabled(false)
      .dualstackEnabled(false)
      .serviceConfiguration(
        S3Configuration.builder().profileFile(noProfile).pathStyleAccessEnabled(pathStyle).build()
      )
      .build()

  def start(key: String): Either[StoreFailure, String] = call {
    client
      .createMultipartUpload(
        CreateMultipartUploadRequest.builder().bucket(d.bucket).key(key).build()
      )
      .uploadId()
  }

  def part(
      key: String,
      uploadId: String,
      number: Int,
      bytes: Array[Byte],
      length: Int
  ): Either[StoreFailure, UploadedPart] = call {
    val r = client.uploadPart(
      UploadPartRequest
        .builder()
        .bucket(d.bucket)
        .key(key)
        .uploadId(uploadId)
        .partNumber(number)
        .contentLength(length.toLong)
        .build(),
      RequestBody.fromInputStream(new ByteArrayInputStream(bytes, 0, length), length.toLong)
    )
    UploadedPart(number, r.eTag())
  }

  def complete(
      key: String,
      uploadId: String,
      parts: List[UploadedPart]
  ): Either[StoreFailure, Unit] =
    call {
      client.completeMultipartUpload(
        CompleteMultipartUploadRequest
          .builder()
          .bucket(d.bucket)
          .key(key)
          .uploadId(uploadId)
          .multipartUpload(
            CompletedMultipartUpload
              .builder()
              .parts(
                parts
                  .map(p => CompletedPart.builder().partNumber(p.number).eTag(p.etag).build())
                  .asJava
              )
              .build()
          )
          .build()
      )
      ()
    }

  def abort(key: String, uploadId: String): Either[StoreFailure, Unit] = call {
    client.abortMultipartUpload(
      AbortMultipartUploadRequest.builder().bucket(d.bucket).key(key).uploadId(uploadId).build()
    )
    ()
  }

  def exists(key: String, within: FiniteDuration): Either[StoreFailure, Boolean] =
    val bound = AwsRequestOverrideConfiguration.builder().apiCallTimeout(within.toJava).build()
    call(
      client.headObject(
        HeadObjectRequest
          .builder()
          .bucket(d.bucket)
          .key(key)
          .overrideConfiguration(bound)
          .build()
      )
    ) match
      case Right(_)                         => Right(true)
      case Left(StoreFailure(Some(404), _)) => Right(false)
      case Left(f)                          => Left(f)

  /** Signs the answer's `Content-Disposition` too, so a browser saves the file under its name
    * instead of showing it. [[ExportNaming]] puts no character in a name that the quotes would need
    * escaped.
    */
  def link(key: String, seconds: Int): String =
    val name = key.drop(key.lastIndexOf('/') + 1)
    presigner
      .presignGetObject(
        GetObjectPresignRequest
          .builder()
          .signatureDuration(Duration.ofSeconds(seconds.toLong))
          .getObjectRequest(
            GetObjectRequest
              .builder()
              .bucket(d.bucket)
              .key(key)
              .responseContentDisposition(s"attachment; filename=\"$name\"")
              .build()
          )
          .build()
      )
      .url()
      .toString

  def close(): Unit =
    try client.close()
    finally presigner.close()

  private def call[A](f: => A): Either[StoreFailure, A] =
    try Right(f)
    catch
      case e: AwsServiceException => Left(S3ExportObjectStore.failureOf(e))
      case _: AbortedException    => Left(StoreFailure(None, transient = false))
      case _: SdkClientException  => Left(StoreFailure(None, transient = true))
      case NonFatal(_)            => Left(StoreFailure(None, transient = false))

object S3ExportObjectStore:

  /** `host[:port]` is TLS, `http://host[:port]` plain, as `UserS3CredentialRules` stores them. */
  private[exports] def endpointUri(e: String): URI =
    if e.startsWith("http://") || e.startsWith("https://") then URI.create(e)
    else URI.create(s"https://$e")

  /** The destination's endpoint, else AWS's own S3 endpoint for the region (its partition's: a
    * China region's is under `amazonaws.com.cn`).
    */
  private[exports] def endpointOf(endpoint: Option[String], region: Region): URI =
    endpoint.fold(URI.create(s"https://${S3Client.serviceMetadata().endpointFor(region)}"))(
      endpointUri
    )

  /** Error codes worth another try besides the SDK's throttling ones. */
  private val TransientCodes = Set("InternalError", "RequestTimeout")

  /** A store's refusal by its HTTP status and error code only, never its message. A status below
    * 300 is no answer of the store's (CompleteMultipartUpload can answer 200 with an error in its
    * body), so it is reported as none, and transient unless its error code says otherwise; a status
    * the SDK could not read (0) likewise.
    */
  private[exports] def failureOf(e: AwsServiceException): StoreFailure =
    val status = e.statusCode()
    val code   = Option(e.awsErrorDetails()).flatMap(x => Option(x.errorCode())).filter(_.nonEmpty)
    val again  = e.isThrottlingException || code.exists(TransientCodes)
    if status < 300 then StoreFailure(None, transient = again || code.isEmpty)
    else StoreFailure(Some(status), again || status >= 500 || status == 429)
