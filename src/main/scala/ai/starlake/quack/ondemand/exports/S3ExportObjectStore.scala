package ai.starlake.quack.ondemand.exports

import software.amazon.awssdk.auth.credentials.{AwsBasicCredentials, StaticCredentialsProvider}
import software.amazon.awssdk.core.client.config.ClientOverrideConfiguration
import software.amazon.awssdk.core.exception.SdkClientException
import software.amazon.awssdk.core.sync.RequestBody
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.s3.model.*
import software.amazon.awssdk.services.s3.presigner.S3Presigner
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest
import software.amazon.awssdk.services.s3.{S3Client, S3Configuration}

import java.io.ByteArrayInputStream
import java.net.URI
import java.time.Duration
import scala.jdk.CollectionConverters.*
import scala.util.control.NonFatal

/** [[ExportObjectStore]] over the AWS SDK's synchronous client, with the destination's own keys:
  * never the manager's, the instance's credential chain or a user's. The SDK retries a part itself;
  * what it still answers past its retries comes back as a [[StoreFailure]].
  *
  * Every SDK failure is turned into a [[StoreFailure]] here and the exception dropped: its message
  * can quote the store's answer (a bucket policy, an account, a key id), so none is logged,
  * rethrown or kept.
  */
final class S3ExportObjectStore(d: ExportDestination) extends ExportObjectStore:

  private val credentials =
    StaticCredentialsProvider.create(AwsBasicCredentials.create(d.accessKeyId, d.secretAccessKey))
  private val region    = Region.of(d.region.getOrElse("us-east-1"))
  private val endpoint  = d.endpoint.map(S3ExportObjectStore.endpointUri)
  private val pathStyle = d.urlStyle.contains("path")

  private val client: S3Client =
    val b = S3Client
      .builder()
      .region(region)
      .credentialsProvider(credentials)
      .forcePathStyle(pathStyle)
      .overrideConfiguration(
        ClientOverrideConfiguration
          .builder()
          .apiCallAttemptTimeout(Duration.ofMinutes(2))
          .apiCallTimeout(Duration.ofMinutes(5))
          .build()
      )
    endpoint.fold(b)(b.endpointOverride).build()

  private val presigner: S3Presigner =
    val b = S3Presigner
      .builder()
      .region(region)
      .credentialsProvider(credentials)
      .serviceConfiguration(S3Configuration.builder().pathStyleAccessEnabled(pathStyle).build())
    endpoint.fold(b)(b.endpointOverride).build()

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

  def link(key: String, seconds: Int): String =
    presigner
      .presignGetObject(
        GetObjectPresignRequest
          .builder()
          .signatureDuration(Duration.ofSeconds(seconds.toLong))
          .getObjectRequest(GetObjectRequest.builder().bucket(d.bucket).key(key).build())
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
      case e: S3Exception =>
        Left(
          S3ExportObjectStore.failureOf(
            e.statusCode(),
            Option(e.awsErrorDetails()).flatMap(x => Option(x.errorCode()))
          )
        )
      case _: SdkClientException => Left(StoreFailure(None, transient = true))
      case NonFatal(_)           => Left(StoreFailure(None, transient = false))

object S3ExportObjectStore:

  /** `host[:port]` is TLS, `http://host[:port]` plain, as `UserS3CredentialRules` stores them. */
  def endpointUri(e: String): URI =
    if e.startsWith("http://") || e.startsWith("https://") then URI.create(e)
    else URI.create(s"https://$e")

  private val Throttling =
    Set(
      "SlowDown",
      "Throttling",
      "ThrottlingException",
      "RequestLimitExceeded",
      "TooManyRequestsException"
    )

  /** A store's refusal by its HTTP status and error code only. A status the SDK could not read (0)
    * is no answer, and transient.
    */
  def failureOf(status: Int, code: Option[String]): StoreFailure =
    if status <= 0 then StoreFailure(None, transient = true)
    else StoreFailure(Some(status), status >= 500 || status == 429 || code.exists(Throttling))
