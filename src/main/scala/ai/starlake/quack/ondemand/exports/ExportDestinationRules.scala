package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.model.{FederatedSecret, UserS3CredentialRules}

import java.nio.charset.StandardCharsets

/** What a tenant's export destination may be (issue 495, decision 6), checked on every write.
  * Location, keys, region, URL style and the endpoint allowlist are a user S3 credential's rules
  * ([[UserS3CredentialRules]]); a destination is also never a bucket's root, never QoD's managed
  * storage bucket, and its limits stay within the manager's. Whether it lies in a database's data
  * folder needs the live data paths: the service checks that. No refusal quotes a key.
  */
object ExportDestinationRules:

  val DefaultLinkSeconds: Int = 900

  private val NameRe = "^[a-z0-9][a-z0-9_-]{0,62}$".r

  private val LocationRefusal =
    "invalid_location" -> ("a destination is s3://<bucket>/<folder>/: a lowercase bucket, whole " +
      "path segments, no empty, '.' or '..' segment, and no '%', '?', '#', '\\' or glob character")

  /** The longest folder under which every key an export can make fits the 1024 bytes S3 takes. */
  private val MaxFolderBytes = 1024 - ExportNaming.MaxKeyUnderFolder

  private def utf8Length(s: String): Int = s.getBytes(StandardCharsets.UTF_8).length

  final case class Input(
      name: String,
      location: String,
      accessKeyId: String,
      secretAccessKey: String,
      region: Option[String] = None,
      endpoint: Option[String] = None,
      urlStyle: Option[String] = None,
      maxBytes: Option[Long] = None,
      linkSeconds: Option[Int] = None
  ):
    override def toString: String =
      s"Input(name=$name,location=$location,accessKeyId=$accessKeyId," +
        s"secretAccessKey=${FederatedSecret.RedactedMarker},region=$region,endpoint=$endpoint," +
        s"urlStyle=$urlStyle,maxBytes=$maxBytes,linkSeconds=$linkSeconds)"

  final case class Accepted(
      name: String,
      location: String,
      accessKeyId: String,
      secretAccessKey: String,
      region: Option[String],
      endpoint: Option[String],
      urlStyle: Option[String],
      maxBytes: Option[Long],
      linkSeconds: Int
  ):
    override def toString: String =
      s"Accepted(name=$name,location=$location,accessKeyId=$accessKeyId," +
        s"secretAccessKey=${FederatedSecret.RedactedMarker},region=$region,endpoint=$endpoint," +
        s"urlStyle=$urlStyle,maxBytes=$maxBytes,linkSeconds=$linkSeconds)"

  /** The manager's side: `QOD_USER_S3_ALLOWED_ENDPOINTS` (normalized), `QOD_EXPORT_MAX_BYTES`,
    * `QOD_EXPORT_MAX_LINK_SEC`, and the managed storage bucket when managed storage is on.
    */
  final case class Limits(
      allowedEndpoints: List[String],
      maxBytes: Long,
      maxLinkSec: Int,
      managedBucket: Option[String]
  )

  /** A destination name as a request carries it, read as the store keeps it: trimmed, then
    * [[ExportDestination.storedName]], the one lowercasing rule, so an insert and a lookup by name
    * never read one name two ways.
    */
  def normalizeName(raw: String): String = ExportDestination.storedName(raw.trim)

  /** [[normalizeName]] of `raw`, or None when no destination can hold that name. */
  def nameOf(raw: String): Option[String] = Some(normalizeName(raw)).filter(NameRe.matches)

  def bucketOf(location: String): String = location.stripPrefix("s3://").takeWhile(_ != '/')

  def validate(in: Input, limits: Limits): Either[(String, String), Accepted] =
    val name = normalizeName(in.name)
    for
      _ <- Either.cond(
        NameRe.matches(name),
        (),
        "invalid_name" -> ("a destination name is 1 to 63 lowercase letters, digits, '_' or " +
          "'-', starting with a letter or a digit")
      )
      s3 <- UserS3CredentialRules
        .validate(
          UserS3CredentialRules.Input(
            in.location,
            in.accessKeyId,
            in.secretAccessKey,
            None,
            in.region,
            in.endpoint,
            in.urlStyle
          ),
          limits.allowedEndpoints
        )
        .left
        .map((code, msg) => if code == "invalid_scope" then LocationRefusal else (code, msg))
      _ <- Either.cond(
        s3.scope.stripPrefix("s3://").count(_ == '/') >= 2,
        (),
        "invalid_location" -> ("a destination is a folder of a bucket, never the bucket's root: " +
          "s3://<bucket>/<folder>/")
      )
      _ <- Either.cond(
        utf8Length(s3.scope.stripPrefix("s3://").dropWhile(_ != '/').drop(1)) <= MaxFolderBytes,
        (),
        "invalid_location" -> (s"a destination's folder holds at most $MaxFolderBytes bytes: " +
          "with an export's own folder and file name, S3 takes no longer key")
      )
      _ <- Either.cond(
        !inManagedBucket(s3.scope, limits),
        (),
        "managed_bucket" -> "a destination never lies in QoD's managed storage bucket"
      )
      own <- ownLimits(in, limits)
    yield Accepted(
      name,
      s3.scope,
      s3.accessKeyId,
      s3.secretAccessKey,
      s3.region,
      s3.endpoint,
      s3.urlStyle,
      own.maxBytes,
      own.linkSeconds
    )

  private def inManagedBucket(location: String, limits: Limits): Boolean =
    limits.managedBucket.contains(bucketOf(location))

  /** Why `d`, accepted once, is not used now: the operator allows its endpoint no more, or its
    * bucket is QoD's managed one by now. Both settings are read at boot, so this holds until the
    * manager restarts. `d` stays stored, and works again under settings that allow it.
    */
  def notAllowed(d: ExportDestination, limits: Limits): Option[String] =
    if d.endpoint.exists(!limits.allowedEndpoints.contains(_)) then
      Some(
        "the operator no longer allows the destination's endpoint (QOD_USER_S3_ALLOWED_ENDPOINTS)"
      )
    else
      Option.when(inManagedBucket(d.location, limits))(
        "the destination lies in QoD's managed storage bucket"
      )

  /** The largest file an export may write to `d` now: its own limit, or the manager's when lower.
    */
  def maxBytesNow(d: ExportDestination, limits: Limits): Long =
    d.maxBytes.fold(limits.maxBytes)(math.min(_, limits.maxBytes))

  /** How long a link to a file of `d` lives now, 0 for none: likewise. */
  def linkSecondsNow(d: ExportDestination, limits: Limits): Int =
    math.min(d.linkSeconds, limits.maxLinkSec)

  /** A destination's own limits: its files' size (None: the manager's) and its links' life. */
  final case class OwnLimits(maxBytes: Option[Long], linkSeconds: Int)

  /** `in`'s own limits, within the manager's: the part of [[validate]] that a change of nothing
    * else is held to.
    */
  def ownLimits(in: Input, limits: Limits): Either[(String, String), OwnLimits] =
    for
      maxBytes <- in.maxBytes match
        case Some(b) if b < 1 || b > limits.maxBytes =>
          Left(
            "invalid_max_bytes" -> s"maxBytes is 1 to ${limits.maxBytes} (QOD_EXPORT_MAX_BYTES)"
          )
        case other => Right(other)
      link <- in.linkSeconds.getOrElse(math.min(DefaultLinkSeconds, limits.maxLinkSec)) match
        case s if s < 0 || s > limits.maxLinkSec =>
          Left(
            "invalid_link_seconds" -> (s"linkSeconds is 0 (no links) to ${limits.maxLinkSec} " +
              "(QOD_EXPORT_MAX_LINK_SEC)")
          )
        case s => Right(s)
    yield OwnLimits(maxBytes, link)

  /** Whether `in` names the place and the key id that `d` holds, as stored or in another spelling
    * that [[validate]] stores alike. It checks no rule: what `d` holds may be refused by now.
    */
  def keepsPlace(in: Input, d: ExportDestination): Boolean =
    def sent(v: Option[String]) = v.map(_.trim).filter(_.nonEmpty)
    def sameLocation            = in.location == d.location ||
      UserS3CredentialRules.normalizeScope(in.location).contains(d.location)
    def sameEndpoint = sent(in.endpoint) match
      case None    => d.endpoint.isEmpty
      case Some(e) =>
        d.endpoint.exists(held =>
          e == held || UserS3CredentialRules.normalizeEndpoint(e).contains(held)
        )
    sameLocation && sameEndpoint && sent(in.region) == d.region &&
    sent(in.urlStyle) == d.urlStyle && in.accessKeyId.trim == d.accessKeyId
