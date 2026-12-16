package ai.starlake.quack.model

import io.circe.Json

import java.util.Locale

/** The checks every writer of workload issuers and mappings goes through (the supervisor, the
  * manifest importer, the config's presets). A refusal reads `<code>: <text>`; a text quotes only
  * what the caller sent.
  */
object WorkloadRules:
  private val NamePattern     = "[A-Za-z][A-Za-z0-9_-]{0,62}".r
  private val AudiencePattern = "[A-Za-z0-9._:/-]{1,255}".r
  private val RegionPattern   = "[a-z0-9-]{1,32}".r
  val MaxRegions              = 32

  // A role ARN, its path dropped, and the assumed-role ARN STS answers with (which never holds
  // the path). IAM names: up to 64 of [A-Za-z0-9_+=,.@-]; role names are unique ignoring case.
  private val RoleArn =
    """arn:([a-z][a-z-]*):iam::([0-9]{12}):role/(?:[A-Za-z0-9_+=,.@-]+/)*([A-Za-z0-9_+=,.@-]{1,64})""".r
  private val AssumedRoleArn =
    """arn:([a-z][a-z-]*):sts::([0-9]{12}):assumed-role/([A-Za-z0-9_+=,.@-]{1,64})/[^/]+""".r

  def name(raw: String): Either[String, String] =
    val n = raw.trim
    if NamePattern.matches(n) then Right(n)
    else
      Left(
        "invalid_name: an issuer name is 1 to 63 letters, digits, '_' or '-', starting with a letter"
      )

  def kind(raw: String): Either[String, WorkloadKind] =
    WorkloadKind.parse(raw.trim.toLowerCase(Locale.ROOT)) match
      case None =>
        Left(s"invalid_kind: the kind is one of ${WorkloadKind.values.map(_.wire).mkString(", ")}")
      case Some(k) if !WorkloadKind.Supported(k) =>
        Left(
          s"unsupported_kind: this release verifies " +
            s"${WorkloadKind.Supported.map(_.wire).toList.sorted.mkString(", ")} issuers only"
        )
      case Some(k) => Right(k)

  /** An audience as given; blank is None, the deployment's. */
  def audience(raw: Option[String]): Either[String, Option[String]] =
    raw.map(_.trim).filter(_.nonEmpty) match
      case None                                  => Right(None)
      case Some(a) if AudiencePattern.matches(a) => Right(Some(a))
      case Some(_)                               =>
        Left("invalid_audience: an audience is 1 to 255 letters, digits or . _ : / -")

  /** `config` checked for `kind`: the config to store and the issuer key. */
  def config(kind: WorkloadKind, config: Json): Either[String, (Json, String)] = kind match
    case WorkloadKind.Aws => awsConfig(config)
    case other            =>
      Left(s"unsupported_kind: ${other.wire} issuers come with a later release")

  /** An `aws` issuer's config: `{"regions": [...]}` and nothing else, 1 to [[MaxRegions]] regions
    * of one partition. Stored sorted and distinct; the key is `aws:<partition>`.
    */
  def awsConfig(config: Json): Either[String, (Json, String)] =
    val Shape = "invalid_config: an aws issuer's config is {\"regions\": [\"<region>\", ...]}"
    config.asObject match
      case None                                      => Left(Shape)
      case Some(o) if o.keys.toSet != Set("regions") => Left(Shape)
      case Some(o)                                   =>
        o("regions").flatMap(_.asArray).map(_.toList.map(_.asString)) match
          case None                               => Left(Shape)
          case Some(raw) if raw.exists(_.isEmpty) => Left(Shape)
          case Some(raw)                          =>
            val regions = raw.flatten.map(_.trim).distinct.sorted
            if regions.isEmpty || regions.size > MaxRegions then
              Left(s"invalid_config: an aws issuer names 1 to $MaxRegions regions")
            else
              regions.find(r =>
                !RegionPattern.matches(r) || AwsPartitions.forRegion(r).isEmpty
              ) match
                case Some(bad) =>
                  Left(
                    s"invalid_config: '${bad.take(32)}' is not a region of a supported AWS partition"
                  )
                case None =>
                  regions.flatMap(AwsPartitions.forRegion).map(_.id).distinct match
                    case List(partition) =>
                      Right(
                        (
                          Json.obj("regions" -> Json.fromValues(regions.map(Json.fromString))),
                          s"aws:$partition"
                        )
                      )
                    case several =>
                      Left(
                        s"invalid_config: the regions span partitions ${several.mkString(", ")}; " +
                          "register one issuer per partition"
                      )

  /** `raw` normalized for an issuer of `kind` keyed `issuerKey`. */
  def subject(kind: WorkloadKind, issuerKey: String, raw: String): Either[String, String] =
    kind match
      case WorkloadKind.Aws => awsSubject(raw, issuerKey.stripPrefix("aws:"))
      case other            =>
        Left(s"unsupported_kind: ${other.wire} issuers come with a later release")

  private def awsSubject(raw: String, partition: String): Either[String, String] =
    raw.trim match
      case RoleArn(p, account, role) if p == partition => Right(awsRoleSubject(p, account, role))
      case AssumedRoleArn(p, account, role) if p == partition =>
        Right(awsRoleSubject(p, account, role))
      case RoleArn(_, _, _) | AssumedRoleArn(_, _, _) =>
        Left(s"invalid_subject: the role is not in this issuer's partition ($partition)")
      case _ =>
        Left(
          "invalid_subject: an aws subject is a role ARN, arn:<partition>:iam::<account>:role/<name>"
        )

  /** The stored subject of an AWS role: no path, the name lowercased (IAM role names are unique
    * ignoring case, and STS answers with the name as created).
    */
  def awsRoleSubject(partition: String, account: String, roleName: String): String =
    s"arn:$partition:iam::$account:role/${roleName.toLowerCase(Locale.ROOT)}"

  /** A fresh row id: 32 lowercase hex digits (Liquibase 0068's CHECK). */
  def newId(): String = java.util.UUID.randomUUID().toString.replace("-", "")
