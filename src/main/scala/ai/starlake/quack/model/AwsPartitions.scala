package ai.starlake.quack.model

import io.circe.Decoder

import scala.io.{Codec, Source}
import scala.util.matching.Regex

/** An AWS partition: the regions it holds and the domain its regional STS endpoints live under. */
final case class AwsPartition(id: String, regionRegex: Regex, dnsSuffix: String):
  def holds(region: String): Boolean      = regionRegex.matches(region)
  def stsEndpoint(region: String): String = s"https://sts.$region.$dnsSuffix/"

/** The partitions workload identity accepts: `workload/aws-partitions.json`, botocore's table
  * without the isolated `aws-iso*` partitions. The qod CLI reads a byte-for-byte copy
  * (`cli/src/qod_cli/aws-partitions.json`), so the server and the signer agree on every region.
  */
object AwsPartitions:
  private final case class Row(id: String, regionRegex: String, dnsSuffix: String)
  private given Decoder[Row] = Decoder.forProduct3("id", "regionRegex", "dnsSuffix")(Row.apply)

  lazy val all: List[AwsPartition] =
    val src  = Source.fromResource("workload/aws-partitions.json")(using Codec.UTF8)
    val text =
      try src.mkString
      finally src.close()
    io.circe.parser
      .parse(text)
      .flatMap(_.hcursor.downField("partitions").as[List[Row]]) match
      case Right(rows) => rows.map(r => AwsPartition(r.id, r.regionRegex.r, r.dnsSuffix))
      case Left(err)   =>
        throw new IllegalStateException(s"workload/aws-partitions.json: ${err.getMessage}")

  def byId(id: String): Option[AwsPartition] = all.find(_.id == id)

  def forRegion(region: String): Option[AwsPartition] = all.find(_.holds(region))
