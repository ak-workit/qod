package ai.starlake.quack.edge.config

import ai.starlake.quack.config.ConfigField
import ai.starlake.quack.model.WorkloadRules
import com.typesafe.config.{ConfigObject, ConfigRenderOptions}
import io.circe.Json
import pureconfig.*
import pureconfig.generic.ProductHint
import pureconfig.generic.semiauto.deriveReader

import scala.annotation.meta.field

/** An issuer the console offers ready-made (spec section 5): a name, a kind, the kind's config and
  * an audience of its own. Presets are suggestions only; nothing registers them.
  */
final case class WorkloadPreset(
    name: String,
    kind: String,
    config: ConfigObject,
    audience: Option[String] = None
):
  def configJson: Json =
    io.circe.parser
      .parse(config.render(ConfigRenderOptions.concise()))
      .getOrElse(Json.obj())

/** `quack-flightsql.workloadIdentity`: sign-in over Flight SQL with a workload's cloud identity
  * (examples/python/WORKLOAD_IDENTITY.md). Never counts as a FlightSQL authenticator for
  * `BootPreflight.checkEdgeAuthAvailable`: it signs in only users a tenant mapped.
  */
final case class WorkloadIdentityConfig(
    @field @ConfigField(
      envVar = "QOD_WORKLOAD_IDENTITY_ENABLED",
      description = "Accept workload identity proofs on the Flight SQL edge " +
        "(issuers and mappings stay manageable when off)"
    )
    enabled: Boolean,
    @field @ConfigField(
      envVar = "QOD_WORKLOAD_AUDIENCE",
      description = "Audience every workload proof must be signed for, unless its issuer names " +
        "one; usually the Flight SQL host clients connect to"
    )
    audience: String,
    @field @ConfigField(
      envVar = "QOD_WORKLOAD_AWS_REGIONS",
      description = "Comma-separated AWS regions the console suggests for a new aws issuer"
    )
    awsRegions: String,
    presets: List[WorkloadPreset]
):
  def deploymentAudience: Option[String] = Option(audience).map(_.trim).filter(_.nonEmpty)
  def awsRegionList: List[String]        =
    Option(awsRegions).toList.flatMap(_.split(',')).map(_.trim).filter(_.nonEmpty)

object WorkloadIdentityConfig:
  val default: WorkloadIdentityConfig =
    WorkloadIdentityConfig(enabled = true, audience = "", awsRegions = "", presets = Nil)

  private val camel                                 = ConfigFieldMapping(CamelCase, CamelCase)
  private given ProductHint[WorkloadPreset]         = ProductHint[WorkloadPreset](camel)
  private given ProductHint[WorkloadIdentityConfig] = ProductHint[WorkloadIdentityConfig](camel)
  given ConfigReader[WorkloadPreset]                = deriveReader[WorkloadPreset]
  given ConfigReader[WorkloadIdentityConfig]        = deriveReader[WorkloadIdentityConfig]

  /** The config, or the first refusal naming its setting. The deployment's audience and regions are
    * never quoted; a preset's refusal carries `WorkloadRules`' own text.
    */
  def validate(c: WorkloadIdentityConfig): Either[String, WorkloadIdentityConfig] =
    def preset(p: WorkloadPreset, i: Int): Either[String, Unit] =
      val at = s"quack-flightsql.workloadIdentity.presets[$i]"
      (for
        _ <- WorkloadRules.name(p.name)
        k <- WorkloadRules.kind(p.kind)
        _ <- WorkloadRules.config(k, p.configJson)
        _ <- WorkloadRules.audience(p.audience)
      yield ()).left.map(e => s"$at: $e")
    for
      _ <- WorkloadRules
        .audience(Some(c.audience))
        .left
        .map(_ =>
          "QOD_WORKLOAD_AUDIENCE (quack-flightsql.workloadIdentity.audience) is not a valid audience"
        )
      // The rule every aws issuer write applies, so the console never suggests regions that
      // an issuer creation would refuse.
      _ <-
        if c.awsRegionList.isEmpty then Right(())
        else
          WorkloadRules
            .awsConfig(Json.obj("regions" -> Json.fromValues(c.awsRegionList.map(Json.fromString))))
            .map(_ => ())
            .left
            .map(_ =>
              "QOD_WORKLOAD_AWS_REGIONS (quack-flightsql.workloadIdentity.awsRegions) lists " +
                "regions no AWS issuer accepts: lowercase region names of one supported " +
                s"partition, at most ${WorkloadRules.MaxRegions}"
            )
      _ <- c.presets.zipWithIndex.map(preset).collectFirst { case Left(e) => e }.toLeft(())
    yield c
