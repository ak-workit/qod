package ai.starlake.quack.edge.workload

/** Why a workload proof did not sign in. A client is told only that its proof was refused
  * ([[WorkloadSignIn.Refused]]); the category goes to the manager's DEBUG log and to a tenant
  * admin's `POST /api/tenant/workload/check`, with the explanation below.
  */
object WorkloadCategory:
  val MalformedProof   = "malformed_proof"
  val ExpiredProof     = "expired_proof"
  val UnknownIssuer    = "unknown_issuer"
  val RegionNotAllowed = "region_not_allowed"
  val NoAudience       = "no_audience"
  val RejectedBySts    = "rejected_by_sts"
  val NotARole         = "not_a_role"
  val NoMapping        = "no_mapping"
  val UserDisabled     = "user_disabled"
  val Disabled         = "disabled"
  val StsUnavailable   = "sts_unavailable"

  private val Explanations: Map[String, String] = Map(
    MalformedProof -> ("the proof is not a presigned STS GetCallerIdentity request signed for the " +
      "x-qod-workload-audience header; sign it with the qod CLI (qod_cli.workload)"),
    ExpiredProof -> ("the proof's signature expired (at most 60 s) or was made more than 5 minutes " +
      "ahead of this server's clock: sign a fresh one and check the client's clock"),
    UnknownIssuer    -> "the tenant has no issuer of this kind for this cloud partition",
    RegionNotAllowed -> "the proof was signed for a region the issuer does not list",
    NoAudience -> ("neither the issuer nor the deployment (QOD_WORKLOAD_AUDIENCE) names an audience, " +
      "so no proof can be checked: set one"),
    RejectedBySts -> ("STS refused the proof: the signature, the credentials or the audience do not " +
      "match (a proof signed for another audience fails here)"),
    NotARole -> "the identity is not an assumed IAM role: an IAM user or an account root cannot sign in",
    NoMapping    -> "the identity is not mapped to a user of the tenant",
    UserDisabled -> "the mapped user is disabled",
    Disabled -> "workload identity sign-in is turned off on this server (QOD_WORKLOAD_IDENTITY_ENABLED)",
    StsUnavailable -> "STS could not be reached or answered with an error; retry"
  )

  def explain(category: String): String = Explanations.getOrElse(category, category)
