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
  val BadSignature     = "bad_signature"
  val WrongAudience    = "wrong_audience"
  val MissingClaim     = "missing_claim"
  val TenantMismatch   = "tenant_mismatch"
  val KeysUnavailable  = "keys_unavailable"

  private val Explanations: Map[String, String] = Map(
    MalformedProof -> ("the proof is neither a presigned STS GetCallerIdentity request signed for " +
      "the x-qod-workload-audience header (aws) nor a signed JWT (qod_wi_v1_jwt_<token>, at most " +
      "16384 characters); make it with the qod CLI (qod_cli.workload)"),
    ExpiredProof -> ("the proof expired or is not valid yet: an aws proof lives at most 60 s and may " +
      "be signed up to 5 minutes ahead of this server's clock; a token is accepted from its nbf to " +
      "its exp, with 60 s of skew. Make a fresh one and check the client's clock"),
    UnknownIssuer -> ("the tenant has no issuer for this proof: no aws issuer for its cloud " +
      "partition, no azure issuer for the Entra tenant its token names (iss), or no gcp issuer for " +
      "a Google-signed token"),
    RegionNotAllowed -> "the proof was signed for a region the issuer does not list",
    NoAudience -> ("neither the issuer nor the deployment (QOD_WORKLOAD_AUDIENCE) names an audience, " +
      "so no proof can be checked: set one"),
    RejectedBySts -> ("STS refused the proof: the signature, the credentials or the audience do not " +
      "match (a proof signed for another audience fails here)"),
    NotARole -> "the identity is not an assumed IAM role: an IAM user or an account root cannot sign in",
    NoMapping    -> "the identity is not mapped to a user of the tenant",
    UserDisabled -> "the mapped user is disabled",
    Disabled -> "workload identity sign-in is turned off on this server (QOD_WORKLOAD_IDENTITY_ENABLED)",
    StsUnavailable -> "STS could not be reached or answered with an error; retry",
    BadSignature -> ("the token's signature does not verify against its issuer's published keys, " +
      "or it is signed with an algorithm other than RS256/384/512 or ES256/384/512"),
    WrongAudience -> ("the token's audience (aud) is not the issuer's effective audience: an azure " +
      "v2 token carries the resource app's client id, a v1 token the App ID URI the client asked " +
      "for (api://...); a gcp token the audience the workload asked for (QOD_WORKLOAD_AUDIENCE, " +
      "else the Flight SQL host). Make the issuer's audience (or the deployment's " +
      "QOD_WORKLOAD_AUDIENCE when the issuer names none) and the audience the workload requests " +
      "the same"),
    MissingClaim -> ("the token lacks a claim sign-in needs: an expiry (exp); for azure the object " +
      "id (oid) and the tenant id (tid); for gcp the subject (sub), a service account's unique id " +
      "(digits)"),
    TenantMismatch  -> "the token's tenant id (tid) is not the issuer's Entra tenant",
    KeysUnavailable -> ("the issuer's signing keys could not be fetched (retry): Google's from " +
      "www.googleapis.com, or Microsoft's from login.microsoftonline.com, where an Entra tenant id " +
      "Microsoft does not know fails too (check it)")
  )

  def explain(category: String): String = Explanations.getOrElse(category, category)
