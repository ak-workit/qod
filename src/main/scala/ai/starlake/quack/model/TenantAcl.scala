package ai.starlake.quack.model

import java.net.URI
import scala.util.Try

/** Per-tenant data-access authorization settings. `mode` None means the manager default
  * (`QOD_ACL_MODE`). In `opa` mode the tenant's OPA is authoritative for pool access and
  * table-level statement decisions; QoD's grant tables are ignored for that tenant. `opaToken` is a
  * secret: it never leaves the control plane (responses expose only whether it is set).
  */
final case class TenantAcl(
    mode: Option[String] = None,
    opaUrl: Option[String] = None,
    opaPolicyPath: Option[String] = None,
    opaToken: Option[String] = None,
    sendStatementText: Boolean = false
):
  def effectiveMode(managerDefault: String): String = mode.getOrElse(managerDefault)

  /** Fail closed: anything other than exactly `qod` (e.g. a stray `OPA` written by direct SQL)
    * routes to OPA, which refuses when no OPA is configured, rather than to QoD grants.
    */
  def isOpa(managerDefault: String): Boolean = effectiveMode(managerDefault) != TenantAcl.Qod

  def effectiveUrl(managerUrl: String): Option[OpaUrl] =
    opaUrl
      .map(OpaUrl(_, byTenant = true))
      .orElse(
        Option(managerUrl).map(_.trim).filter(_.nonEmpty).map(OpaUrl(_, byTenant = false))
      )

  def effectivePolicyPath: String = opaPolicyPath.getOrElse(TenantAcl.DefaultPolicyPath)

  /** Redact `opaToken` so no `s"$tenant"` / `s"$acl"` log line (or exception message built from
    * one) can ever print the secret. Case-class equality, `hashCode` and `copy` are untouched --
    * Scala only synthesizes those from the constructor fields, never from `toString`.
    */
  override def toString: String =
    s"TenantAcl(mode=$mode,opaUrl=$opaUrl,opaPolicyPath=$opaPolicyPath,opaToken=${opaToken
        .map(_ => FederatedSecret.RedactedMarker)},sendStatementText=$sendStatementText)"

object TenantAcl:
  val Qod                       = "qod"
  val Opa                       = "opa"
  val ValidModes: Set[String]   = Set(Qod, Opa)
  val DefaultPolicyPath: String = "qod/authz"

  private val PolicyPathRe = "^[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*$".r

  /** Slash-separated identifiers only: the path is spliced into `/v1/data/<path>/<rule>`. */
  def validPolicyPath(p: String): Boolean = PolicyPathRe.matches(p)

  /** Absolute http(s) with a host and NO userinfo: credentials belong in `opaToken` (a write-only
    * secret), never in a URL that responses, manifests and logs carry in clear.
    */
  def validUrl(u: String): Boolean =
    Try(URI(u)).toOption.exists { uri =>
      val scheme = Option(uri.getScheme).map(_.toLowerCase)
      (scheme.contains("http") || scheme.contains("https")) && Option(uri.getHost).nonEmpty &&
      uri.getRawUserInfo == null
    }

  /** The one invalid-URL message. Never echoes the value: a rejected URL may carry credentials. */
  val InvalidUrlMessage: String = "opaUrl must be an absolute http(s) URL without credentials"

/** An OPA URL and who chose it: the tenant's own (`byTenant`, even one that equals the manager's),
  * or the operator's `QOD_OPA_URL`. The manager asks a tenant's own only at an address the operator
  * allows ([[ai.starlake.quack.edge.opa.TenantOpaGuard]]).
  */
final case class OpaUrl(text: String, byTenant: Boolean)

/** A partial update of [[TenantAcl]]: an omitted field (None) keeps the stored value, `Some("")`
  * clears it (mode `""` = the manager default, opaToken `""` = no token).
  */
final case class TenantAclPatch(
    mode: Option[String] = None,
    opaUrl: Option[String] = None,
    opaPolicyPath: Option[String] = None,
    opaToken: Option[String] = None,
    sendStatementText: Option[Boolean] = None
)
