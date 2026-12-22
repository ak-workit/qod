package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.ondemand.state.OAuthGrantStore
import ai.starlake.quack.ondemand.telemetry.{AuditActions, AuditRecorder}
import com.typesafe.scalalogging.LazyLogging

import scala.util.Try

/** What follows a grant's revocation (issue #496). When its tokens may be in a stranger's hands (a
  * client's revocation, a reuse, the tenant's opt-out) its statements end, on this replica and, in
  * HA, on the others (`killGrants`, the PAT kill path: a grant id stands where a token id goes).
  * Every revoked grant gets one audit row naming its user, tenant, client ID, access level and id,
  * and who revoked it (`by`). The sweep's lapses end no statement, as a PAT a maximum stops ends
  * none.
  */
final class McpOAuthRevocations(killGrants: Set[String] => Unit, audit: AuditRecorder)
    extends LazyLogging:

  def revoked(grants: List[OAuthGrantStore.Grant], by: String, kill: Boolean): Unit =
    if kill && grants.nonEmpty then end(grants.map(_.id).toSet)
    grants.foreach(g =>
      record(g, AuditActions.AuthOAuthRevoke, Map("by" -> by) ++ g.revokedReason.map("reason" -> _))
    )

  /** Grants revoked by id in another transaction (a manifest import turning a tenant's OAuth off):
    * their statements end first, then the grants are read back (`read`) and each is audited as
    * `by`'s, so a read that fails cannot leave their statements running; it throws to the caller,
    * which logs it. Blocks: call inside `IO.blocking`.
    */
  def revokedIds(
      ids: List[String],
      read: List[String] => List[OAuthGrantStore.Grant],
      by: String
  ): Unit =
    if ids.nonEmpty then
      end(ids.toSet)
      revoked(read(ids), by, kill = false)

  /** A grant its user or an admin revoked through `/api` (`by`: `user` or `admin`): its statements
    * end and the row names the caller as the actor (the PAT revoke's rule), the grant as the
    * target, with its user, client ID and access level. Blocks: call inside `IO.blocking`.
    */
  def revokedByCaller(grant: OAuthGrantStore.Grant, by: String, token: Option[String]): Unit =
    end(Set(grant.id))
    audit.rest(
      token,
      "auth",
      AuditActions.AuthOAuthRevoke,
      "ok",
      tenant = Some(grant.tenant),
      target = Some(grant.id),
      detail = Map(
        "by"       -> by,
        "user"     -> grant.username,
        "clientId" -> grant.clientId,
        "access"   -> grant.verbCeiling
      ) ++ grant.revokedReason.map("reason" -> _)
    )

  /** The tenant's MCP OAuth opt-out set (PR 4 serves it on REST, the CLI and the manifest): turned
    * on, every grant of the tenant is revoked, its statements end and each is audited as the
    * opt-out's. None when no tenant has the id `tenantId`.
    *
    * It blocks (the store's transaction, the kill and the audit writes all run on the calling
    * thread), so call it inside `IO.blocking`. It writes one row per revoked grant; the row naming
    * who set the opt-out is its caller's (`OAuthGrantHandlers.setMcpOAuth`).
    */
  def setTenantOptOut(
      store: OAuthGrantStore,
      tenantId: String,
      disabled: Boolean
  ): Option[List[OAuthGrantStore.Grant]] =
    store.setTenantOptOut(tenantId, disabled).map { grants =>
      revoked(grants, by = "opt-out", kill = true)
      grants
    }

  /** A used code or refresh token presented again (`kind`: `code` or `refresh`): its grant is
    * revoked already; its statements end and the reuse is audited.
    */
  def reused(grant: OAuthGrantStore.Grant, kind: String): Unit =
    end(Set(grant.id))
    record(grant, AuditActions.AuthOAuthReuse, Map("kind" -> kind))

  private def end(ids: Set[String]): Unit =
    Try(killGrants(ids)).failed.foreach(e =>
      logger.error(
        s"mcp oauth: ending the statements of ${ids.size} grant(s) failed: ${e.getMessage}"
      )
    )

  private def record(g: OAuthGrantStore.Grant, action: String, detail: Map[String, String]): Unit =
    audit.restAs(
      g.username,
      "tenant",
      "auth",
      action,
      "ok",
      tenant = Some(g.tenant),
      target = Some(g.id),
      detail = Map("clientId" -> g.clientId, "access" -> g.verbCeiling) ++ detail,
      patId = Some(g.id)
    )
