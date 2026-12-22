package ai.starlake.quack.ondemand.api

import ai.starlake.quack.mcp.oauth.McpOAuthRevocations
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.state.{OAuthGrantStore, RbacUser}
import ai.starlake.quack.ondemand.telemetry.{AuditActions, AuditRecorder}
import cats.effect.IO
import com.typesafe.scalalogging.LazyLogging
import sttp.model.StatusCode

import scala.util.Try

/** Grants of MCP's OAuth sign-in and the tenant's opt-out (issue #496, spec "Managing grants").
  * Users list and revoke their own grants; tenant admins those of their tenant's users; superusers
  * anyone's (Q16). A revoke ends the grant's statements and is audited with the caller as the
  * actor. The opt-out revokes every grant of the tenant (Q17); its own row names the caller.
  *
  * Served whatever `QOD_MCP_OAUTH_ENABLED` says, so grants made before it was turned off can still
  * be listed and revoked and the opt-out set ahead of turning it on.
  */
final class OAuthGrantHandlers(
    grants: OAuthGrantStore,
    sup: PoolSupervisor,
    callers: RestCaller,
    revocations: McpOAuthRevocations,
    audit: AuditRecorder
) extends LazyLogging:
  type Out[A] = IO[Either[(StatusCode, ErrorResponse), A]]

  def listMine(token: Option[String]): Out[OAuthGrantListResponse] =
    IO.blocking(self(token).map(u => listed(u.id)))

  def revokeMine(req: OAuthGrantRevokeRequest, token: Option[String]): Out[OAuthGrantEntry] =
    IO.blocking {
      self(token).flatMap(u => revoked(req.id, owner = Some(u.id), "user", token))
    }

  def listForUser(req: UserAppsListRequest, token: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[OAuthGrantListResponse] = IO.blocking {
    TenantScopeCheck.rejectForUser(token, sup.tenantForUser(req.userId))(scopeOf) match
      case Some(err) => Left(err)
      case None      =>
        sup.findUserById(req.userId) match
          case None    => Left(OAuthGrantHandlers.NoUser)
          case Some(u) => Right(listed(u.id))
  }

  def revokeForUser(req: OAuthGrantRevokeRequest, token: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[OAuthGrantEntry] = IO.blocking {
    val tenant =
      if OAuthGrantStore.isGrantId(req.id) then grants.grant(req.id).map(_.tenant) else None
    TenantScopeCheck.rejectForResource(token, tenant)(scopeOf) match
      case Some(err) =>
        denied(token, req.id, tenant)
        Left(err)
      case None => revoked(req.id, owner = None, "admin", token)
  }

  def setMcpOAuth(req: SetTenantMcpOAuthRequest, token: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[TenantMcpOAuthResponse] = IO.blocking {
    val raw      = req.tenant.trim
    val resolved = HandlerResolvers.resolveTenantId(sup, raw)
    val id       = resolved.getOrElse(raw)
    TenantScopeCheck.reject(token, id)(scopeOf) match
      case Some(err) =>
        // The tenant only when it names one: the caller's free text never reaches an audit row.
        audit.rest(
          token,
          "control-plane",
          AuditActions.TenantMcpOAuthSet,
          "denied",
          tenant = resolved
        )
        Left(err)
      case None =>
        sup.getTenantById(id) match
          case None    => Left(OAuthGrantHandlers.NoTenant(raw))
          case Some(t) =>
            // The actor is read before the write: turning OAuth off can revoke nothing the caller
            // holds (a grant is no credential on /api), but the order matches setPatMaxTtl's.
            val acting         = audit.actingPatId(token)
            val (actor, realm) = audit.actorOf(token)
            revocations.setTenantOptOut(grants, t.id, disabled = !req.enabled) match
              case None          => Left(OAuthGrantHandlers.NoTenant(raw))
              case Some(revoked) =>
                // The write committed: its row comes first, and a cache update that fails is
                // logged at ERROR and skips neither the row nor the answer (the supervisor then
                // rebuilds its caches from the store; other replicas catch up at their snapshot
                // refresh).
                audit.restAs(
                  actor,
                  realm,
                  "control-plane",
                  AuditActions.TenantMcpOAuthSet,
                  "ok",
                  tenant = Some(t.id),
                  target = Some(t.id),
                  detail = Map(
                    "old"     -> (if t.mcpOAuthDisabled then "off" else "on"),
                    "new"     -> (if req.enabled then "on" else "off"),
                    "revoked" -> revoked.size.toString
                  ),
                  patId = acting
                )
                Try(sup.mcpOAuthOptOutChanged(t.id, disabled = !req.enabled)).failed.foreach(e =>
                  logger.error(
                    s"tenant/setMcpOAuth: updating the cached row of tenant '${t.id}' failed: " +
                      e.getMessage
                  )
                )
                Right(TenantMcpOAuthResponse(t.id, req.enabled, revoked.size))
  }

  // ---------- internals ----------

  private def listed(userId: String): OAuthGrantListResponse =
    OAuthGrantListResponse(grants.grantsOf(userId).map(OAuthGrantHandlers.entry))

  /** Grant `id` revoked as `by` (`user` with its owner, `admin` without), ended and audited; the
    * same 404 for an unknown id, a malformed one, another user's grant and one revoked already, so
    * no answer tells whether a grant id exists.
    */
  private def revoked(
      id: String,
      owner: Option[String],
      by: String,
      token: Option[String]
  ): Either[(StatusCode, ErrorResponse), OAuthGrantEntry] =
    val reason = if by == "user" then OAuthGrantStore.Reason.User else OAuthGrantStore.Reason.Admin
    grants.revokeGrant(id, owner, reason) match
      case None =>
        denied(token, id, None)
        Left(OAuthGrantHandlers.NoGrant)
      case Some(g) =>
        revocations.revokedByCaller(g, by, token)
        Right(OAuthGrantHandlers.entry(g))

  /** The refused revoke's row: the target only when it has a grant id's shape (a pasted token would
    * be one otherwise).
    */
  private def denied(token: Option[String], id: String, tenant: Option[String]): Unit =
    audit.rest(
      token,
      "auth",
      AuditActions.AuthOAuthRevoke,
      "denied",
      tenant = tenant,
      target = Option.when(OAuthGrantStore.isGrantId(id))(id)
    )

  /** The caller's own user row, enabled, or the refusal every profile route answers. */
  private def self(token: Option[String]): Either[(StatusCode, ErrorResponse), RbacUser] =
    ProfileCaller.ownRow(callers, sup, token, OAuthGrantHandlers.NoIdentity)

object OAuthGrantHandlers:

  def entry(g: OAuthGrantStore.Grant): OAuthGrantEntry =
    OAuthGrantEntry(
      id = g.id,
      userId = g.userId,
      username = g.username,
      tenant = g.tenant,
      clientId = g.clientId,
      clientHost = g.clientHost,
      clientName = g.clientName,
      access = g.verbCeiling,
      createdAt = g.createdAt,
      lastUsedAt = g.lastUsedAt,
      capAt = g.capAt,
      live = g.live,
      revokedAt = g.revokedAt,
      revokedReason = g.revokedReason
    )

  /** [[ProfileCaller.ownRow]]'s refusal of a credential that names no user row: the code of the
    * profile S3 routes' (`UserS3CredentialHandlers.NoIdentity`), with a text that names grants.
    */
  val NoIdentity: (StatusCode, ErrorResponse) =
    StatusCode.Unauthorized -> ErrorResponse(
      "no_session_identity",
      "chat client grants need a logged-in session or a personal access token of their owner"
    )

  val NoGrant: (StatusCode, ErrorResponse) =
    (StatusCode.NotFound, ErrorResponse("not_found", "no such grant"))

  val NoUser: (StatusCode, ErrorResponse) =
    (StatusCode.NotFound, ErrorResponse("not_found", "user not found"))

  def NoTenant(raw: String): (StatusCode, ErrorResponse) =
    (StatusCode.NotFound, ErrorResponse("not_found", s"tenant not found: $raw"))
