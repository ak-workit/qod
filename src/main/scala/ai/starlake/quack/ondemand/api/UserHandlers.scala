package ai.starlake.quack.ondemand.api

import ai.starlake.quack.ondemand.{PoolSupervisor, SupervisorError}
import ai.starlake.quack.ondemand.auth.{PatLifetime, SessionScope}
import ai.starlake.quack.ondemand.rbac.{EffectiveSet, UserMemberships}
import ai.starlake.quack.ondemand.state.{
  PoolPermission,
  RbacGroup,
  RbacRole,
  RbacUser,
  RolePermission,
  UserStore
}
import ai.starlake.quack.ondemand.telemetry.{AuditActions, AuditRecorder}
import cats.effect.IO
import sttp.model.StatusCode

import java.time.format.DateTimeFormatter

/** REST handlers for the RBAC user surface (`/api/user/...`). Owns the mapping between the wire
  * DTOs and the user graph; the in-memory [[ai.starlake.quack.ondemand.rbac.RbacResolver]] only
  * caches the schema-bounded slice (roles, groups, group memberships, role permissions,
  * group-scoped pool grants), so each handler invocation resolves the user-scoped state through the
  * [[ai.starlake.quack.ondemand.state.ControlPlaneStore]] via
  * [[PoolSupervisor.effectiveSetForUser]] / `effectiveSetsForUsers`.
  */
final class UserHandlers(
    sup: PoolSupervisor,
    userStore: UserStore,
    /** `QOD_PAT_MAX_TTL_SEC` (0: none). No default: a handler built without it would store a user
      * value above the manager's ceiling.
      */
    patCeilingSec: Long,
    audit: AuditRecorder = AuditRecorder.noop,
    // Composed bearer lookup (session JWT or PAT), for the self-lock guard.
    // The default resolves nothing, so the self-check never matches (wirings
    // without sessions, such as unit tests).
    sessionOf: String => Option[SessionTokenStore.Session] = _ => None
):

  type Out[A] = IO[Either[(StatusCode, ErrorResponse), A]]

  // ---------- mappers ----------

  /** Build the wire response from a precomputed effective-set so the caller controls how many users
    * to resolve. The tenant column is the human-readable display name when known.
    */
  def toResponse(eff: EffectiveSet, tenantNameForId: Map[String, String]): UserResponse =
    val u      = eff.user
    val roles  = eff.roles.map(_.name)
    val groups = eff.groups.map(_.name)
    val grants = eff.poolPerms.map { pp =>
      val tn = tenantNameForId.getOrElse(pp.tenantId, pp.tenantId)
      val pn = pp.poolId.getOrElse("*")
      s"$tn/$pn"
    }
    UserResponse(
      id = u.id,
      tenant = u.tenant.map(tid => tenantNameForId.getOrElse(tid, tid)),
      username = u.username,
      kind = u.kind,
      enabled = u.enabled,
      roles = roles,
      groups = groups,
      poolGrants = grants,
      email = u.email,
      directRoles = eff.directRoles.map(_.name),
      platformRoles = platformRolesOf(u),
      patMaxTtlSec = u.patMaxTtlSec
    )

  /** A staff row's platform role names (issue #274), read for staff rows only so a listing of many
    * tenant users makes no per-row lookup; empty for every other row.
    */
  private def platformRolesOf(u: RbacUser): List[String] =
    if u.kind.equalsIgnoreCase(ai.starlake.quack.ondemand.state.UserKind.Staff) then
      sup.platformRoleNamesOf(u.id)
    else Nil

  /** The responses of `users`, in order, their effective sets resolved in one batch. A row that
    * disappeared meanwhile is left out. Blocking: call it on `IO.blocking`.
    */
  def responsesFor(users: List[RbacUser]): List[UserResponse] =
    val effs      = sup.effectiveSetsForUsers(users)
    val tenantMap = tenantNameMap
    users.flatMap(u => effs.get(u.id).map(eff => toResponse(eff, tenantMap)))

  /** Convenience: build the response for one user, doing the supervisor lookup inline. Returns
    * `None` if the user no longer exists.
    */
  def toResponseFor(userId: String): Option[UserResponse] =
    sup.effectiveSetForUser(userId).map(eff => toResponse(eff, tenantNameMap))

  private def tenantNameMap: Map[String, String] =
    sup.listTenants().map(t => t.id -> t.displayName).toMap

  /** Why a user's maximum token lifetime cannot be stored: the tenant value's rules, and none on a
    * tenant-less row (a superuser or staff account), which only the global ceiling bounds.
    */
  private def patTtlRefusal(v: Long, tenantLess: Boolean): Option[(StatusCode, ErrorResponse)] =
    val refusal =
      if tenantLess && v != 0 then
        Some(
          "invalid_pat_ttl" ->
            ("a superuser or staff account takes no maximum token lifetime of its own; only " +
              "QOD_PAT_MAX_TTL_SEC bounds its tokens")
        )
      else PatLifetime.valueError(v, patCeilingSec)
    refusal.map((code, msg) => (StatusCode.BadRequest, ErrorResponse(code, msg)))

  /** The audit detail of a written value. */
  private def patTtlDetail(v: Option[Long]): Map[String, String] =
    v.map(s => "patMaxTtlSec" -> (if s > 0 then PatLifetime.show(s) else "none")).toMap

  // ---------- /user/create ----------

  /** Tenant-scope semantics: `req.tenant = None` creates a superuser, which only a superuser (a
    * session or a personal access token) may do. `Some(t)` requires the caller to manage `t`. The
    * `req.tenant` value here is an id or a display name, resolved once to the id the scope is
    * checked on and the user is created in (an id first: one tenant's display name can be another's
    * id).
    */
  def createUser(req: UserCreateRequest, apiKey: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[UserResponse] =
    // The tenant the scope is checked on and the user created in; an unknown name goes on as
    // written, for the supervisor's `not_found`.
    val known  = req.tenant.flatMap(HandlerResolvers.resolveTenantId(sup, _))
    val target = req.tenant.map(raw => known.getOrElse(raw))
    val scopeGate: Option[(StatusCode, ErrorResponse)] = target match
      case None =>
        // Creating a superuser: only a superuser session may do this.
        if scopeOf(apiKey).superuser then None
        else
          Some(
            StatusCode.Forbidden -> ErrorResponse(
              "tenant_forbidden",
              "only a superuser session may create a superuser account"
            )
          )
      case Some(id) => TenantScopeCheck.reject(apiKey, id)(scopeOf)
    val ttlRefusal = req.patMaxTtlSec.flatMap(patTtlRefusal(_, tenantLess = target.isEmpty))
    (scopeGate, ttlRefusal) match
      case (Some(err), _) =>
        audit.rest(
          apiKey,
          "control-plane",
          AuditActions.UserCreate,
          "denied",
          tenant = known
        )
        IO.pure(Left(err))
      case (None, Some(err)) => IO.pure(Left(err))
      case (None, None)      =>
        sup
          .createUser(
            target,
            req.username,
            req.password,
            req.kind,
            userStore,
            UserMemberships.Requested(req.roles, req.groups),
            mustChangePassword = req.mustChangePassword,
            email = req.email,
            platformRoles = req.platformRoles.getOrElse(Nil)
          )
          // The response reads the store (effective set, platform roles): off the compute pool.
          .flatMap(res =>
            IO.blocking(res match
              case Right(u) =>
                req.patMaxTtlSec.foreach(v => sup.setUserPatMaxTtl(u.id, Option.when(v > 0)(v)))
                val tenantId = u.tenant
                // NEVER include password in detail.
                audit.rest(
                  apiKey,
                  "control-plane",
                  AuditActions.UserCreate,
                  "ok",
                  tenant = tenantId,
                  target = Some(u.username),
                  detail = Map("username" -> u.username, "kind" -> u.kind) ++
                    req.roles.map(r => "roles" -> r.mkString(",")) ++
                    req.groups.map(g => "groups" -> g.mkString(",")) ++
                    req.platformRoles.map(p => "platformRoles" -> p.mkString(",")) ++
                    patTtlDetail(req.patMaxTtlSec)
                )
                toResponseFor(u.id) match
                  case Some(r) => Right(r)
                  case None    =>
                    Left(
                      (
                        StatusCode.InternalServerError,
                        ErrorResponse("missing", s"created user ${u.id} not found")
                      )
                    )
              case Left(err) =>
                Left(
                  SupervisorErrorHttp
                    .special(err)
                    .getOrElse(err match
                      case SupervisorError.InvalidEmail(m) =>
                        (StatusCode.BadRequest, ErrorResponse("invalid_email", m))
                      // The supervisor logged the cause; never echo driver text to the caller.
                      case SupervisorError.Internal(_) =>
                        (
                          StatusCode.InternalServerError,
                          ErrorResponse("internal", "could not create the user")
                        )
                      case _ =>
                        (StatusCode.BadRequest, ErrorResponse("invalid_user", err.message)))
                ))
          )

  // ---------- self + last-superuser guards (shared by update-lock and delete) ----------

  /** The caller's own `qodstate_user` row ids, resolved from the session identity.
    *
    * Identity is (scope, username), never `profile.tenant` alone: a superuser session's
    * `profile.tenant` mirrors the REQUESTED login scope, and the profile of a system-realm session
    * in OIDC mode carries no tenant, so the row tenant must come from the scope. A non-superuser
    * without a profile tenant may manage several tenants, and usernames are unique only per tenant,
    * so the caller can be ambiguous across their scope: every candidate row counts as "self" here,
    * because for a destructive guard refusing a possible-self is the safe direction.
    */
  private def callerRowIds(apiKey: Option[String]): Set[String] =
    apiKey
      .flatMap(sessionOf)
      .map { s =>
        val tenants: Set[Option[String]] =
          if s.scope.superuser then Set(None)
          else
            s.profile.tenant match
              case Some(t) => Set(Some(t))
              case None    => s.scope.manageableTenants.map(Some(_))
        tenants.flatMap(t => sup.findUser(t, s.profile.username)).map(_.id)
      }
      .getOrElse(Set.empty)

  /** Refuses removing the caller's own account, or the last enabled superuser, from the management
    * plane. Self first (the clearer message when both would apply); the floor is
    * identity-independent, so a removed admin's still-live session is covered. Both answers are
    * 400.
    *
    * NOTE (HA): the floor's count-then-write is not atomic across replicas; two concurrent admin
    * requests can each observe two enabled superusers and both pass, reaching zero. Narrow,
    * admin-only, and recoverable with `qod admin reset-password --username <name>`, which also
    * re-enables the superuser it names (only a name given with `--username` is re-enabled); a
    * conditional UPDATE or per-guard advisory lock is on the HA hardening backlog.
    */
  private def selfAndFloorGuard(
      apiKey: Option[String],
      targetId: String,
      selfError: ErrorResponse,
      floorMessage: String
  ): Option[(StatusCode, ErrorResponse)] =
    if callerRowIds(apiKey).contains(targetId) then Some((StatusCode.BadRequest, selfError))
    else
      sup.findUserById(targetId) match
        case Some(t) if t.isSuperuser && t.enabled =>
          val enabledSuperusers = sup.listSuperusers().count(x => x.isSuperuser && x.enabled)
          if enabledSuperusers <= 1 then
            Some((StatusCode.BadRequest, ErrorResponse("last_superuser", floorMessage)))
          else None
        case _ => None

  // ---------- /user/update ----------

  def updateUser(req: UserUpdateRequest, apiKey: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[UserResponse] =
    val userTenant = sup.tenantForUser(req.id)
    TenantScopeCheck.rejectForUser(apiKey, userTenant)(scopeOf) match
      case Some(err) =>
        audit.rest(
          apiKey,
          "control-plane",
          AuditActions.UserUpdate,
          "denied",
          tenant = userTenant.flatten
        )
        IO.pure(Left(err))
      case None =>
        // Lock guardrails: both fire only on an explicit lock request. Order:
        // self first (the clearer message when both would apply), then the
        // last-enabled-superuser floor, which is identity-independent so a
        // locked superuser's still-live session is covered.
        //
        // A demotion (kind other than admin) takes a superuser off the management plane as surely
        // as a lock does, so the same two guards apply to it.
        val demotes = req.kind.exists(k => !k.trim.equalsIgnoreCase("admin"))
        val lockGuard: Option[(StatusCode, ErrorResponse)] =
          if req.enabled.contains(false) then
            selfAndFloorGuard(
              apiKey,
              req.id,
              ErrorResponse("cannot_lock_self", "you cannot lock your own account"),
              "cannot lock the last enabled superuser; enable another superuser first"
            )
          else if demotes then
            selfAndFloorGuard(
              apiKey,
              req.id,
              ErrorResponse("cannot_demote_self", "you cannot demote your own account"),
              "cannot demote the last enabled superuser; enable or create another superuser first"
            )
          else None
        val ttlRefusal =
          req.patMaxTtlSec.flatMap(patTtlRefusal(_, tenantLess = userTenant.contains(None)))
        (lockGuard, ttlRefusal) match
          case (Some(err), _) =>
            audit.rest(
              apiKey,
              "control-plane",
              AuditActions.UserUpdate,
              "denied",
              tenant = userTenant.flatten,
              detail = Map("reason" -> err._2.error)
            )
            IO.pure(Left(err))
          case (None, Some(err)) => IO.pure(Left(err))
          case (None, None)      =>
            // Map the wire DTO's single-level Option onto the store's two-level shape:
            // omit (None) = unchanged, empty string = clear to NULL, non-empty = set.
            val email: Option[Option[String]] =
              req.email.map(e => if e.isEmpty then None else Some(e))
            sup
              .updateUserPassword(
                req.id,
                req.password,
                req.kind,
                userStore,
                mustChangePassword = req.mustChangePassword,
                email = email,
                enabled = req.enabled,
                platformRoles = req.platformRoles
              )
              // The response reads the store (effective set, platform roles): off the compute pool.
              .flatMap(res =>
                IO.blocking(res match
                  case Right(u) =>
                    req.patMaxTtlSec.foreach(v => sup.setUserPatMaxTtl(u.id, Option.when(v > 0)(v)))
                    // NEVER include password in detail.
                    audit.rest(
                      apiKey,
                      "control-plane",
                      AuditActions.UserUpdate,
                      "ok",
                      tenant = u.tenant,
                      target = Some(u.username),
                      detail =
                        req.enabled.map(e => Map("enabled" -> e.toString)).getOrElse(Map.empty) ++
                          req.platformRoles.map(p => "platformRoles" -> p.mkString(",")) ++
                          patTtlDetail(req.patMaxTtlSec)
                    )
                    toResponseFor(u.id) match
                      case Some(r) => Right(r)
                      case None    =>
                        Left(
                          (
                            StatusCode.NotFound,
                            ErrorResponse("not_found", s"user ${u.id} not found")
                          )
                        )
                  case Left(err) =>
                    SupervisorErrorHttp.special(err) match
                      // invalid_kind, unknown_role (platform roles) and the other fixed codes.
                      case Some(fixed) => Left(fixed)
                      case None        =>
                        err match
                          case SupervisorError.InvalidEmail(m) =>
                            Left((StatusCode.BadRequest, ErrorResponse("invalid_email", m)))
                          case _ =>
                            val code = err match
                              case SupervisorError.NotFound(_) => StatusCode.NotFound
                              case _                           => StatusCode.BadRequest
                            Left((code, ErrorResponse("invalid_user", err.message))))
              )

  // ---------- /user/delete ----------

  def deleteUser(req: UserDeleteRequest, apiKey: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[Unit] =
    val userTenant     = sup.tenantForUser(req.id)
    val usernameLookup = sup.effectiveSetForUser(req.id).map(_.user.username)
    TenantScopeCheck.rejectForUser(apiKey, userTenant)(scopeOf) match
      case Some(err) =>
        audit.rest(
          apiKey,
          "control-plane",
          AuditActions.UserDelete,
          "denied",
          tenant = userTenant.flatten
        )
        IO.pure(Left(err))
      case None =>
        // Same guards as the lock: delete would otherwise be the loophole that
        // empties the enabled-superuser set the lock floor protects (a deleted
        // seeded admin IS re-created at restart, unlike a locked one, but the
        // deployment still loses its management plane until then).
        selfAndFloorGuard(
          apiKey,
          req.id,
          ErrorResponse("cannot_delete_self", "you cannot delete your own account"),
          "cannot delete the last enabled superuser; enable another superuser first"
        ) match
          case Some(err) =>
            audit.rest(
              apiKey,
              "control-plane",
              AuditActions.UserDelete,
              "denied",
              tenant = userTenant.flatten,
              detail = Map("reason" -> err._2.error)
            )
            IO.pure(Left(err))
          case None => deleteAdmitted(req, apiKey, userTenant, usernameLookup)

  private def deleteAdmitted(
      req: UserDeleteRequest,
      apiKey: Option[String],
      userTenant: Option[Option[String]],
      usernameLookup: Option[String]
  ): Out[Unit] =
    sup.deleteUser(req.id).map {
      case Right(_) =>
        audit.rest(
          apiKey,
          "control-plane",
          AuditActions.UserDelete,
          "ok",
          tenant = userTenant.flatten,
          target = usernameLookup
        )
        Right(())
      case Left(err) => Left((StatusCode.NotFound, ErrorResponse("not_found", err.message)))
    }

  // ---------- /user/list ----------

  /** How `listUsers` resolves the requested tenant against the caller's session scope. Replaces a
    * former `"__forbidden__"` sentinel string threaded through `sup.listUsers`.
    */
  private enum UserListPlan:
    /** Query the store for this tenant id (or all tenants when `None`); no further filtering. */
    case Query(tenantId: Option[String])

    /** Query for all tenants, then filter rows down to `allowed` after the mapper runs. */
    case QueryAllFilterTo(allowed: Set[String])

    /** The caller asked for a tenant that does not exist or that it cannot manage: always empty, no
      * store round-trip needed.
      */
    case Empty

  /** A requested tenant (an id or a display name) resolves once, an id first, and the scope is
    * checked on the id the listing then reads: one tenant's display name can be another's id.
    */
  private def planListUsers(tenant: Option[String], scope: SessionScope): UserListPlan =
    tenant.map(HandlerResolvers.resolveTenantId(sup, _)) match
      case None if scope.superuser => UserListPlan.Query(None)
      case None                    => UserListPlan.QueryAllFilterTo(scope.manageableTenants)
      case Some(Some(id)) if scope.superuser || scope.manageableTenants.contains(id) =>
        UserListPlan.Query(Some(id))
      case Some(_) => UserListPlan.Empty

  def listUsers(tenant: Option[String], apiKey: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[UserListResponse] = IO.blocking {
    // Superuser: honour the query param. Anyone else: the requested tenant if they manage the id
    // it resolves to, else nothing; with none requested, the union of manageable tenants (none for
    // a caller with no resolvable credential), collected after the listUsers call below.
    val plan      = planListUsers(tenant, scopeOf(apiKey))
    val tenantMap = tenantNameMap

    def mappedRows(effectiveTenant: Option[String]): List[UserResponse] =
      val users = sup.listUsers(effectiveTenant)
      val effs  = sup.effectiveSetsForUsers(users)
      users.flatMap(u => effs.get(u.id).map(eff => toResponse(eff, tenantMap)))

    val rows = plan match
      case UserListPlan.Empty                     => Nil
      case UserListPlan.Query(effectiveTenant)    => mappedRows(effectiveTenant)
      case UserListPlan.QueryAllFilterTo(allowed) =>
        mappedRows(None).filter { r =>
          // r.tenant carries the display NAME; map back to id via tenantMap.
          r.tenant.flatMap(name => tenantMap.find(_._2 == name).map(_._1)) match
            case Some(id) => allowed.contains(id)
            case None     => false
        }
    Right(UserListResponse(rows))
  }

  // ---------- /user/{id}/effective ----------

  def effective(id: String, apiKey: Option[String])(
      scopeOf: SessionScope.Resolver
  ): Out[EffectivePermissionsResponse] =
    TenantScopeCheck.rejectForUser(apiKey, sup.tenantForUser(id))(scopeOf) match
      case Some(err) => IO.pure(Left(err))
      case None      =>
        IO.blocking {
          sup.effectiveSetForUser(id) match
            case None =>
              Left((StatusCode.NotFound, ErrorResponse("not_found", s"user not found: $id")))
            case Some(eff) =>
              Right(
                EffectivePermissionsResponse(
                  user = toResponse(eff, tenantNameMap),
                  roles = eff.roles.map(toRoleResponse),
                  groups = eff.groups.map(toGroupResponse),
                  pools = eff.poolPerms.map(toPoolPermissionResponse),
                  tablePerms = eff.permissions.map(toRolePermissionResponse)
                )
              )
        }

  // ---------- mapper helpers (shared with Role/Group/Pool handlers) ----------

  def toRoleResponse(r: RbacRole): RoleResponse =
    RoleResponse(
      id = r.id,
      tenantId = r.tenantId,
      name = r.name,
      description = r.description,
      createdAt = r.createdAt
        .map(_.toString)
        .getOrElse(DateTimeFormatter.ISO_INSTANT.format(java.time.Instant.now())),
      builtin = r.builtin
    )

  def toGroupResponse(g: RbacGroup): GroupResponse =
    GroupResponse(
      id = g.id,
      tenantId = g.tenantId,
      name = g.name,
      description = g.description,
      builtin = g.builtin
    )

  def toPoolPermissionResponse(p: PoolPermission): PoolPermissionResponse =
    PoolPermissionResponse(
      id = p.id,
      tenantId = p.tenantId,
      poolId = p.poolId,
      userId = p.userId,
      groupId = p.groupId,
      grantedAt = p.grantedAt.map(_.toString).getOrElse("")
    )

  def toRolePermissionResponse(p: RolePermission): RolePermissionResponse =
    RolePermissionResponse(
      id = p.id,
      roleId = p.roleId,
      catalogName = p.catalogName,
      schemaName = p.schemaName,
      tableName = p.tableName,
      verb = p.verb,
      grantedAt = p.grantedAt.map(_.toString).getOrElse("")
    )
