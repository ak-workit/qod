package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.ondemand.auth.{ManagementAuthMode, ModeError}
import ai.starlake.quack.ondemand.state.RbacUser

/** A tenant as the authorization endpoint reads it (Q31, Q32). */
enum TenantCheck:
  /** Takes OAuth sign-in, through `mode` (`Db`: the password page; `Oidc`: its provider). */
  case Open(mode: ManagementAuthMode)

  /** No tenant has the id: the tenant page says so, a `/mcp/t/<id>` request is denied. */
  case Unknown

  /** Disabled, or opted out of MCP OAuth: one answer for both. */
  case Closed

  /** An OIDC sign-in that is not complete (`tenant_oidc_misconfigured`). */
  case Misconfigured

/** The tenant answer, from the console's own rules: the sign-in mode of `/api/auth/mode`
  * (`ManagementAuthModeResolver.modeFor`), the supervisor's disabled flag and the store's opt-out.
  * Unknown first; then closed, before the sign-in mode, so a closed tenant reads the same whatever
  * its sign-in: a disabled or opted-out tenant whose OIDC sign-in is incomplete reads like any
  * closed one, never as misconfigured. Blocking.
  */
final class McpOAuthTenants(
    modeOf: String => Either[ModeError, ManagementAuthMode],
    disabled: String => Boolean,
    acceptsOAuth: String => Boolean
):
  def check(tenant: String): TenantCheck =
    modeOf(tenant) match
      case Left(ModeError.TenantNotFound)                 => TenantCheck.Unknown
      case _ if disabled(tenant) || !acceptsOAuth(tenant) => TenantCheck.Closed
      case Left(_)                                        => TenantCheck.Misconfigured
      case Right(mode)                                    => TenantCheck.Open(mode)

/** The `qodstate_user` row a sign-in binds, in the tenant realm only (never a superuser row, a
  * staff row or another tenant's): the rule of `UserStore.grantsForIdentity` for a
  * `LoginRealm.Tenant`, which answers grants and not the row's id. Any enabled row of the tenant
  * binds, an admin's included (the grant carries no admin standing, Q3). Blocking.
  */
final class McpOAuthUsers(
    userIdOf: (Option[String], String) => Option[String],
    userById: String => Option[RbacUser]
):
  /** The id of the row named `username` in tenant `tenant`, enabled or not. */
  def idOf(tenant: String, username: String): Option[String] = userIdOf(Some(tenant), username)

  def byName(tenant: String, username: String): Option[RbacUser] =
    userIdOf(Some(tenant), username)
      .flatMap(userById)
      .filter(u => u.enabled && u.tenant.contains(tenant))

  /** The row named `name`; only when the tenant has no row of that name, the row whose user name is
    * the verified `email`. A disabled row of that name binds nothing and stops the fallback.
    */
  def forIdentity(tenant: String, name: String, email: Option[String]): Option[RbacUser] =
    userIdOf(Some(tenant), name) match
      case Some(id) => userById(id).filter(u => u.enabled && u.tenant.contains(tenant))
      case None     => email.filter(e => e.nonEmpty && e != name).flatMap(byName(tenant, _))
