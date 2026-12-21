package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.rbac.StaffPrincipal
import ai.starlake.quack.ondemand.state.UserKind
import ai.starlake.quack.spi.PlatformCaller

/** The one resolver from a credential (a session JWT, then a PAT) to its session and scope. A staff
  * session is checked against its live row on every call (issue #274): its JWT names the user, so a
  * row that is gone, disabled or no longer staff yields no session at all, and the permissions are
  * the row's current ones, never a copy taken at login.
  *
  * `staffPrincipal` must answer None for anything but an enabled tenant-less `staff` row
  * (`PoolSupervisor.staffPrincipal`); a lookup that answers nothing ends every staff session, so a
  * missing wiring fails closed.
  */
final class CredentialScopes(
    sessions: SessionTokenStore,
    pats: Option[PatAuthenticator],
    staffPrincipal: String => Option[StaffPrincipal],
    /** The session of an OAuth access token of MCP (issue #496), read in MCP's view only
      * ([[mcpSessionOf]], [[mcpScopeOf]]): never by [[sessionOf]], [[scopeOf]] or
      * [[platformCallerOf]], so the management API never admits one (Q13). None (the default)
      * resolves none.
      */
    oauthSessionOf: String => Option[SessionTokenStore.Session] = _ => None
):
  /** `PatAuthenticator.sessionOf`'s `authMethod`. */
  private val PatAuthMethod = "pat"

  private def isStaff(s: SessionTokenStore.Session): Boolean =
    s.profile.role.equalsIgnoreCase(UserKind.Staff)

  /** Whether [[sessionOf]] reads the control plane for the session JWT `s` (a staff one): the
    * lookup may block on the database, so a caller on a compute thread shifts it off. Any other
    * session JWT resolves to itself.
    */
  def readsRow(s: SessionTokenStore.Session): Boolean = isStaff(s)

  /** A staff session JWT with its live permissions, None when its row no longer qualifies (or the
    * session names a tenant, which no staff row has); any other session unchanged. A staff
    * session's scope is built from the row alone: never superuser, no manageable tenant, the row's
    * permissions. Nothing of the JWT's own scope is kept, so the rule holds whatever a mint wrote.
    */
  private def live(s: SessionTokenStore.Session): Option[SessionTokenStore.Session] =
    if !isStaff(s) then Some(s)
    else if s.profile.tenant.isDefined then None
    else
      staffPrincipal(s.profile.username).map(sp =>
        s.copy(scope =
          SessionScope(
            superuser = false,
            manageableTenants = Set.empty,
            platformPermissions = sp.permissions
          )
        )
      )

  /** A staff session with its live permissions, None when its row no longer qualifies; any other
    * session unchanged. A PAT's session is left as it is: [[PatAuthenticator]] already filled it
    * from the token's own row.
    */
  def enrich(s: SessionTokenStore.Session): Option[SessionTokenStore.Session] =
    if s.profile.authMethod == PatAuthMethod then Some(s) else live(s)

  /** The session behind `token`: a session JWT (checked live when it is a staff one), else a PAT. A
    * JWT never reaches the PAT branch, so a staff JWT whose row stopped qualifying is None. A PAT's
    * is the management API's view (`PatAuthenticator.sessionOf`): a token restricted on `tools`
    * holds no admin or platform standing there (GHSA-vg6c-5r7v-wqr8).
    */
  def sessionOf(token: String): Option[SessionTokenStore.Session] =
    sessions.get(token) match
      case Some(s) => live(s)
      case None    => pats.flatMap(_.sessionOf(token))

  /** The management API's scope of `token`, from [[sessionOf]]. */
  val scopeOf: SessionScope.Resolver =
    SessionScope.resolver(t => sessionOf(t).map(_.scope))

  /** [[sessionOf]] in MCP's view (`PatAuthenticator.mcpSessionOf`): a token restricted on `tools`
    * keeps its owner's standing, as MCP checks the axis on every call. For MCP, and for the
    * handlers MCP shares that `/api` reaches only through admin routes, which the guard refuses
    * such a token. A session JWT resolves as in [[sessionOf]]. An OAuth access token of MCP
    * resolves here and nowhere else.
    */
  def mcpSessionOf(token: String): Option[SessionTokenStore.Session] =
    sessions.get(token) match
      case Some(s) => live(s)
      case None    => pats.flatMap(_.mcpSessionOf(token)).orElse(oauthSessionOf(token))

  /** MCP's scope of `token`, from [[mcpSessionOf]]. */
  val mcpScopeOf: SessionScope.Resolver =
    SessionScope.resolver(t => mcpSessionOf(t).map(_.scope))

  /** The caller behind `credential` as a platform caller (issue #274): a superuser session or PAT
    * holds every permission, a staff one its row's live permissions (a `dropAdmin` staff PAT none).
    * None for anyone else (a tenant admin or user, a superuser's `dropAdmin` PAT, whose scope is no
    * longer superuser), no credential, or one that does not resolve. One staff row lookup per call:
    * a staff JWT's id and permissions come from the same lookup, a PAT's from its own resolve.
    */
  def platformCallerOf(credential: Option[String]): Option[PlatformCaller] =
    credential.flatMap { token =>
      sessions.get(token) match
        case Some(s) if isStaff(s) =>
          if s.profile.tenant.isDefined then None
          else
            staffPrincipal(s.profile.username).map(sp =>
              PlatformCaller(Some(sp.user.id), sp.user.username, superuser = false, sp.permissions)
            )
        case Some(s) =>
          Option.when(s.scope.superuser)(
            PlatformCaller(None, s.profile.username, superuser = true, Set.empty)
          )
        case None =>
          // The management API's view: modules and the console's page list are `/api`.
          pats.flatMap(_.resolveOnApi(token)).flatMap { p =>
            if p.scope.superuser then
              Some(PlatformCaller(None, p.user.username, superuser = true, Set.empty))
            else if p.user.tenant.isEmpty && p.user.kind.equalsIgnoreCase(UserKind.Staff) then
              Some(
                PlatformCaller(
                  Some(p.user.id),
                  p.user.username,
                  superuser = false,
                  p.scope.platformPermissions
                )
              )
            else None
          }
    }
