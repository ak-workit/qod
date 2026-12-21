package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.auth.{PatPrincipal, SessionScope, TokenRestriction}
import ai.starlake.quack.ondemand.state.{OAuthGrantStore, RbacUser}

import java.time.Instant

/** The principal of an OAuth access token on MCP (issue #496): its grant's owner, as a
  * [[PatPrincipal]] whose token id is the grant id, so history, audit and kill-on-revoke work as
  * for a PAT. The owner holds their tenant scope and nothing more: admin standing is dropped (Q3),
  * and the grant's access level (`RO` or `RW`, never DDL: Q27) is the verb ceiling.
  *
  * Two reads. [[admit]] is `McpRoutes`': one store statement checks the token, its grant, the
  * owner, the tenant, the opt-out, the cap, the idle lapse and that the grant names the MCP URL the
  * request came to, and records the use; the owner is then checked again here as `PatAuthenticator`
  * checks a PAT's (enabled, of the grant's tenant, the tenant not disabled). [[resolve]] is for the
  * handlers MCP calls in the process with the same token after McpRoutes admitted it: the same
  * checks, no URL, no use recorded. Never wired into the management API's view, FlightSQL or the
  * REST data edge (Q13).
  */
final class McpOAuthAuthenticator(
    admitAccess: (String, String) => Option[OAuthGrantStore.Access],
    peekAccess: String => Option[OAuthGrantStore.Access],
    userById: String => Option[RbacUser],
    tenantDisabled: String => Boolean
):

  def admit(token: String, resource: String): Option[PatPrincipal] =
    admitAccess(token, resource).flatMap(principalOf)

  def resolve(token: String): Option[PatPrincipal] = peekAccess(token).flatMap(principalOf)

  def sessionOf(token: String): Option[SessionTokenStore.Session] =
    resolve(token).map(McpOAuthAuthenticator.sessionFor)

  private def principalOf(a: OAuthGrantStore.Access): Option[PatPrincipal] =
    val g = a.grant
    userById(g.userId)
      .filter(u => u.enabled && u.tenant.contains(g.tenant) && !tenantDisabled(g.tenant))
      .map(u =>
        PatPrincipal(
          user = u,
          patId = g.id,
          scope = SessionScope(superuser = false, manageableTenants = Set.empty),
          isAdmin = false,
          restriction = McpOAuthAuthenticator.restrictionOf(g.verbCeiling, a.accessExpiresAt),
          createdAt = g.createdAt
        )
      )

object McpOAuthAuthenticator:

  /** The `authMethod` of an access token's session. */
  val AuthMethod: String = "mcp-oauth"

  /** A grant's restriction: its access level as the verb ceiling, admin dropped (`RO` alone would
    * keep it: `TokenRestriction.KeepsAdminCeilings`), the access token's expiry.
    */
  def restrictionOf(verbCeiling: String, expiresAt: Instant): TokenRestriction =
    TokenRestriction.Unrestricted.copy(
      verbCeiling = Some(verbCeiling),
      dropAdmin = true,
      expiresAt = Some(expiresAt)
    )

  /** The session the handlers MCP shares read: a tenant user's, read-only at `RO`, the grant's id
    * where a token's id goes, so `my_usage` reads only the grant's own statements.
    */
  def sessionFor(p: PatPrincipal): SessionTokenStore.Session =
    SessionTokenStore.Session(
      profile = AuthenticatedProfile(
        username = p.user.username,
        role = "user",
        groups = Set.empty,
        claims = Map.empty,
        authMethod = AuthMethod,
        tenant = p.user.tenant
      ),
      scope = p.scope,
      createdAt = Instant.now(),
      readOnly = p.restriction.readOnly,
      pat = Some(p.life)
    )
