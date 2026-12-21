package ai.starlake.quack.ondemand.api

import Dtos.given
import Endpoints.authToken
import sttp.tapir._
import sttp.tapir.generic.auto._
import sttp.tapir.json.circe._

/** OAuth grants of MCP (issue #496) and the tenant's opt-out, registered in
  * [[EndpointModules.all]].
  *
  *   - `/api/profile/apps/{list,revoke}`: the caller's own grants, on the profile allowlist
  *     (`ManagerServer.ProfileApiPaths`), so any session or personal access token of a tenant user.
  *     Identity comes from the credential only.
  *   - `/api/user/apps/{list,revoke}`: an admin's view of one user's grants (a tenant admin for
  *     their own tenant's users only, TenantScopeCheck; a superuser anyone's).
  *   - `/api/tenant/setMcpOAuth`: the tenant's opt-out (TenantScopeCheck). Turning OAuth off
  *     revokes every grant of the tenant; turning it on restores none.
  *
  * No MCP tool serves any of them (`McpCoverageSpec`).
  */
object OAuthGrantEndpoints:

  private val base = endpoint
    .in("api")
    .errorOut(statusCode.and(jsonBody[ErrorResponse]))

  val listMine: PublicEndpoint[
    (ProfileAppsListRequest, Option[String]),
    (sttp.model.StatusCode, ErrorResponse),
    OAuthGrantListResponse,
    Any
  ] =
    base.post
      .in("profile" / "apps" / "list")
      .in(jsonBody[ProfileAppsListRequest])
      .in(authToken)
      .out(jsonBody[OAuthGrantListResponse])

  val revokeMine: PublicEndpoint[
    (OAuthGrantRevokeRequest, Option[String]),
    (sttp.model.StatusCode, ErrorResponse),
    OAuthGrantEntry,
    Any
  ] =
    base.post
      .in("profile" / "apps" / "revoke")
      .in(jsonBody[OAuthGrantRevokeRequest])
      .in(authToken)
      .out(jsonBody[OAuthGrantEntry])

  val listForUser: PublicEndpoint[
    (UserAppsListRequest, Option[String]),
    (sttp.model.StatusCode, ErrorResponse),
    OAuthGrantListResponse,
    Any
  ] =
    base.post
      .in("user" / "apps" / "list")
      .in(jsonBody[UserAppsListRequest])
      .in(authToken)
      .out(jsonBody[OAuthGrantListResponse])

  val revokeForUser: PublicEndpoint[
    (OAuthGrantRevokeRequest, Option[String]),
    (sttp.model.StatusCode, ErrorResponse),
    OAuthGrantEntry,
    Any
  ] =
    base.post
      .in("user" / "apps" / "revoke")
      .in(jsonBody[OAuthGrantRevokeRequest])
      .in(authToken)
      .out(jsonBody[OAuthGrantEntry])

  val setMcpOAuth: PublicEndpoint[
    (SetTenantMcpOAuthRequest, Option[String]),
    (sttp.model.StatusCode, ErrorResponse),
    TenantMcpOAuthResponse,
    Any
  ] =
    base.post
      .in("tenant" / "setMcpOAuth")
      .in(jsonBody[SetTenantMcpOAuthRequest])
      .in(authToken)
      .out(jsonBody[TenantMcpOAuthResponse])
