package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.ondemand.state.OAuthGrantStore
import ai.starlake.quack.ondemand.telemetry.{AuditActions, AuditRecorder}

/** The consent's audit rows (Q33): approve and deny, each naming the user, the tenant, the client
  * ID and the access level, under the `auth` family like a sign-in. An approve also names the
  * grant, as `McpOAuthRevocations` does; a deny names the access the form held (Read only unless
  * the user chose otherwise). Never a code, a nonce or a blob.
  */
final class McpOAuthConsentAudit(audit: AuditRecorder):

  def approved(g: OAuthGrantStore.Grant): Unit =
    audit.restAs(
      g.username,
      "tenant",
      "auth",
      AuditActions.AuthOAuthApprove,
      "ok",
      tenant = Some(g.tenant),
      target = Some(g.id),
      detail = Map("clientId" -> g.clientId, "access" -> g.verbCeiling),
      patId = Some(g.id)
    )

  def denied(s: SignedIn, access: String): Unit =
    audit.restAs(
      s.username,
      "tenant",
      "auth",
      AuditActions.AuthOAuthDeny,
      "ok",
      tenant = Some(s.tenant),
      detail = Map("clientId" -> s.request.clientId, "access" -> access)
    )
