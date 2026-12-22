package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.auth.{AuthenticatedProfile, IdentityNaming}
import ai.starlake.quack.mcp.oauth.McpOAuthRequestCodec.BlobError
import ai.starlake.quack.ondemand.auth.ManagementAuthMode
import ai.starlake.quack.ondemand.state.RbacUser

/** The step after a sign-in (spec steps 5 and 6, issue #496), shared by the OIDC callback and the
  * password page: the tenant read again (it may have been closed or changed its sign-in since the
  * request), the row bound, and either the consent page's location with the fresh nonce the
  * `qod_oauth` cookie must carry, or the client's redirect URI with an error. The signed-in blob in
  * that location carries the nonce's digest ([[McpOAuthCookie.digestOf]]), never the nonce: whoever
  * reads the URL must not be able to send the cookie. A blob it cannot trust answers an error page,
  * never a redirect: its redirect URI is not trusted. Blocking.
  */
final class McpOAuthSignIn(
    settings: McpOAuthSettings,
    codec: McpOAuthRequestCodec,
    tenants: McpOAuthTenants,
    users: McpOAuthUsers
):
  import McpOAuthSignIn.Next

  def secureCookies: Boolean = settings.secureCookies

  def codecOf: McpOAuthRequestCodec = codec

  /** After the tenant's identity provider: binds by user name, then by a verified email. */
  def afterIdp(tenant: String, profile: AuthenticatedProfile, pendingBlob: String): Next =
    codec.pending(pendingBlob) match
      case Left(e)                                => Next(McpOAuthPages.errorLocation(e), None)
      case Right(p) if !p.tenant.contains(tenant) =>
        Next(McpOAuthPages.errorLocation(BlobError.Invalid), None)
      case Right(p) =>
        opened(p, tenant, ManagementAuthMode.Oidc) match
          case Some(e) => redirectError(p, e)
          case None    =>
            bind(p, tenant, profile)(
              users.forIdentity(tenant, profile.username, IdentityNaming.verifiedEmail(profile))
            )

  /** After the password page: the row the password matched, by its user name. A password login
    * hands no email (the realm rule), whichever backend answered. A request of another tenant than
    * `tenant` answers an error page, as in [[afterIdp]].
    */
  def afterPassword(p: PendingRequest, tenant: String, profile: AuthenticatedProfile): Next =
    if !p.tenant.contains(tenant) then Next(McpOAuthPages.errorLocation(BlobError.Invalid), None)
    else
      opened(p, tenant, ManagementAuthMode.Db) match
        case Some(e) => redirectError(p, e)
        case None    => bind(p, tenant, profile)(users.byName(tenant, profile.username))

  /** The identity provider answered an error, or its answer failed to verify. */
  def idpFailed(pendingBlob: String): Next = refused(pendingBlob, AuthorizeError.IdpFailed)

  def refused(pendingBlob: String, e: AuthorizeError): Next =
    codec.pending(pendingBlob) match
      case Left(b)  => Next(McpOAuthPages.errorLocation(b), None)
      case Right(p) => redirectError(p, e)

  def redirectError(p: PendingRequest, e: AuthorizeError): Next =
    Next(McpOAuthRedirects.error(p.redirectUri, e, p.clientState, settings.issuer), None)

  /** The tenant's answer now, as an error, when it no longer takes this sign-in. */
  private def opened(
      p: PendingRequest,
      tenant: String,
      mode: ManagementAuthMode
  ): Option[AuthorizeError] =
    tenants.check(tenant) match
      case TenantCheck.Open(`mode`)  => None
      case TenantCheck.Open(_)       => Some(AuthorizeError.SignInChanged)
      case TenantCheck.Closed        => Some(AuthorizeError.TenantClosed)
      case TenantCheck.Unknown       => Some(AuthorizeError.TenantNotFound)
      case TenantCheck.Misconfigured => Some(AuthorizeError.SignInNotConfigured)

  private def bind(p: PendingRequest, tenant: String, profile: AuthenticatedProfile)(
      row: => Option[RbacUser]
  ): Next =
    // The rule of every plane, whoever verified the identity: no exemption by `authMethod`, which
    // for an SSO profile is its issuer's host, a tenant admin's choice. The database
    // authenticator's profile carries no `email` claim, so the rule admits any name it verified.
    (if IdentityNaming.userNameMayBindRow(profile) then row else None) match
      case None    => redirectError(p, AuthorizeError.NoAccount)
      case Some(u) =>
        val nonce  = McpOAuthRequestCodec.freshNonce()
        val signed = SignedIn(p, u.id, u.username, tenant, McpOAuthCookie.digestOf(nonce))
        val blob   = codec.signSignedIn(signed)
        if blob.length > McpOAuthRequestCodec.MaxSignedInChars then
          redirectError(p, AuthorizeError.TooLarge)
        else
          Next(s"${McpOAuthPages.ConsentPath}?request=${RedirectUris.encoded(blob)}", Some(nonce))

object McpOAuthSignIn:

  /** Where the browser goes next, and the nonce the `qod_oauth` cookie is set to when it goes to
    * the consent page. Both are secrets of the flow.
    */
  final case class Next(location: String, cookieNonce: Option[String]):
    override def toString: String = s"Next(<redacted>, ${cookieNonce.map(_ => "<nonce>")})"
