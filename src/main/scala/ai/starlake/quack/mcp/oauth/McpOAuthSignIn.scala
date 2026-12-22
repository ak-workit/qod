package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.auth.{
  AuthFailure,
  AuthenticatedProfile,
  DatabaseAuthenticator,
  IdentityNaming
}
import ai.starlake.quack.mcp.oauth.McpOAuthRequestCodec.BlobError
import ai.starlake.quack.ondemand.auth.ManagementAuthMode
import ai.starlake.quack.ondemand.state.RbacUser

import scala.util.control.NonFatal
import scala.util.{Failure, Success, Try}

/** The step after a sign-in (spec steps 5 and 6, issue #496), shared by the OIDC callback and the
  * password page: the tenant read again (it may have been closed or changed its sign-in since the
  * request), the row bound, and either the consent page's location with the fresh nonce the
  * `qod_oauth` cookie must carry, or the client's redirect URI with an error. The signed-in blob in
  * that location carries the nonce's digest ([[McpOAuthCookie.digestOf]]), never the nonce: whoever
  * reads the URL must not be able to send the cookie. A blob it cannot trust answers an error page,
  * never a redirect: its redirect URI is not trusted. Blocking.
  *
  * After the identity provider, every refusal goes back to the client only when the allow-list
  * lists it ([[beforeConsent]]), else it is this server's error page: the provider may sign a user
  * in without a click (a session there), so reaching the callback is no user action, and with an
  * empty allow-list the redirect URI is whatever a metadata document anyone can host lists (RFC
  * 9700 4.11.2). The consent page is the first step that needs the user's click. After the password
  * page, which the user typed into, a refusal goes back to the client.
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

  /** After the tenant's identity provider: binds by user name, then by a verified email. A refusal
    * goes back to the client only when the allow-list lists it ([[beforeConsent]]).
    */
  def afterIdp(tenant: String, profile: AuthenticatedProfile, pendingBlob: String): Next =
    codec.pending(pendingBlob) match
      case Left(e)                                => Next(McpOAuthPages.errorLocation(e), None)
      case Right(p) if !p.tenant.contains(tenant) =>
        Next(McpOAuthPages.errorLocation(BlobError.Invalid), None)
      case Right(p) =>
        opened(p, tenant, ManagementAuthMode.Oidc) match
          case Some(e) => beforeConsent(p, e)
          case None    =>
            bind(p, tenant, profile, beforeConsent(p, _))(
              users.forIdentity(tenant, profile.username, IdentityNaming.verifiedEmail(profile))
            )

  /** The password page's sign-in of `username`: `check` is the password check, run between two
    * lookups of the row by name, and [[afterPassword]] binds a row the database verified only when
    * both name the same row. Names are unique within a tenant and ids are never reused, so the row
    * that holds the name before and after the check held it throughout, and the password the check
    * verified is its own. That holds while the database authenticator's tenant query matches
    * `(tenant, username)` exactly, as the shipped one and the lookups do; an operator's query that
    * folds case could verify another row. A row deleted and created again under the name during the
    * check binds nothing. A failed check answers its failure, and a lookup that fails answers
    * [[AuthFailure.Unavailable]], as the check's own store failure does.
    */
  def withPassword(p: PendingRequest, tenant: String, username: String)(
      check: => Either[AuthFailure, AuthenticatedProfile]
  ): Either[AuthFailure, Next] =
    Try(users.idOf(tenant, username)) match
      case Failure(NonFatal(_)) => Left(AuthFailure.Unavailable)
      case Failure(e)           => throw e
      case Success(before)      => check.map(afterPassword(p, tenant, _, before))

  /** After the password page: the row the password matched, by its user name. A profile the
    * database verified binds only the row `idBefore` names, the one that held the name before the
    * check ([[withPassword]]); one another backend verified (an identity provider's password grant)
    * binds by name, as a provider's sign-in does. A password login hands no email (the realm rule),
    * whichever backend answered. A request of another tenant than `tenant` answers an error page,
    * as in [[afterIdp]].
    */
  private[oauth] def afterPassword(
      p: PendingRequest,
      tenant: String,
      profile: AuthenticatedProfile,
      idBefore: Option[String]
  ): Next =
    if !p.tenant.contains(tenant) then Next(McpOAuthPages.errorLocation(BlobError.Invalid), None)
    else
      opened(p, tenant, ManagementAuthMode.Db) match
        case Some(e) => redirectError(p, e)
        case None    =>
          val row      = users.byName(tenant, profile.username)
          val verified =
            if profile.authMethod == DatabaseAuthenticator.AuthMethod then
              row.filter(u => idBefore.contains(u.id))
            else row
          bind(p, tenant, profile, redirectError(p, _))(verified)

  /** The identity provider answered an error, or its answer failed to verify. */
  def idpFailed(pendingBlob: String): Next = refused(pendingBlob, AuthorizeError.IdpFailed)

  /** A refusal of the OIDC callback, as [[beforeConsent]] answers it. */
  def refused(pendingBlob: String, e: AuthorizeError): Next =
    codec.pending(pendingBlob) match
      case Left(b)  => Next(McpOAuthPages.errorLocation(b), None)
      case Right(p) => beforeConsent(p, e)

  def redirectError(p: PendingRequest, e: AuthorizeError): Next =
    Next(McpOAuthRedirects.error(p.redirectUri, e, p.clientState, settings.issuer), None)

  /** A refusal reached before the consent page, the first step that needs the user's click: back to
    * the client only when the allow-list lists it, else this server's error page for `e`.
    */
  def beforeConsent(p: PendingRequest, e: AuthorizeError): Next =
    if settings.trusts(p.clientId) then redirectError(p, e)
    else Next(McpOAuthPages.refusalLocation(e), None)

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

  private def bind(
      p: PendingRequest,
      tenant: String,
      profile: AuthenticatedProfile,
      refuse: AuthorizeError => Next
  )(row: => Option[RbacUser]): Next =
    // The rule of every plane, whoever verified the identity: no exemption by `authMethod`, which
    // for an SSO profile is its issuer's host, a tenant admin's choice. The database
    // authenticator's profile carries no `email` claim, so the rule admits any name it verified.
    (if IdentityNaming.userNameMayBindRow(profile) then row else None) match
      case None    => refuse(AuthorizeError.NoAccount)
      case Some(u) =>
        val nonce  = McpOAuthRequestCodec.freshNonce()
        val signed = SignedIn(p, u.id, u.username, tenant, McpOAuthCookie.digestOf(nonce))
        val blob   = codec.signSignedIn(signed)
        if blob.length > McpOAuthRequestCodec.MaxSignedInChars then refuse(AuthorizeError.TooLarge)
        else
          Next(s"${McpOAuthPages.ConsentPath}?request=${RedirectUris.encoded(blob)}", Some(nonce))

object McpOAuthSignIn:

  /** Where the browser goes next, and the nonce the `qod_oauth` cookie is set to when it goes to
    * the consent page. Both are secrets of the flow.
    */
  final case class Next(location: String, cookieNonce: Option[String]):
    override def toString: String = s"Next(<redacted>, ${cookieNonce.map(_ => "<nonce>")})"
