package ai.starlake.quack.edge.auth

import ai.starlake.quack.edge.config.AuthenticationConfig
import ai.starlake.quack.ondemand.state.LockoutStore
import com.typesafe.scalalogging.LazyLogging

/** Central authentication orchestrator. Builds chains of authenticators from config and tries them
  * in order for each authentication request.
  *
  * `tenantOidcRegistry` (optional) lets an `AuthScope.Tenant(tenantId)` bearer handshake validate
  * the token against THAT tenant's per-tenant OIDC client (Google / Keycloak / Azure / AWS) instead
  * of the manager-wide one. When absent (or when the registry has no per-tenant override for the
  * tenant), the chain falls back to the global config -- which is what the system-scope path uses
  * unconditionally.
  */
class AuthenticationService(
    config: AuthenticationConfig,
    jwtSecretKey: String,
    tenantOidcRegistry: Option[TenantOidcRegistry] = None,
    lockoutStore: Option[LockoutStore]
) extends AutoCloseable,
      LazyLogging:

  private val basicProviders: List[BasicAuthProvider]   = buildBasicChain()
  private val bearerProviders: List[BearerAuthProvider] = buildBearerChain()

  logger.info(
    s"Authentication service initialized. Basic providers: [${basicProviders.map(_.name).mkString(", ")}], " +
      s"Bearer providers: [${bearerProviders.map(_.name).mkString(", ")}]" +
      tenantOidcRegistry.fold("")(_ => " (per-tenant OIDC registry enabled)")
  )

  /** Whether either chain holds a provider. A booted manager always has one:
    * `BootPreflight.checkEdgeAuthAvailable` refuses an empty chain, with which the edge handshake
    * would refuse every client.
    */
  val hasProviders: Boolean = basicProviders.nonEmpty || bearerProviders.nonEmpty

  /** Whether a bearer token these providers validate may sign in as a superuser on the data plane
    * (`QOD_AUTH_BEARER_SUPERUSER`, off by default; GHSA-6jgf-mwgm-8wxv). Whoever holds a signing
    * key, or runs an identity provider, names any user, so `EdgeHandshake` refuses such a token the
    * `superuser` flag unless the operator turned this on. A superuser's own QoD session is not one
    * of these tokens.
    */
  val bearerSuperuser: Boolean = config.bearerSuperuser

  /** Whether the basic chain holds a password provider (database, or Keycloak / Azure ROPC). With
    * none and no system-scope OIDC, nothing can create a session, and
    * `BootPreflight.checkLoginAvailable` refuses to boot (it reads
    * [[AuthenticationService.configuresPasswordProvider]], which agrees with this).
    */
  val hasPasswordProvider: Boolean = basicProviders.nonEmpty

  /** Authenticate `(scope, username, password)` against the basic chain.
    *
    *   - [[AuthScope.System]] -- manager UI login with empty tenant, or FlightSQL handshake with
    *     `?superuser=true`. Validated against the global realm; the matching `qodstate_user` row
    *     must have `tenant IS NULL`.
    *   - [[AuthScope.Tenant]] -- regular tenant login. Validated against the tenant's realm; the
    *     matching `qodstate_user` row must have `tenant = ?`.
    */
  def authenticateBasic(
      scope: AuthScope,
      username: String,
      password: String
  ): Either[AuthFailure, AuthenticatedProfile] =
    if basicProviders.isEmpty then Left(AuthenticationService.NoBasicProviders)
    else
      val scopeLabel = scope match
        case AuthScope.System    => "system"
        case AuthScope.Tenant(t) => t
      var passwordChangeRequired = false
      var accountLocked          = false
      var tooManyAttempts        = Option.empty[AuthFailure]
      var unavailable            = false
      val errors                 = List.newBuilder[String]
      basicProviders.iterator
        .map { provider =>
          provider.authenticate(scope, username, password) match
            case right @ Right(_) =>
              logger.info(s"User '$username' ($scopeLabel) authenticated via ${provider.name}")
              right
            case Left(err) =>
              logger.debug(
                s"Provider ${provider.name} rejected '$username' ($scopeLabel): ${err.message}"
              )
              if err == AuthFailure.PasswordChangeRequired then passwordChangeRequired = true
              if err == AuthFailure.AccountLocked then accountLocked = true
              err match
                case AuthFailure.TooManyAttempts(_) => tooManyAttempts = Some(err)
                case _                              => ()
              if err == AuthFailure.Unavailable then unavailable = true
              errors += s"${provider.name}: ${err.message}"
              Left(err)
        }
        .collectFirst { case r @ Right(_) => r }
        .getOrElse(
          // An AccountLocked, TooManyAttempts or PasswordChangeRequired from any provider is
          // authoritative and must not be buried under the other providers' generic noise.
          // AccountLocked wins first, then TooManyAttempts: a locked or throttled row is refused
          // before bcrypt, so neither can co-occur with a verified PasswordChangeRequired on the
          // same account. Then a provider that could not check at all beats the others' refusals:
          // the password may be right, so a retry can succeed.
          if accountLocked then Left(AuthFailure.AccountLocked)
          else if tooManyAttempts.nonEmpty then Left(tooManyAttempts.get)
          else if passwordChangeRequired then Left(AuthFailure.PasswordChangeRequired)
          else if unavailable then Left(AuthFailure.Unavailable)
          else Left(AuthenticationService.chainRefused(errors.result()))
        )

  /** What [[authenticateBasic]] answers a password every provider of the chain refuses as the
    * database authenticator refuses a wrong one, built without asking any provider: the REST
    * login's answer to an OAuth value of MCP typed as the password or the user name (issue #496),
    * which reaches no provider. Each provider is named as [[authenticateBasic]] names it, with
    * [[DatabaseAuthenticator.WrongPassword]], so for a chain of the database authenticator alone it
    * is a wrong password's answer byte for byte. A manager-wide Keycloak or Azure password grant
    * refuses a wrong password with a text of its own, carrying its identity provider's HTTP status,
    * which only asking it would tell.
    */
  def refusedPassword: AuthFailure =
    if basicProviders.isEmpty then AuthenticationService.NoBasicProviders
    else
      AuthenticationService.chainRefused(
        basicProviders.map(p => s"${p.name}: ${DatabaseAuthenticator.WrongPassword}")
      )

  /** System-scope bearer validation against the global chain. Used for management-plane logins (no
    * tenant context) and FlightSQL handshakes with `?superuser=true`.
    */
  def authenticateBearer(token: String): Either[String, AuthenticatedProfile] =
    authenticateBearer(AuthScope.System, token)

  /** Scope-aware bearer validation. For `AuthScope.Tenant(t)` the registry can substitute a
    * per-tenant OIDC authenticator into the chain in place of the matching global one (Google /
    * Keycloak / Azure / AWS).
    */
  def authenticateBearer(
      scope: AuthScope,
      token: String
  ): Either[String, AuthenticatedProfile] =
    val chain = bearerChainFor(scope)
    if chain.isEmpty then Left("No bearer auth providers configured")
    else
      val errors = List.newBuilder[String]
      chain.iterator
        .map { provider =>
          provider.authenticate(token) match
            case right @ Right(_) =>
              logger.info(s"Bearer token authenticated via ${provider.name}")
              right
            case Left(err) =>
              logger.debug(s"Bearer provider ${provider.name} rejected token: $err")
              errors += s"${provider.name}: $err"
              Left(err)
        }
        .collectFirst { case r @ Right(_) => r }
        .getOrElse(Left(s"Bearer authentication failed: ${errors.result().mkString("; ")}"))

  /** Resolve the bearer chain for a given scope. For `AuthScope.Tenant(t)` we ask the registry for
    * a per-tenant OIDC authenticator built from the tenant's `authProvider` + `authConfig`. If the
    * global chain already has a slot for that provider it gets swapped; if not (operator runs fully
    * per-tenant OIDC) the per-tenant authenticator is prepended so it actually gets tried.
    */
  private def bearerChainFor(scope: AuthScope): List[BearerAuthProvider] =
    scope match
      case AuthScope.System           => bearerProviders
      case AuthScope.Tenant(tenantId) =>
        tenantOidcRegistry.flatMap(_.forTenant(tenantId)) match
          case None            => bearerProviders
          case Some(perTenant) =>
            val target  = perTenant.providerName
            val swapped = bearerProviders.map {
              case o: OidcBearerAuthenticator if o.providerName == target => perTenant
              case other                                                  => other
            }
            val hadMatch = bearerProviders.exists {
              case o: OidcBearerAuthenticator => o.providerName == target
              case _                          => false
            }
            if hadMatch then swapped else perTenant :: swapped

  override def close(): Unit =
    basicProviders.foreach { p =>
      try p.close()
      catch case e: Exception => logger.warn(s"Error closing ${p.name}: ${e.getMessage}")
    }
    bearerProviders.foreach { p =>
      try p.close()
      catch case e: Exception => logger.warn(s"Error closing ${p.name}: ${e.getMessage}")
    }

  private def buildBasicChain(): List[BasicAuthProvider] =
    val providers = List.newBuilder[BasicAuthProvider]
    if config.database.enabled then
      logger.info("Initializing database authentication provider")
      providers += new DatabaseAuthenticator(
        config.database,
        config.roleClaim,
        lockoutStore
      )
    // ROPC providers for OIDC backends that support password grant
    if config.keycloak.enabled then
      val tokenEndpoint =
        s"${config.keycloak.baseUrl}/realms/${config.keycloak.realm}/protocol/openid-connect/token"
      providers += new ResourceOwnerPasswordAuthenticator(
        "keycloak",
        tokenEndpoint,
        config.keycloak.clientId,
        config.keycloak.clientSecret,
        config.roleClaim
      )
    // Google does not support ROPC (grant_type=password) - no basic auth provider for Google.
    // Google users must authenticate via Bearer token or browser-based OAuth/SSO.
    if config.azure.enabled then
      val tokenEndpoint =
        s"https://login.microsoftonline.com/${config.azure.tenantId}/oauth2/v2.0/token"
      providers += new ResourceOwnerPasswordAuthenticator(
        "azure",
        tokenEndpoint,
        config.azure.clientId,
        config.azure.clientSecret,
        config.roleClaim
      )
    providers.result()

  private def buildBearerChain(): List[BearerAuthProvider] =
    val providers = List.newBuilder[BearerAuthProvider]
    // External JWT (custom issuers with shared secret or public key)
    val jwtConfig = config.jwt
    if jwtConfig.secretKey.nonEmpty || jwtConfig.publicKeyPath.nonEmpty then
      logger.info("Initializing external JWT authentication provider")
      providers += new JwtBearerAuthenticator(jwtConfig, config.roleClaim)
    // OIDC providers (JWKS-based token validation)
    if config.keycloak.enabled then
      logger.info("Initializing Keycloak bearer authentication provider")
      providers += OidcProviderFactory.createKeycloak(config.keycloak, config.roleClaim)
    if config.google.enabled then
      logger.info("Initializing Google bearer authentication provider")
      providers += OidcProviderFactory.createGoogle(config.google, config.roleClaim)
    if config.azure.enabled then
      logger.info("Initializing Azure AD bearer authentication provider")
      providers += OidcProviderFactory.createAzure(config.azure, config.roleClaim)
    if config.aws.enabled then
      logger.info("Initializing AWS Cognito bearer authentication provider")
      providers += OidcProviderFactory.createAws(config.aws, config.roleClaim)
    providers.result()

object AuthenticationService:

  /** The refusal of a password with no basic provider to check it. */
  private val NoBasicProviders: AuthFailure =
    AuthFailure.InvalidCredentials("No basic auth providers configured")

  /** The refusal of a password every provider refused, `errors` naming each provider's. */
  private def chainRefused(errors: List[String]): AuthFailure =
    AuthFailure.InvalidCredentials(s"Authentication failed: ${errors.mkString("; ")}")

  /** Whether `config` turns on at least one provider, of either chain: exactly when
    * `buildBasicChain` or `buildBearerChain` would build one, so a service built from it has
    * `hasProviders`. Read by `BootPreflight.checkEdgeAuthAvailable` before anything is built.
    */
  def configuresProvider(config: AuthenticationConfig): Boolean =
    config.database.enabled || config.keycloak.enabled || config.azure.enabled ||
      config.google.enabled || config.aws.enabled || config.jwt.secretKey.nonEmpty ||
      config.jwt.publicKeyPath.nonEmpty

  /** Whether `config` turns on a password provider: exactly when `buildBasicChain` would build one,
    * so a service built from it has `hasPasswordProvider`. Read by
    * `BootPreflight.checkLoginAvailable` before anything is built.
    */
  def configuresPasswordProvider(config: AuthenticationConfig): Boolean =
    config.database.enabled || config.keycloak.enabled || config.azure.enabled
