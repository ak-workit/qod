package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.auth.SessionScope
import com.nimbusds.jose.crypto.{MACSigner, MACVerifier}
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}

import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.concurrent.ConcurrentHashMap
import java.util.{Base64, Date, UUID}
import scala.concurrent.duration.{DurationInt, FiniteDuration}
import scala.jdk.CollectionConverters._

/** qod_revocation NOTIFY payload: the revoked `jti` and how long to keep refusing it, as
  * `<jti>|<epoch seconds>`.
  */
object RevocationBroadcast:
  val Channel = "qod_revocation"

  def encode(jti: String, exp: Instant): String = s"$jti|${exp.getEpochSecond}"

/** Session token registry for UI logins. Tokens are HS256-signed JWTs over the configured `secret`;
  * the server holds no per-session row, only a small in-process denylist of revoked `jti`s. Any
  * replica that shares the secret can verify any token, and a pinned secret across deploys means
  * sessions survive restart.
  *
  * **Lifetime.** A session is good for at most `maxLifetime` after its login (the `auth_time`
  * claim), regardless of activity. [[mintWithScope]] answers the session's canonical token, whose
  * `exp` is that absolute deadline: the token the login body carries for the CLI and the one the
  * Starlake handoff carries. The browser holds another form of the same session, [[browserToken]]:
  * same claims and jti, `exp` at most `browserIdle` away, which the console renews (`POST
  * /api/auth/refresh`) while its user is active, never past the absolute deadline. [[canonical]]
  * maps any form back to the canonical token. Revocation names the jti, so it ends every form; the
  * denylist keeps a jti until the session's absolute deadline, is swept past it, and is lost on
  * restart. For an absolute kill-all-sessions, rotate `secret`: change `QOD_SESSION_JWT_SECRET`,
  * or, when it is unset, delete the control plane's stored one (`SessionSecretStore`) and restart.
  *
  * **Account.** A session also ends when an account row it was opened with is locked, deleted, or
  * changes kind or password: the token carries a digest of those rows ([[SessionBinding]]), which
  * `CredentialScopes` compares with the rows on every use. This store verifies tokens only.
  *
  * **Transport.** [[ManagerServer]] admits requests via `X-API-Key` header OR a `qod_session`
  * cookie. [[AuthHandlers.login]] sets the cookie, holding the browser form, HttpOnly +
  * SameSite=Lax and with no `Max-Age`, so the browser drops it when it closes; CLI callers stay
  * header-only, with the canonical token.
  *
  * The constructor argument `secret` is the raw HMAC key. HS256 requires >= 32 bytes; a shorter key
  * throws at construction. Use [[SessionTokenStore.randomSecret]] for an in-process default.
  *
  * `clock` is injectable so tests fast-forward without sleeping.
  */
object SessionTokenStore:

  /** Cookie name carrying the session JWT to the browser. Public so `ManagerServer` and Tapir
    * outputs name it consistently.
    */
  val CookieName: String = "qod_session"

  val DefaultMaxLifetime: FiniteDuration = 8.hours

  /** How long the browser's form of a session lives without a renewal, unless configured
    * (`QOD_SESSION_BROWSER_IDLE_SEC`).
    */
  val DefaultBrowserIdle: FiniteDuration = 30.minutes

  /** The login time of the session a token belongs to (epoch seconds), which every form of the
    * session carries unchanged. A token minted before this claim existed has none; its `iat` is its
    * login time then, as such a token was never renewed.
    */
  val AuthTimeClaim: String = "auth_time"

  /** The claims of a [[SessionBinding]]. */
  val AccountClaim: String  = "account"
  val StandingClaim: String = "standing"

  /** What a session stands on: the user name of its `qodstate_user` rows (the session's own user
    * name, unless an SSO login matched the rows by their email) and the digest of those rows at the
    * login (`AccountStanding`). A reset link carries a fingerprint of the password hash in the same
    * way.
    */
  final case class SessionBinding(account: String, standing: String)

  /** Bundle of the claims a verified session token carries. Lives on the companion so the
    * [[LookupResult]] ADT can name it without a path-dependent type.
    */
  final case class Session(
      profile: AuthenticatedProfile,
      scope: SessionScope,
      createdAt: Instant,
      /** True for a PAT with a ceiling of `RO`; a login session never is. */
      readOnly: Boolean = false,
      /** The personal access token behind a PAT's session, for its response headers only (never
        * written into a JWT); None for a login.
        */
      pat: Option[ai.starlake.quack.ondemand.auth.PatTokenLife] = None,
      /** What a login session stands on. None for a PAT's or an OAuth token's session, which its
        * own row backs, and for a token minted before the binding existed, which no longer holds
        * (`AccountStanding.holds`).
        */
      binding: Option[SessionBinding] = None
  )

  /** Differentiated outcome of a token lookup. The legacy `get`/`isAdmin`/etc. callers collapse
    * every non-Ok arm to "absent"; `AuthHandlers.whoami` and similar boundary handlers use this ADT
    * to return precise error codes (`no_session` / `invalid` / `expired` / `revoked`) so the client
    * can tell "I never logged in" apart from "my JWT timed out".
    */
  enum LookupResult:
    case Ok(session: Session)
    case NoSession
    case Invalid
    case Expired
    case Revoked

  /** The claim carrying the account kind (`admin` / `user`, the profile's `role`). Never `role`:
    * when `JWT_SECRET_KEY` equals the session secret (the Starflow pairing) the FlightSQL edge's
    * bearer provider verifies a session, and it reads `role` as a role the token claims, which the
    * handshake resolves against the tenant's roles and groups.
    */
  val KindClaim: String = "kind"

  /** Generate a random HS256-safe (32-byte) secret encoded as a base64 string. Used as the fallback
    * when no operator secret is configured -- the encoded form is still raw bytes for `MACSigner`
    * so JWTs signed with this secret can be verified by any process that holds the same string.
    */
  def randomSecret(): String =
    val bytes = new Array[Byte](32)
    new SecureRandom().nextBytes(bytes)
    Base64.getEncoder.encodeToString(bytes)

final class SessionTokenStore(
    secret: String = SessionTokenStore.randomSecret(),
    /** The session's absolute lifetime from its login (`QOD_SESSION_MAX_LIFETIME_SEC`). */
    val maxLifetime: FiniteDuration = SessionTokenStore.DefaultMaxLifetime,
    clock: () => Instant = () => Instant.now(),
    onRevoke: (String, Instant) => Unit = (_, _) => (),
    /** How long [[browserToken]]'s form lives without a renewal; None leaves it the session's
      * absolute deadline.
      */
    browserIdle: Option[FiniteDuration] = Some(SessionTokenStore.DefaultBrowserIdle)
):

  private val signer   = new MACSigner(secret)
  private val verifier = new MACVerifier(secret)

  // jti -> original exp. Entries are swept past their own exp on revoke
  // calls and on each lookup miss, so the map stays small.
  private val denylist = new ConcurrentHashMap[String, Instant]()

  /** Type alias for the verified-session payload returned by [[get]] / [[lookupResult]]. The actual
    * case class now lives on the companion (so the [[SessionTokenStore.LookupResult]] ADT can name
    * it without a path-dependent type).
    */
  type Session = SessionTokenStore.Session

  /** Mint a session carrying the profile, the scope and the account rows it stands on
    * (`AccountStanding.bind`), and answer its canonical token: `iat` and `auth_time` now, `exp` the
    * absolute deadline. Returns the compact serialization, ready to drop into `X-API-Key`; the
    * browser's cookie takes [[browserToken]] of it.
    */
  def mintWithScope(
      profile: AuthenticatedProfile,
      scope: SessionScope,
      binding: SessionTokenStore.SessionBinding
  ): String =
    val now = clock().truncatedTo(ChronoUnit.SECONDS)
    sign(
      SessionClaims(
        username = profile.username,
        jti = UUID.randomUUID().toString,
        authTime = now,
        tenant = profile.tenant,
        kind = profile.role,
        authMethod = profile.authMethod,
        superuser = scope.superuser,
        manageableTenants = scope.manageableTenants.toList.sorted,
        binding = Some(binding)
      ),
      issuedAt = now,
      expiresAt = deadlineOf(now)
    )

  /** The browser's form of a live session: the same claims and jti, issued now, expiring after
    * `browserIdle` and never past the session's absolute deadline. None when `token` is not a live
    * session (malformed, foreign, expired or revoked), so a lapsed form cannot be renewed.
    */
  def browserToken(token: String): Option[String] =
    lookupResult(token) match
      case SessionTokenStore.LookupResult.Ok(_) =>
        parse(token).flatMap((claims, _) => SessionClaims.of(claims)).map { c =>
          val now      = clock().truncatedTo(ChronoUnit.SECONDS)
          val deadline = deadlineOf(c.authTime)
          val idleEnd  = browserIdle.map(d => now.plusSeconds(d.toSeconds)).getOrElse(deadline)
          sign(
            c,
            issuedAt = now,
            expiresAt = if idleEnd.isBefore(deadline) then idleEnd else deadline
          )
        }
      case _ => None

  /** The canonical token of the session `token` belongs to, the one [[mintWithScope]] answered:
    * issued at the login, expiring at the absolute deadline. Signature only, so a revoked or
    * expired form maps too (logout names the session after revoking it). A token this store cannot
    * verify, or one minted before `auth_time` existed (always canonical then), is answered as it
    * is.
    */
  def canonical(token: String): String =
    parse(token)
      .filter((claims, _) => claims.getClaim(SessionTokenStore.AuthTimeClaim) != null)
      .flatMap((claims, _) => SessionClaims.of(claims))
      .map(c => sign(c, issuedAt = c.authTime, expiresAt = deadlineOf(c.authTime)))
      .getOrElse(token)

  /** The `exp` of a token this store can verify, live or not; None otherwise. */
  def expiresAt(token: String): Option[Instant] =
    parse(token).flatMap((claims, _) => Option(claims.getExpirationTime).map(_.toInstant))

  /** Whole seconds until [[expiresAt]], 0 once it passed. */
  def secondsLeft(token: String): Option[Long] =
    expiresAt(token).map(exp => math.max(0L, exp.getEpochSecond - clock().getEpochSecond))

  /** Resolve a token: verify the HMAC signature, check `exp`, check the denylist. The session as
    * the token states it: whether its account still stands is `CredentialScopes`' to say, which
    * every reader that admits a caller goes through. Collapses every failure reason to `None`;
    * callers that need to tell them apart (e.g. `AuthHandlers.whoami`) use [[lookupResult]]
    * instead.
    */
  def get(token: String): Option[Session] = lookup(token)

  /** Resolve a token with a structured failure reason. The categories distinguish:
    *   - [[SessionTokenStore.LookupResult.NoSession]] -- caller sent no token at all
    *   - [[SessionTokenStore.LookupResult.Invalid]] -- not a JWT, bad signature, missing jti, no
    *     account kind
    *   - [[SessionTokenStore.LookupResult.Expired]] -- jwt `exp` is in the past
    *   - [[SessionTokenStore.LookupResult.Revoked]] -- jti was explicitly revoked
    *
    * Order matters: we report `Invalid` before `Expired` so a bad-signature token from a different
    * deploy doesn't look like a routine session timeout (which would tell the user to re-login,
    * masking a config bug).
    */
  def lookupResult(token: String): SessionTokenStore.LookupResult =
    import SessionTokenStore.LookupResult
    if token == null || token.isEmpty then LookupResult.NoSession
    else
      parse(token) match
        case None                => LookupResult.Invalid
        case Some((claims, jti)) =>
          val now = clock()
          val exp = Option(claims.getExpirationTime).map(_.toInstant)
          if exp.exists(_.isBefore(now)) then
            sweepDenylist()
            LookupResult.Expired
          else if denylist.containsKey(jti) then LookupResult.Revoked
          else reconstruct(claims).fold(LookupResult.Invalid)(LookupResult.Ok(_))

  /** Mark a token revoked. Stores its `jti` in a small denylist that expires alongside the token's
    * natural `exp`. Manager restart wipes the denylist; that's the documented stateless trade-off.
    */
  def revoke(token: String): Unit =
    parse(token).foreach { case (claims, jti) =>
      // Until the session's absolute deadline, not this form's own `exp`: a browser form expires
      // long before the canonical token of the same jti does.
      val exp      = Option(claims.getExpirationTime).map(_.toInstant).getOrElse(clock())
      val deadline = SessionClaims.of(claims).map(c => deadlineOf(c.authTime)).getOrElse(exp)
      val until    = if deadline.isAfter(exp) then deadline else exp
      denylist.put(jti, until)
      sweepDenylist()
      onRevoke(jti, until)
    }

  /** Denylist a jti learned from a peer replica or the revocation table. Does NOT fire onRevoke:
    * that hook is for locally initiated revocations only, otherwise replicas would echo
    * notifications forever.
    */
  def addRevoked(jti: String, exp: Instant): Unit =
    denylist.put(jti, exp)
    sweepDenylist()

  /** qod_revocation channel receiver, wired into the HaCoordinator handler map by Main. A payload
    * that is not two fields goes to `unreadable`. An expiry that is not a number throws.
    */
  def onRevocationBroadcast(payload: String, unreadable: () => Unit): Unit =
    payload.split('|') match
      case Array(jti, epoch) => addRevoked(jti, Instant.ofEpochSecond(epoch.toLong))
      case _                 => unreadable()

  def seedRevoked(entries: Iterable[(String, Instant)]): Unit =
    entries.foreach { case (jti, exp) => denylist.put(jti, exp) }

  /** True when the token resolves to a session whose kind (the profile's `role`) is `admin`. The
    * login handler also mints non-admin sessions (tenant-scoped regular users, for the profile-only
    * view), so the role check is load-bearing: "the token resolves" is NOT the same as "the caller
    * is an admin".
    */
  def isAdmin(token: String): Boolean =
    lookup(token).exists(_.profile.role.equalsIgnoreCase("admin"))

  def isSuperuser(token: String): Boolean =
    lookup(token).exists(_.scope.superuser)

  def canManage(token: String, tenant: String): Boolean =
    lookup(token).exists(s => s.scope.superuser || s.scope.manageableTenants.contains(tenant))

  def scopeOf(token: String): Option[SessionScope] = lookup(token).map(_.scope)

  /** Test hook: current size of the revocation denylist. There's no "live session count" with JWT;
    * sessions are claims on signed tokens, not rows in a map.
    */
  def revokedJtiCount: Int = denylist.size

  // ---------- internals ----------

  private def lookup(token: String): Option[Session] =
    lookupResult(token) match
      case SessionTokenStore.LookupResult.Ok(session) => Some(session)
      case _                                          => None

  /** Parse + HMAC-verify + sanity-check `jti`. Returns None on any failure (malformed JWT, bad
    * signature, missing jti).
    */
  private def parse(token: String): Option[(JWTClaimsSet, String)] =
    try
      val jwt = SignedJWT.parse(token)
      if !jwt.verify(verifier) then None
      else
        val claims = jwt.getJWTClaimsSet
        val jti    = Option(claims.getJWTID).getOrElse("")
        if jti.isEmpty then None else Some((claims, jti))
    catch case _: Throwable => None

  /** The session the claims describe, or None when they name no account kind: a missing kind is
    * refused, never read as one, so no token stands for an admin by leaving the claim out.
    */
  private def reconstruct(claims: JWTClaimsSet): Option[Session] =
    Option(claims.getStringClaim(SessionTokenStore.KindClaim)).filter(_.nonEmpty).map { kind =>
      val profile = AuthenticatedProfile(
        username = Option(claims.getSubject).getOrElse(""),
        role = kind,
        // Groups + claims map were not round-tripped through the JWT -- the
        // management-plane session-checks don't read them.
        groups = Set.empty,
        claims = Map.empty,
        authMethod = Option(claims.getStringClaim("authMethod")).getOrElse("unknown"),
        tenant = Option(claims.getStringClaim("tenant"))
      )
      val scope = SessionScope(
        superuser = Option(claims.getBooleanClaim("superuser")).exists(_.booleanValue),
        manageableTenants = Option(claims.getStringListClaim("manageableTenants"))
          .map(_.asScala.toSet)
          .getOrElse(Set.empty)
      )
      val createdAt = SessionClaims.authTimeOf(claims).getOrElse(clock())
      SessionTokenStore.Session(profile, scope, createdAt, binding = bindingOf(claims))
    }

  /** The binding the claims carry, None unless both are there. */
  private def bindingOf(claims: JWTClaimsSet): Option[SessionTokenStore.SessionBinding] =
    for
      account  <- Option(claims.getStringClaim(SessionTokenStore.AccountClaim))
      standing <- Option(claims.getStringClaim(SessionTokenStore.StandingClaim))
    yield SessionTokenStore.SessionBinding(account, standing)

  /** The session's absolute deadline, from its login time. */
  private def deadlineOf(authTime: Instant): Instant = authTime.plusSeconds(maxLifetime.toSeconds)

  /** Everything a session's tokens carry but `iat` and `exp`, which differ between its forms. */
  private final case class SessionClaims(
      username: String,
      jti: String,
      authTime: Instant,
      tenant: Option[String],
      kind: String,
      authMethod: String,
      superuser: Boolean,
      manageableTenants: List[String],
      binding: Option[SessionTokenStore.SessionBinding]
  )

  private object SessionClaims:

    /** The login time: `auth_time`, else `iat` for a token minted before `auth_time` existed. */
    def authTimeOf(claims: JWTClaimsSet): Option[Instant] =
      scala.util
        .Try(Option(claims.getDateClaim(SessionTokenStore.AuthTimeClaim)))
        .toOption
        .flatten
        .orElse(Option(claims.getIssueTime))
        .map(_.toInstant)

    /** The claims of a session token, or None when one it needs is missing: a kind (see
      * [[reconstruct]]) and a login time.
      */
    def of(claims: JWTClaimsSet): Option[SessionClaims] =
      for
        jti      <- Option(claims.getJWTID).filter(_.nonEmpty)
        kind     <- Option(claims.getStringClaim(SessionTokenStore.KindClaim)).filter(_.nonEmpty)
        authTime <- authTimeOf(claims)
      yield SessionClaims(
        username = Option(claims.getSubject).getOrElse(""),
        jti = jti,
        authTime = authTime,
        tenant = Option(claims.getStringClaim("tenant")),
        kind = kind,
        authMethod = Option(claims.getStringClaim("authMethod")).getOrElse("unknown"),
        superuser = Option(claims.getBooleanClaim("superuser")).exists(_.booleanValue),
        manageableTenants = Option(claims.getStringListClaim("manageableTenants"))
          .map(_.asScala.toList)
          .getOrElse(Nil),
        binding = bindingOf(claims)
      )

  /** Sign one form of a session. One builder, claims always in this order, so that the canonical
    * form [[canonical]] rebuilds is byte for byte the token [[mintWithScope]] answered (HS256 is
    * deterministic).
    */
  private def sign(c: SessionClaims, issuedAt: Instant, expiresAt: Instant): String =
    val claims = new JWTClaimsSet.Builder()
      .subject(c.username)
      .issueTime(Date.from(issuedAt))
      .expirationTime(Date.from(expiresAt))
      .jwtID(c.jti)
      .claim("tenant", c.tenant.orNull)
      .claim(SessionTokenStore.KindClaim, c.kind)
      .claim("authMethod", c.authMethod)
      .claim("superuser", c.superuser)
      .claim("manageableTenants", c.manageableTenants.asJava)
      .claim(SessionTokenStore.AuthTimeClaim, Date.from(c.authTime))
      .claim(SessionTokenStore.AccountClaim, c.binding.map(_.account).orNull)
      .claim(SessionTokenStore.StandingClaim, c.binding.map(_.standing).orNull)
      .build()
    val signed = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims)
    signed.sign(signer)
    signed.serialize()

  private def sweepDenylist(): Unit =
    val now = clock()
    denylist.entrySet().removeIf(e => e.getValue.isBefore(now))
