package ai.starlake.quack.ondemand.state

import ai.starlake.quack.{LockoutConfig, SignInThrottleConfig}
import ai.starlake.quack.ondemand.{PgJdbcUrl, PgTls}
import ai.starlake.quack.ondemand.auth.LoginRealm
import at.favre.lib.crypto.bcrypt.BCrypt
import com.typesafe.scalalogging.LazyLogging
import com.zaxxer.hikari.{HikariConfig, HikariDataSource}

import java.sql.Connection

/** Where a database account stands with the sign-in throttle and the opt-in lockout. */
enum LockState:
  /** Its password may be checked. */
  case Open

  /** Refused by the sign-in throttle for `retryAfterSec` more seconds. */
  case Throttled(retryAfterSec: Long)

  /** Locked by the opt-in lockout until a password reset. */
  case Locked

/** Narrow read/write seam over the failure columns of `qodstate_user` (`failed_attempts`,
  * `locked_at`), so [[ai.starlake.quack.edge.auth.DatabaseAuthenticator]] can enforce the sign-in
  * throttle and the opt-in lockout without a dependency on the whole [[UserStore]] surface. Every
  * operation touches the row DIRECTLY by `(tenant, username)`, NOT through the
  * operator-customizable systemQuery/tenantQuery projection.
  */
trait LockoutStore:
  /** Whether failures are counted at all: the throttle or the opt-in lockout is on. */
  def counts: Boolean

  /** Where the row stands now, by the database's clock. */
  def lockState(tenant: Option[String], username: String): LockState

  /** Count one failed password check, atomically (one statement, so HA-safe), locking the row when
    * the count reaches a threshold.
    */
  def recordFailure(tenant: Option[String], username: String): Unit

  /** Clear the count after a correct password. Writes nothing when nothing was counted. */
  def resetFailures(tenant: Option[String], username: String): Unit

/** Manages the `qodstate_user` table -- the principal directory used by
  * [[ai.starlake.quack.edge.auth.DatabaseAuthenticator]] and as the FK target for the RBAC
  * user-group / user-role / pool-permission edges.
  *
  * Schema (owned by Liquibase changelogs `0003-user-table.yaml` + `0006-rbac.yaml`; the `role`
  * column was renamed to `kind` by `0045`):
  * {{{
  *   CREATE TABLE qodstate_user (
  *     id            TEXT PRIMARY KEY,                -- u-<8 hex>
  *     tenant        TEXT NULL,                       -- NULL = superuser
  *     username      TEXT NOT NULL,
  *     password_hash TEXT NOT NULL,
  *     kind          TEXT NOT NULL DEFAULT 'user',    -- account kind: admin | user
  *     created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  *     updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
  *   );
  *   -- partial unique indexes:
  *   --   admin   (tenant IS NULL):     UNIQUE (username)
  *   --   scoped  (tenant IS NOT NULL): UNIQUE (tenant, username)
  *   -- CHECK (tenant IS NULL OR length(tenant) > 0)
  * }}}
  *
  * A user is identified by `(tenant, username)`. `(NULL, name)` is a superuser; tenant-scoped
  * principals carry a non-empty tenant. Pool access is granted through [[PoolPermission]] rows, not
  * on the user row itself.
  *
  * DESIGN DECISION -- password operations are per-`(tenant, username)` row, never fan out.
  * `changePassword`, `upsertUser` (admin reset), and user creation each mutate exactly ONE row,
  * keyed by that row's id. The same username enrolled in several tenants (e.g. `alice@acme` and
  * `alice@globex`) is intentionally a set of INDEPENDENT database credentials with separate hashes;
  * rotating one leaves the others untouched. There is deliberately NO bulk "reset this username in
  * every tenant" helper -- do not add one. This applies ONLY to database-backed principals stored
  * here (the [[ai.starlake.quack.edge.auth.DatabaseAuthenticator]] path). It does not concern IdP /
  * OIDC identities (no password is stored here; the credential lives at the provider) or ROPC
  * logins (delegated to the IdP), where "change it once" is inherent to the external identity.
  */
final class UserStore(
    jdbcUrl: String,
    dbUser: String,
    dbPassword: String,
    poolSize: Int = 10,
    lockout: LockoutConfig = LockoutConfig(),
    throttle: SignInThrottleConfig = SignInThrottleConfig()
) extends LazyLogging,
      LockoutStore:

  // Force driver registration so the JDBC URL resolves before HikariCP
  // probes the connection.
  Class.forName("org.postgresql.Driver")

  /** The database name this store is connected to. PostgreSQL URLs are decoded with pgjdbc so query
    * parameters and encoded database names cannot become part of it; other JDBC backends keep their
    * existing final-path behavior. Validate before opening a pool so a rejected URL cannot leave
    * pooled connections behind.
    */
  val dbName: String = UserStore.databaseName(jdbcUrl)

  private val dataSource: HikariDataSource =
    val hc = new HikariConfig()
    hc.setJdbcUrl(jdbcUrl)
    hc.setUsername(dbUser)
    hc.setPassword(dbPassword)
    hc.setMaximumPoolSize(poolSize)
    hc.setMinimumIdle(math.min(2, poolSize))
    hc.setConnectionTimeout(5000)
    hc.setPoolName("qod-user-store")
    new HikariDataSource(ReadCommitted.pin(hc))

  private def withConn[A](f: Connection => A): A =
    val c = dataSource.getConnection
    try f(c)
    finally c.close()

  /** Release the pool's idle connections. Idempotent. Called from Main's shutdown hook. */
  def close(): Unit = if !dataSource.isClosed then dataSource.close()

  /** Upsert a user identified by `(tenant, username)`. `tenant = None` is a superuser. Returns the
    * persisted row (with id assigned if the row is new, or reused if it already existed).
    *
    * On a new row the id is freshly generated (`u-<8 hex>`); on an update the existing id is
    * preserved -- callers (RBAC membership edges, pool-permission grants) keep their FK targets
    * across password rotations.
    */
  def upsertUser(
      tenant: Option[String],
      username: String,
      plaintext: String,
      kind: String,
      mustChangePassword: Option[Boolean] = None,
      email: Option[Option[String]] = None,
      enabled: Option[Boolean] = None,
      insertOnly: Boolean = false
  ): UserStore.Upsert =
    require(
      tenant.forall(_.nonEmpty),
      "tenant must be either None (superuser) or a non-empty string"
    )
    withConn { c =>
      val hash = BCrypt.withDefaults().hashToString(12, plaintext.toCharArray)
      // Delegate to the shared upsert. enabled = None: a credential/kind
      // rotation through this path must never re-enable a disabled user, so
      // the enabled column is left untouched on update (DB default on insert).
      // email: outer None leaves the stored value untouched (same rule).
      val r = UserUpsert(
        c,
        tenant,
        username,
        hash,
        kind,
        enabled = enabled,
        mustChangePassword = mustChangePassword,
        email = email,
        insertOnly = insertOnly
      )
      UserStore.Upsert(id = r.id, inserted = r.inserted)
    }

  /** Self-service credential rotation: verify `currentPassword` against the stored bcrypt hash,
    * then swap in `newPassword` and clear `must_change_password` in the same statement. Unknown
    * user, wrong password, and disabled account all return the same
    * [[UserStore.ChangePasswordError.InvalidCredentials]] so the public change-password endpoint
    * cannot be used to probe which accounts exist. Password-policy checks (non-empty, differs from
    * current) live in the REST handler, not here.
    *
    * Every call pays exactly one bcrypt verify, whether or not the row exists: a missing row (or a
    * tenant-scope miss) verifies against [[UserStore.DummyHash]] instead of skipping the verify,
    * and a found row always verifies before its `enabled` flag is checked (mirroring
    * [[ai.starlake.quack.edge.auth.DatabaseAuthenticator]]'s ordering) so response latency cannot
    * be used to distinguish an unknown user from a disabled one from a live wrong-password attempt.
    */
  def changePassword(
      tenant: Option[String],
      username: String,
      currentPassword: String,
      newPassword: String
  ): Either[UserStore.ChangePasswordError, Unit] =
    // Refuse a locked or throttled row up front, with a distinct signal: a locked one is told to
    // reset, a throttled one when to try again, rather than getting the generic
    // invalid-credentials answer. Nothing is read when nothing counts.
    UserStore.refusalOf(lockState(tenant, username)).toLeft(()).flatMap { _ =>
      withConn { c =>
        val selectSql = tenant match
          case Some(_) =>
            "SELECT id, password_hash, enabled FROM qodstate_user WHERE tenant = ? AND username = ?"
          case None =>
            "SELECT id, password_hash, enabled FROM qodstate_user WHERE tenant IS NULL AND username = ?"
        val ps  = c.prepareStatement(selectSql)
        val row =
          try
            tenant match
              case Some(t) =>
                ps.setString(1, t)
                ps.setString(2, username)
              case None =>
                ps.setString(1, username)
            val rs = ps.executeQuery()
            try
              if rs.next() then Some((rs.getString(1), rs.getString(2), rs.getBoolean(3)))
              else None
            finally rs.close()
          finally ps.close()
        row match
          case Some((id, storedHash, enabled)) =>
            // Checked again right before bcrypt, on the connection already held: attempts that
            // all passed the first check while one another's failures were being recorded would
            // otherwise each get a guess.
            UserStore.refusalOf(lockStateOnConn(c, tenant, username)).toLeft(()).flatMap { _ =>
              val verified =
                BCrypt.verifyer().verify(currentPassword.toCharArray, storedHash).verified
              if verified && enabled then
                val newHash = BCrypt.withDefaults().hashToString(12, newPassword.toCharArray)
                // A successful change is a password write, so it also clears the failure count
                // and any lock (the suffix is empty when nothing counts).
                val lockClear =
                  if counts then ", failed_attempts = 0, locked_at = NULL" else ""
                val upd = c.prepareStatement(
                  s"""UPDATE qodstate_user
                   |SET password_hash = ?, must_change_password = false$lockClear, updated_at = NOW()
                   |WHERE id = ?""".stripMargin
                )
                try
                  upd.setString(1, newHash)
                  upd.setString(2, id)
                  upd.executeUpdate()
                  Right(())
                finally upd.close()
              else
                // A wrong current password on the change-password surface counts too. A
                // disabled-but-correct password is NOT a failure, so only the !verified case
                // counts. Reuse the ALREADY-HELD connection `c` -- opening a second pooled
                // connection here would let a concurrent brute-force pin two connections per
                // caller and starve the very endpoint the count defends.
                if !verified then recordFailureOnConn(c, tenant, username)
                Left(UserStore.ChangePasswordError.InvalidCredentials)
            }
          case None =>
            // Row missing (or tenant-scope miss): burn the same bcrypt verify against a fixed dummy
            // hash so this path costs the same as a wrong password on a live row -- see
            // UserStore.DummyHash.
            BCrypt.verifyer().verify(currentPassword.toCharArray, UserStore.DummyHash)
            Left(UserStore.ChangePasswordError.InvalidCredentials)
      }
    }

  /** Resolve a `(tenant, username)` row for the password-reset flow: its id, its email (may be
    * absent), and its current bcrypt hash. `None` when no such row exists. Callers must NOT surface
    * the presence/absence of the row -- the public `forgot-password` handler answers 200 either
    * way.
    */
  def findForReset(
      tenant: Option[String],
      username: String
  ): Option[(String, Option[String], String)] =
    withConn { c =>
      val selectSql = tenant match
        case Some(_) =>
          "SELECT id, email, password_hash FROM qodstate_user WHERE tenant = ? AND username = ?"
        case None =>
          "SELECT id, email, password_hash FROM qodstate_user WHERE tenant IS NULL AND username = ?"
      val ps = c.prepareStatement(selectSql)
      try
        tenant match
          case Some(t) =>
            ps.setString(1, t)
            ps.setString(2, username)
          case None =>
            ps.setString(1, username)
        val rs = ps.executeQuery()
        try
          if rs.next() then
            Some((rs.getString(1), Option(rs.getString(2)).filter(_.nonEmpty), rs.getString(3)))
          else None
        finally rs.close()
      finally ps.close()
    }

  /** The current bcrypt hash of the row with this surrogate id, or `None` if it no longer exists.
    * Used by the reset handler between resolving a token to a userId and fingerprint-verifying it.
    */
  def passwordHashById(id: String): Option[String] =
    withConn { c =>
      val ps = c.prepareStatement("SELECT password_hash FROM qodstate_user WHERE id = ?")
      try
        ps.setString(1, id)
        val rs = ps.executeQuery()
        try if rs.next() then Some(rs.getString(1)) else None
        finally rs.close()
      finally ps.close()
    }

  /** The surrogate id of the `(tenant, username)` row, or `None` if no such row exists. `tenant =
    * None` looks up the superuser row (`tenant IS NULL`). Used by callers (PAT minting, tests) that
    * need to resolve a login identity to the FK value stored on other tables.
    */
  def userIdOf(tenant: Option[String], username: String): Option[String] =
    withConn { c =>
      val ps = c.prepareStatement(
        "SELECT id FROM qodstate_user WHERE tenant IS NOT DISTINCT FROM ? AND username = ?"
      )
      try
        ps.setString(1, tenant.orNull)
        ps.setString(2, username)
        val rs = ps.executeQuery()
        try if rs.next() then Some(rs.getString(1)) else None
        finally rs.close()
      finally ps.close()
    }

  /** The row with this surrogate id, or `None` if it no longer exists. */
  def userById(id: String): Option[RbacUser] =
    withConn { c =>
      val ps = c.prepareStatement(
        "SELECT id, tenant, username, kind, enabled, must_change_password, email, created_at, updated_at " +
          "FROM qodstate_user WHERE id = ?"
      )
      try
        ps.setString(1, id)
        val rs = ps.executeQuery()
        try
          if rs.next() then
            Some(
              RbacUser(
                id = rs.getString("id"),
                tenant = Option(rs.getString("tenant")),
                username = rs.getString("username"),
                kind = rs.getString("kind"),
                enabled = rs.getBoolean("enabled"),
                mustChangePassword = rs.getBoolean("must_change_password"),
                email = Option(rs.getString("email")),
                createdAt = Option(rs.getTimestamp("created_at")).map(_.toInstant),
                updatedAt = Option(rs.getTimestamp("updated_at")).map(_.toInstant)
              )
            )
          else None
        finally rs.close()
      finally ps.close()
    }

  /** Set a new password on the row with this surrogate id (bcrypt-hashed). Keyed by id so the reset
    * handler never needs to re-resolve `(tenant, username)`. Any password write also clears the
    * lockout state (`failed_attempts = 0, locked_at = NULL`): a self-service reset via
    * forgot-password is precisely the way a locked-out user gets back in, so the reset unlocks. The
    * columns exist unconditionally (Liquibase `0030`), so clearing them is a harmless no-op when
    * lockout is disabled (they are already 0/NULL). Also clears `must_change_password`: a
    * self-service reset is a user-chosen credential, so a must-change user who recovers this way
    * must not be forced to immediately change the password they just picked (mirrors
    * `changePassword`).
    *
    * Conditional on `expectedHash`, the hash the caller verified the reset token against: the write
    * lands only while the row still holds it, in the same statement, so of several concurrent
    * redemptions of one token exactly one wins (the others see the hash it wrote). Returns whether
    * this call changed the password. Required, never defaulted: an unconditional write would make
    * every outstanding link redeemable until the first one commits.
    */
  def setPasswordById(id: String, expectedHash: String, newPlaintext: String): Boolean =
    withConn { c =>
      val hash = BCrypt.withDefaults().hashToString(12, newPlaintext.toCharArray)
      val ps   = c.prepareStatement(
        "UPDATE qodstate_user SET password_hash = ?, must_change_password = false, " +
          "failed_attempts = 0, locked_at = NULL, updated_at = NOW() " +
          "WHERE id = ? AND password_hash = ?"
      )
      try
        ps.setString(1, hash)
        ps.setString(2, id)
        ps.setString(3, expectedHash)
        ps.executeUpdate() == 1
      finally ps.close()
    }

  /** Break-glass reset of a SUPERUSER row (`tenant IS NULL`) by username, used only by the
    * `admin reset-password` jar subcommand. One statement: new bcrypt hash, lockout cleared,
    * `must_change_password` set to `mustChange`, and the account re-enabled only when `reenable` (a
    * disabled account stays disabled otherwise). Returns the row's id with its enabled flag before
    * and after, or None when no such superuser exists (a tenant user of the same name is never
    * matched). `reenable` is required, never defaulted: re-enabling a superuser also brings back
    * every personal access token it owns, so only a caller that named the account asks for it. With
    * it, this is the recovery for a disabled superuser too: the last-superuser floor in
    * `UserHandlers` can be raced to zero under HA, and no other credential reaches the manager.
    */
  def resetSuperuserPassword(
      username: String,
      plaintext: String,
      mustChange: Boolean,
      reenable: Boolean
  ): Option[UserStore.SuperuserReset] =
    withConn { c =>
      val hash = BCrypt.withDefaults().hashToString(12, plaintext.toCharArray)
      // The self-join's `prior` row is the version the statement read, so it carries the flag
      // as it was before this update.
      val ps = c.prepareStatement(
        "UPDATE qodstate_user u SET password_hash = ?, must_change_password = ?, " +
          "enabled = u.enabled OR ?, failed_attempts = 0, locked_at = NULL, updated_at = NOW() " +
          "FROM qodstate_user prior " +
          "WHERE prior.id = u.id AND u.tenant IS NULL AND u.username = ? " +
          "RETURNING u.id, prior.enabled, u.enabled"
      )
      try
        ps.setString(1, hash)
        ps.setBoolean(2, mustChange)
        ps.setBoolean(3, reenable)
        ps.setString(4, username)
        val rs = ps.executeQuery()
        try
          if rs.next() then
            Some(UserStore.SuperuserReset(rs.getString(1), rs.getBoolean(2), rs.getBoolean(3)))
          else None
        finally rs.close()
      finally ps.close()
    }

  // ------------------------------------------------------------------
  // LockoutStore -- the failure columns, read/written directly by (tenant, username).
  // ------------------------------------------------------------------

  private val failureSql = UserStore.FailureSql(lockout, throttle)

  override def counts: Boolean = lockout.enabled || throttle.on

  override def lockState(tenant: Option[String], username: String): LockState =
    withConn(c => lockStateOnConn(c, tenant, username))

  /** The opt-in lockout's lock alone: what [[lockState]] reads as [[LockState.Locked]]. */
  def isLocked(tenant: Option[String], username: String): Boolean =
    lockState(tenant, username) == LockState.Locked

  /** [[lockState]] on a connection the caller already holds, as `changePassword` does, so that path
    * never nests a second pooled acquisition.
    */
  private def lockStateOnConn(
      c: Connection,
      tenant: Option[String],
      username: String
  ): LockState =
    if !counts then LockState.Open
    else
      val ps = c.prepareStatement(failureSql.lockState(tenant))
      try
        bindTenantUser(ps, tenant, username)
        val rs = ps.executeQuery()
        try
          if !rs.next() then LockState.Open
          else if rs.getBoolean(1) then LockState.Locked
          else
            val left = rs.getLong(2)
            if !rs.wasNull() && left > 0 then LockState.Throttled(left) else LockState.Open
        finally rs.close()
      finally ps.close()

  override def recordFailure(tenant: Option[String], username: String): Unit =
    withConn(c => recordFailureOnConn(c, tenant, username))

  /** The failure count against a caller-supplied connection. `recordFailure` opens its own
    * `withConn` and delegates here; `changePassword`'s wrong-password branch calls this with the
    * connection it ALREADY holds, so that path never nests a second pooled acquisition (a
    * concurrent brute-force could otherwise pin two connections per caller and exhaust the pool).
    * One atomic statement, so HA-safe: no read then write.
    */
  private def recordFailureOnConn(
      c: Connection,
      tenant: Option[String],
      username: String
  ): Unit =
    if counts then
      val ps = c.prepareStatement(failureSql.recordFailure(tenant))
      try
        bindTenantUser(ps, tenant, username)
        ps.executeUpdate()
        ()
      finally ps.close()

  override def resetFailures(tenant: Option[String], username: String): Unit =
    if counts then
      withConn { c =>
        val ps = c.prepareStatement(failureSql.resetFailures(tenant))
        try
          bindTenantUser(ps, tenant, username)
          ps.executeUpdate()
          ()
        finally ps.close()
      }

  private def bindTenantUser(
      ps: java.sql.PreparedStatement,
      tenant: Option[String],
      username: String
  ): Unit =
    tenant match
      case Some(t) =>
        ps.setString(1, t)
        ps.setString(2, username)
      case None =>
        ps.setString(1, username)

  /** All management-plane grants for an IdP-verified identity, read in the realm the login was
    * verified in. Matches `username = identity` first; if that yields nothing AND `email` is given,
    * retries with `username = email` so operators can provision either form. The caller decides
    * whether to hand an email over (`AuthHandlers`: only an SSO token's email the IdP marks
    * verified, never a password login's). tenant=NULL rows are superuser grants.
    *
    * The realm bounds both lookups, the email fallback included:
    *   - `LoginRealm.System` matches the rows of every realm (superuser rows and every tenant's
    *     rows): the system login builds multi-tenant admin sessions from them.
    *   - `LoginRealm.Tenant(id)` matches only rows with `tenant = id`, never a superuser row and
    *     never another tenant's row. At most one row matches (`qodstate_user_scoped_unique` is
    *     `(tenant, username)`).
    *
    * The disabled check is per-row, not per-username: the same username may exist once per tenant
    * plus once as global superuser, and a multi-tenant admin must keep every enabled row's grant
    * even when another tenant's row for the same username is disabled. Three cases per lookup:
    *
    *   - rows exist, at least one enabled: return ONLY the enabled rows' grants (disabled rows
    *     dropped). The email fallback does NOT run: rows existed under this key.
    *   - rows exist, ALL disabled: deny outright (no grants) WITHOUT falling through to the email
    *     lookup. Otherwise an all-disabled username would look identical to a genuinely-missing one
    *     and an enabled email-keyed row for the same person would silently restore access.
    *   - no rows: fall back to the email lookup (same per-row logic there).
    *
    * Only rows of the realm count in these cases: in a tenant realm, a disabled row of another
    * tenant neither denies nor stops the fallback.
    *
    * Returns one `UserGrant` per enabled row, naming the email that matched it when the fallback
    * did. Order is unspecified.
    */
  def grantsForIdentity(
      realm: LoginRealm,
      identity: String,
      email: Option[String]
  ): List[UserGrant] =
    withConn { c =>
      lookupByUsername(c, realm, identity) match
        case Lookup.AllDisabled => Nil
        case Lookup.Found(gs)   => gs
        case Lookup.Missing     =>
          email
            .filter(e => e.nonEmpty && e != identity)
            .map(e =>
              lookupByUsername(c, realm, e) match
                case Lookup.AllDisabled => Nil
                case Lookup.Found(gs)   => gs.map(_.copy(matchedEmail = Some(e)))
                case Lookup.Missing     => Nil
            )
            .getOrElse(Nil)
    }

  /** Outcome of a single username lookup, distinguishing "no rows at all" from "rows exist but
    * every one is disabled" so callers can short-circuit the all-disabled case instead of treating
    * it the same as absent. `Found` carries only the enabled rows' grants.
    */
  private enum Lookup:
    case Missing
    case AllDisabled
    case Found(grants: List[UserGrant])

  private def lookupByUsername(c: Connection, realm: LoginRealm, username: String): Lookup =
    // No `AND enabled` filter here: rows must be fetched regardless of
    // their enabled state so an all-disabled username can be distinguished
    // from a genuinely-missing one (see grantsForIdentity's doc).
    val ps = realm match
      case LoginRealm.System =>
        val p = c.prepareStatement(
          "SELECT tenant, kind, enabled FROM qodstate_user WHERE username = ?"
        )
        p.setString(1, username)
        p
      case LoginRealm.Tenant(id) =>
        val p = c.prepareStatement(
          "SELECT tenant, kind, enabled FROM qodstate_user WHERE username = ? AND tenant = ?"
        )
        p.setString(1, username)
        p.setString(2, id)
        p
    try
      val rs        = ps.executeQuery()
      val buf       = scala.collection.mutable.ListBuffer.empty[UserGrant]
      var rowsFound = false
      try
        while rs.next() do
          rowsFound = true
          val t       = Option(rs.getString(1)).filter(_.nonEmpty)
          val r       = Option(rs.getString(2)).getOrElse("user")
          val enabled = rs.getBoolean(3)
          if enabled then buf += UserGrant(t, r)
      finally rs.close()
      if !rowsFound then Lookup.Missing
      else if buf.isEmpty then Lookup.AllDisabled
      else Lookup.Found(buf.toList)
    finally ps.close()

object UserStore:

  /** The statements behind [[LockoutStore]], built once from the two configs. They hold numbers and
    * flags of the configuration only, never input, so those are written into the text.
    *
    * With n = `failed_attempts`, T = `throttle.maxFailures`, C = `throttle.maxLockSec` and M =
    * `lockout.maxFailures`:
    *   - The opt-in lockout holds the rows with an email while it is on (`underLockout`): such a
    *     row is locked from n >= M until a password write, and its count never restarts.
    *   - The sign-in throttle holds every row: from n >= T, `locked_at` is the time of the last
    *     failure, and the row is refused until `locked_at + min(2^(n - T), C)` seconds
    *     (`throttleEnd`). Once C more seconds have passed with no failure, the next failure counts
    *     as the first again (`restarts`), unless the row is under the lockout.
    *   - Without the throttle, only rows under the lockout are written, as before it existed.
    *
    * Every comparison uses the database's clock, so HA replicas agree.
    */
  private[state] final case class FailureSql(
      lockout: LockoutConfig,
      throttle: SignInThrottleConfig
  ):
    private val threshold    = throttle.maxFailures
    private val cap          = throttle.maxLockSec
    private val underLockout = if lockout.enabled then "(email IS NOT NULL)" else "FALSE"
    // power() of a large exponent overflows double precision; 2^30 s is past any cap.
    private val throttleEnd =
      s"(locked_at + LEAST(power(2, LEAST(failed_attempts - $threshold, 30)), $cap) " +
        "* interval '1 second')"
    private val throttled =
      if throttle.on then s"(failed_attempts >= $threshold AND locked_at IS NOT NULL)" else "FALSE"
    private val restarts =
      if throttle.on then
        s"(NOT $underLockout AND $throttled AND NOW() > $throttleEnd + $cap * interval '1 second')"
      else "FALSE"
    private val newCount = s"(CASE WHEN $restarts THEN 1 ELSE failed_attempts + 1 END)"
    private val locks    = List(
      Option.when(throttle.on)(s"$newCount >= $threshold"),
      Option.when(lockout.enabled)(s"($underLockout AND $newCount >= ${lockout.maxFailures})")
    ).flatten match
      case Nil   => "FALSE"
      case conds => conds.mkString("(", " OR ", ")")
    private val counted = if throttle.on then "" else s" AND $underLockout"

    private def row(tenant: Option[String]): String = tenant match
      case Some(_) => "tenant = ? AND username = ?"
      case None    => "tenant IS NULL AND username = ?"

    /** Two columns: whether the lockout holds the row, and the seconds its throttle lock has left
      * (NULL or at most 0 when none).
      */
    def lockState(tenant: Option[String]): String =
      s"SELECT ($underLockout AND locked_at IS NOT NULL " +
        s"AND failed_attempts >= ${lockout.maxFailures}), " +
        s"CASE WHEN $throttled THEN CEIL(EXTRACT(EPOCH FROM ($throttleEnd - NOW())))::bigint END " +
        s"FROM qodstate_user WHERE ${row(tenant)}"

    def recordFailure(tenant: Option[String]): String =
      s"UPDATE qodstate_user SET failed_attempts = $newCount, " +
        s"locked_at = CASE WHEN $locks THEN NOW() WHEN $restarts THEN NULL ELSE locked_at END " +
        s"WHERE ${row(tenant)}$counted"

    /** Writes only a row that holds a count or a lock, so a correct password writes nothing. */
    def resetFailures(tenant: Option[String]): String =
      "UPDATE qodstate_user SET failed_attempts = 0, locked_at = NULL " +
        s"WHERE ${row(tenant)} AND (failed_attempts <> 0 OR locked_at IS NOT NULL)$counted"

  /** The outcome of [[UserStore.resetSuperuserPassword]]: the row id and its enabled flag before
    * and after the reset.
    */
  final case class SuperuserReset(id: String, wasEnabled: Boolean, enabled: Boolean)

  /** Outcome of an upsert: the persisted id and whether the row was freshly inserted (`true`) or an
    * existing row got its password + kind refreshed (`false`).
    */
  final case class Upsert(id: String, inserted: Boolean)

  /** Failure of [[UserStore.changePassword]].
    *
    *   - [[ai.starlake.quack.ondemand.state.UserStore.ChangePasswordError.InvalidCredentials InvalidCredentials]]:
    *     unknown user, wrong current password, and disabled account are deliberately
    *     indistinguishable to the caller (anti-enumeration).
    *   - [[ai.starlake.quack.ondemand.state.UserStore.ChangePasswordError.Locked Locked]]: the row
    *     is locked out (only reachable with lockout enabled). Surfaced distinctly so the handler
    *     can answer `account_locked` and point the user at the reset flow, mirroring the login
    *     path. A locked account already reveals its state on login, so this is not a new existence
    *     oracle.
    */
  enum ChangePasswordError:
    case InvalidCredentials
    case Locked
    case Throttled(retryAfterSec: Long)

  /** The refusal a row's lock state makes of a password change, if any. */
  private[state] def refusalOf(state: LockState): Option[ChangePasswordError] = state match
    case LockState.Open            => None
    case LockState.Locked          => Some(ChangePasswordError.Locked)
    case LockState.Throttled(left) => Some(ChangePasswordError.Throttled(left))

  // Burned on the row-miss path so a missing/disabled account costs the same bcrypt verify
  // as a wrong password on a live one -- response latency must not become an existence oracle.
  // private[quack]: DatabaseAuthenticator burns the SAME constant on its user-not-found arm;
  // a second definition would invite the two drifting to different cost factors.
  private[quack] val DummyHash = BCrypt.withDefaults().hashToString(12, "qod-dummy".toCharArray)

  /** Build a store from the global `defaultMetastore` map. Same shape as
    * `PostgresStateStore.fromDefaultMetastore` so the user table lives next to the state table by
    * default.
    */
  def fromDefaultMetastore(
      meta: Map[String, String],
      lockout: LockoutConfig = LockoutConfig(),
      throttle: SignInThrottleConfig = SignInThrottleConfig(),
      tls: PgTls = PgTls.fromEnv()
  ): UserStore =
    def required(k: String) =
      meta
        .get(k)
        .filter(_.nonEmpty)
        .getOrElse(
          sys.error(s"defaultMetastore.$k must be set for UserStore")
        )
    val host = required("pgHost")
    val port = required("pgPort")
    val user = required("pgUser")
    val pass = required("pgPassword")
    val db   = required("dbName")
    val url  = PgJdbcUrl.build(host, port, db, tls)
    new UserStore(url, user, pass, lockout = lockout, throttle = throttle)

  private[state] def databaseName(jdbcUrl: String): String =
    if jdbcUrl.startsWith("jdbc:postgresql:") then
      Option(org.postgresql.Driver.parseURL(jdbcUrl, new java.util.Properties()))
        .flatMap(p => Option(p.getProperty("PGDBNAME")))
        .getOrElse(throw new IllegalArgumentException("Invalid PostgreSQL JDBC URL for UserStore"))
    else
      // The DuckDB-backed in-process callers use the same store and keep their original behavior.
      jdbcUrl.substring(jdbcUrl.lastIndexOf('/') + 1)
