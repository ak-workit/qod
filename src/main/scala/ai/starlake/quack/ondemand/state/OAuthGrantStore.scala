package ai.starlake.quack.ondemand.state

import ai.starlake.quack.mcp.oauth.{IssuedTokens, OAuthTokens, Pkce}
import ai.starlake.quack.model.Names
import ai.starlake.quack.ondemand.{PgJdbcUrl, PgTls}
import com.zaxxer.hikari.{HikariConfig, HikariDataSource}

import java.sql.{Connection, ResultSet, Timestamp}
import java.time.Instant

/** The grants of OAuth on MCP (issue #496, changeset 0071): a grant is what a user approved for one
  * chat client on one MCP URL at one access level; its access tokens (an hour), its refresh tokens
  * (rotated on every use) and the codes that start it (60 s, single use) are stored as their
  * SHA-256.
  *
  * Every rule of a grant's life is decided here, in SQL, on the database's clock, so HA replicas
  * agree: a grant is live while it is not revoked, its owner is enabled and of the grant's tenant,
  * the tenant is neither disabled nor opted out (`qodstate_tenant.mcp_oauth_disabled`), it was used
  * within [[OAuthGrantStore.IdleDays]] days, and it is under its cap: its creation plus its owner's
  * PAT maximum (the user's, else the tenant's, capped by `QOD_PAT_MAX_TTL_SEC`; none when 0),
  * computed at every read through [[PatStore.maximumJoins]] as a PAT's effective expiry is, so a
  * lowered maximum stops grants at once and nothing has to be rewritten.
  *
  * A code is spent by any presentation; the next one revokes its grant and is the one reported as a
  * reuse. A refresh token is spent only by a refresh that issues tokens; one so spent presented
  * again revokes its grant (Q12). Issuing tokens locks the grant row, so it never overlaps a
  * revocation of the grant.
  */
final class OAuthGrantStore(
    jdbcUrl: String,
    dbUser: String,
    dbPassword: String,
    /** `QOD_PAT_MAX_TTL_SEC`: the ceiling of every owner's maximum, as for PATs. */
    maxTtlSec: Long,
    poolSize: Int = 5
) extends AutoCloseable:
  import OAuthGrantStore.*

  Class.forName("org.postgresql.Driver")

  private val dataSource: HikariDataSource =
    val hc = new HikariConfig()
    hc.setJdbcUrl(jdbcUrl)
    hc.setUsername(dbUser)
    hc.setPassword(dbPassword)
    hc.setMaximumPoolSize(poolSize)
    hc.setMinimumIdle(math.min(2, poolSize))
    hc.setConnectionTimeout(5000)
    hc.setPoolName("qod-oauth-store")
    new HikariDataSource(ReadCommitted.pin(hc))

  def close(): Unit = dataSource.close()

  private def withConn[A](f: Connection => A): A =
    val c = dataSource.getConnection
    try f(c)
    finally c.close()

  /** `f` in one transaction, committed when it returns and rolled back when it throws. */
  private def inTx[A](f: Connection => A): A =
    withConn { c =>
      c.setAutoCommit(false)
      try
        val a = f(c)
        c.commit()
        a
      catch
        case e: Throwable =>
          scala.util.Try(c.rollback())
          throw e
      finally c.setAutoCommit(true)
    }

  /** Every grant with its owner's name, its cap and whether it is live: the one expression every
    * read of a grant uses, so no rule can drift between them.
    */
  private val Grants: String =
    s"""SELECT g.*, u.username,
       |  g.created_at + m.max_sec * INTERVAL '1 second' AS cap_at,
       |  (g.revoked_at IS NULL AND u.enabled AND u.tenant = g.tenant
       |   AND NOT COALESCE(t.disabled, false) AND NOT COALESCE(t.mcp_oauth_disabled, false)
       |   AND COALESCE(g.last_used_at, g.created_at) > NOW() - INTERVAL '$IdleDays days'
       |   AND (m.max_sec IS NULL OR g.created_at + m.max_sec * INTERVAL '1 second' > NOW())
       |  ) AS live
       |FROM qodstate_oauth_grant g
       |JOIN qodstate_user u ON u.id = g.user_id
       |LEFT JOIN qodstate_tenant t ON t.id = u.tenant
       |${PatStore.maximumJoins(maxTtlSec, "t.pat_max_ttl_sec")}""".stripMargin

  /** A new grant, live from now, in a transaction holding its tenant's row while the tenant is open
    * ([[lockOpenTenant]]). Consent writes grants through [[approve]]; this one is for the specs and
    * for PR 4. Throws `IllegalStateException` for a tenant that is disabled, opted out or gone.
    */
  def createGrant(g: NewGrant): Grant =
    inTx { c =>
      if !lockOpenTenant(c, g.tenant) then
        throw new IllegalStateException(s"tenant ${g.tenant} does not accept OAuth grants")
      val id = insertGrant(c, g)
      readGrant(c, id).getOrElse(sys.error(s"grant $id vanished after its insert"))
    }

  /** The consent's approve (spec, "Consent"): the grant and its code in one transaction that holds
    * the tenant's row `FOR SHARE` while the tenant is enabled and not opted out. An opt-out
    * (`setTenantOptOut`) updates that row first, so either it waits for this transaction and its
    * revoke then reads the new grant, or this one waits for it and reads the tenant closed. The
    * owner must be an enabled user of the tenant.
    */
  def approve(g: NewGrant, codeChallenge: String): Approved =
    inTx { c =>
      if !lockOpenTenant(c, g.tenant) then Approved.TenantClosed
      else if !ownerOfTenant(c, g.userId, g.tenant) then Approved.UserGone
      else
        val id   = insertGrant(c, g)
        val code = insertCode(c, id, codeChallenge)
        Approved.Issued(
          readGrant(c, id).getOrElse(sys.error(s"grant $id vanished after its insert")),
          code
        )
    }

  def grant(id: String): Option[Grant] = withConn(readGrant(_, id))

  /** A code for grant `grantId`, good for [[CodeSeconds]] seconds: the raw value, shown once. Its
    * client, redirect URI and resource are the grant's own, so a code can never name another.
    */
  def issueCode(grantId: String, codeChallenge: String): String =
    withConn(c => insertCode(c, grantId, codeChallenge))

  /** Whether tenant `tenant` exists and has not opted out of MCP OAuth. */
  def tenantAcceptsOAuth(tenant: String): Boolean =
    withConn { c =>
      val ps = c.prepareStatement(
        "SELECT NOT COALESCE(mcp_oauth_disabled, false) FROM qodstate_tenant WHERE id = ?"
      )
      try
        ps.setString(1, tenant)
        val rs = ps.executeQuery()
        try rs.next() && rs.getBoolean(1)
        finally rs.close()
      finally ps.close()
    }

  /** Locks tenant `tenant`'s row `FOR SHARE` when it is enabled and not opted out; false (nothing
    * locked) otherwise. Under READ COMMITTED a row an opt-out is updating is waited for and read
    * again once it commits.
    */
  private def lockOpenTenant(c: Connection, tenant: String): Boolean =
    val ps = c.prepareStatement(
      """SELECT 1 FROM qodstate_tenant
        |WHERE id = ? AND NOT COALESCE(disabled, false) AND NOT COALESCE(mcp_oauth_disabled, false)
        |FOR SHARE""".stripMargin
    )
    try
      ps.setString(1, tenant)
      val rs = ps.executeQuery()
      try rs.next()
      finally rs.close()
    finally ps.close()

  private def ownerOfTenant(c: Connection, userId: String, tenant: String): Boolean =
    val ps =
      c.prepareStatement("SELECT 1 FROM qodstate_user WHERE id = ? AND tenant = ? AND enabled")
    try
      ps.setString(1, userId)
      ps.setString(2, tenant)
      val rs = ps.executeQuery()
      try rs.next()
      finally rs.close()
    finally ps.close()

  private def insertGrant(c: Connection, g: NewGrant): String =
    val id = Names.newSurrogateId(GrantIdPrefix)
    val ps = c.prepareStatement(
      """INSERT INTO qodstate_oauth_grant
        |  (id, user_id, tenant, client_id, client_host, client_name, redirect_uri, resource,
        |   verb_ceiling)
        |VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""".stripMargin
    )
    try
      ps.setString(1, id)
      ps.setString(2, g.userId)
      ps.setString(3, g.tenant)
      ps.setString(4, g.clientId)
      ps.setString(5, g.clientHost)
      ps.setString(6, g.clientName.orNull)
      ps.setString(7, g.redirectUri)
      ps.setString(8, g.resource)
      ps.setString(9, g.verbCeiling)
      ps.executeUpdate()
      id
    finally ps.close()

  private def insertCode(c: Connection, grantId: String, codeChallenge: String): String =
    val code = OAuthTokens.mint(OAuthTokens.CodePrefix)
    val ps   = c.prepareStatement(
      s"""INSERT INTO qodstate_oauth_code
         |  (code_hash, grant_id, code_challenge, redirect_uri, client_id, resource, expires_at)
         |SELECT ?, g.id, ?, g.redirect_uri, g.client_id, g.resource,
         |       NOW() + INTERVAL '$CodeSeconds seconds'
         |FROM qodstate_oauth_grant g WHERE g.id = ?""".stripMargin
    )
    try
      ps.setString(1, OAuthTokens.hash(code))
      ps.setString(2, codeChallenge)
      ps.setString(3, grantId)
      if ps.executeUpdate() != 1 then sys.error(s"grant $grantId has no row for its code")
      code
    finally ps.close()

  /** The token request of `grant_type=authorization_code`: the code is spent in one statement
    * whatever follows; then it must be fresh, its client ID must equal the request's, its redirect
    * URI and its resource the request's when the request sends them, its challenge the verifier's
    * S256, and its grant live. A code presented again revokes its grant (`reuse`).
    *
    * The redirect URI is optional as OAuth 2.1 (10.2) makes it: PKCE, mandatory here, is what
    * prevents a code injected into another client's flow, so a token request that sends none is
    * redeemed even when the authorization request sent one (RFC 6749 4.1.3 would require it), and
    * one that sends one is held to it, as an OAuth 2.0 client expects.
    */
  def redeemCode(r: CodeRedemption): Redeemed =
    if !r.code.startsWith(OAuthTokens.CodePrefix) then Redeemed.Refused
    else
      inTx { c =>
        val hash = OAuthTokens.hash(r.code)
        consumeCode(c, hash) match
          case Some(code) =>
            val matches =
              code.fresh && r.redirectUri.forall(_ == code.redirectUri) &&
                code.clientId == r.clientId && r.resource.forall(_ == code.resource) &&
                Pkce.matches(r.verifier, code.challenge)
            if !matches then Redeemed.Refused
            else
              lockLive(c, code.grantId).fold(Redeemed.Refused)(g =>
                Redeemed.Issued(issueTokens(c, g), g)
              )
          // A reuse is reported by the presentation that revoked the grant, and only by it: a later
          // one, or one after the grant was revoked another way, is refused, so a replay does not
          // end statements and write a row every time for 30 days.
          case None =>
            spentCodeGrant(c, hash).flatMap(revokeIn(c, _, Reason.Reuse)) match
              case Some((g, true)) => Redeemed.Reused(g)
              case _               => Redeemed.Refused
      }

  private def consumeCode(c: Connection, hash: String): Option[CodeRow] =
    val ps = c.prepareStatement(
      """UPDATE qodstate_oauth_code SET used_at = NOW()
        |WHERE code_hash = ? AND used_at IS NULL
        |RETURNING grant_id, code_challenge, redirect_uri, client_id, resource,
        |  expires_at > NOW() AS fresh""".stripMargin
    )
    try
      ps.setString(1, hash)
      val rs = ps.executeQuery()
      try
        Option.when(rs.next())(
          CodeRow(
            grantId = rs.getString("grant_id"),
            challenge = rs.getString("code_challenge"),
            redirectUri = rs.getString("redirect_uri"),
            clientId = rs.getString("client_id"),
            resource = rs.getString("resource"),
            fresh = rs.getBoolean("fresh")
          )
        )
      finally rs.close()
    finally ps.close()

  private def spentCodeGrant(c: Connection, hash: String): Option[String] =
    firstString(
      c,
      "SELECT grant_id FROM qodstate_oauth_code WHERE code_hash = ? AND used_at IS NOT NULL",
      hash
    )

  /** The token request of `grant_type=refresh_token`. A refresh token is spent only by a refresh
    * that issues tokens: one from its own client, on its own resource when the request names one,
    * fresh, with its grant live. A refusal of any kind spends nothing, so the same token presented
    * again is refused the same way, never read as a reuse, and works again once its grant does (an
    * owner or a tenant enabled again, within its cap and idle window). A token a successful refresh
    * spent, presented again by any client, revokes its grant (`reuse`, Q12).
    *
    * The token row is locked first ([[lockRefresh]]), then the grant ([[lockLive]]), and the token
    * is spent once both hold ([[spendRefresh]]), in one transaction: a concurrent refresh of the
    * same token waits on the token row, and once the first one's spend commits it reads the row
    * used and comes out a reuse; once the first one refused, it finds the token as it was.
    */
  def refresh(token: String, clientId: String, resource: Option[String]): Redeemed =
    if !token.startsWith(OAuthTokens.RefreshPrefix) then Redeemed.Refused
    else
      inTx { c =>
        val hash = OAuthTokens.hash(token)
        lockRefresh(c, hash, clientId, resource) match
          case Some((grantId, true)) =>
            lockLive(c, grantId).fold(Redeemed.Refused) { g =>
              spendRefresh(c, hash)
              Redeemed.Issued(issueTokens(c, g), g)
            }
          case Some((_, false)) => Redeemed.Refused
          case None             =>
            spentRefreshGrant(c, hash).flatMap(revokeIn(c, _, Reason.Reuse)) match
              case Some((g, true)) => Redeemed.Reused(g)
              case _               => Redeemed.Refused
      }

  /** Refresh token `hash` locked for this transaction when it is unused and its grant's client and,
    * when given, resource are the request's: its grant and whether it is still fresh. It locks the
    * token row only, so the grant is locked after it, in [[lockLive]], and it spends nothing:
    * [[spendRefresh]] does, on the path that issues. A refresh that waited on the row lock reads
    * the row again as the holder left it, so a token the holder spent is no longer found.
    */
  private def lockRefresh(
      c: Connection,
      hash: String,
      clientId: String,
      resource: Option[String]
  ): Option[(String, Boolean)] =
    val ps = c.prepareStatement(
      """SELECT tk.grant_id, tk.expires_at > NOW() AS fresh
        |FROM qodstate_oauth_token tk JOIN qodstate_oauth_grant g ON g.id = tk.grant_id
        |WHERE tk.token_hash = ? AND tk.kind = 'refresh' AND tk.used_at IS NULL
        |  AND g.client_id = ? AND (CAST(? AS TEXT) IS NULL OR g.resource = ?)
        |FOR UPDATE OF tk""".stripMargin
    )
    try
      ps.setString(1, hash)
      ps.setString(2, clientId)
      resource match
        case Some(r) =>
          ps.setString(3, r)
          ps.setString(4, r)
        case None =>
          ps.setNull(3, java.sql.Types.VARCHAR)
          ps.setNull(4, java.sql.Types.VARCHAR)
      val rs = ps.executeQuery()
      try Option.when(rs.next())((rs.getString("grant_id"), rs.getBoolean("fresh")))
      finally rs.close()
    finally ps.close()

  /** Spend refresh token `hash`, which [[lockRefresh]] locked unused in this transaction: the one
    * write of a token's use, made only on the path that issues tokens.
    */
  private def spendRefresh(c: Connection, hash: String): Unit =
    val ps = c.prepareStatement(
      "UPDATE qodstate_oauth_token SET used_at = NOW() " +
        "WHERE token_hash = ? AND kind = 'refresh' AND used_at IS NULL"
    )
    try
      ps.setString(1, hash)
      if ps.executeUpdate() != 1 then
        throw new IllegalStateException("a refresh token locked unused was not spent")
    finally ps.close()

  private def spentRefreshGrant(c: Connection, hash: String): Option[String] =
    firstString(
      c,
      "SELECT grant_id FROM qodstate_oauth_token " +
        "WHERE token_hash = ? AND kind = 'refresh' AND used_at IS NOT NULL",
      hash
    )

  /** An unexpired access token of a live grant, with its own expiry. */
  private val AccessHit: String =
    s"""SELECT gl.*, tk.expires_at AS access_expires_at
       |FROM qodstate_oauth_token tk JOIN ($Grants) gl ON gl.id = tk.grant_id
       |WHERE tk.token_hash = ? AND tk.kind = 'access' AND tk.expires_at > NOW() AND gl.live""".stripMargin

  /** On `/mcp`: the live grant behind access token `token` when it names `resource`, the absolute
    * MCP URL the request came to; the grant is stamped used in the same statement, so a request
    * refused for any of these reasons records no use. The UPDATE checks `revoked_at` again: the CTE
    * reads the statement's snapshot, and an UPDATE that waited on a revocation's row lock re-reads
    * only its own WHERE on the revoked row, as [[PatStore]]'s `verify` does.
    */
  def admitAccess(token: String, resource: String): Option[Access] =
    if !token.startsWith(OAuthTokens.AccessPrefix) then None
    else
      withConn { c =>
        val ps = c.prepareStatement(
          s"""WITH hit AS ($AccessHit AND gl.resource = ?)
             |UPDATE qodstate_oauth_grant g SET last_used_at = NOW() FROM hit
             |WHERE g.id = hit.id AND g.revoked_at IS NULL
             |RETURNING hit.*""".stripMargin
        )
        try
          ps.setString(1, OAuthTokens.hash(token))
          ps.setString(2, resource)
          val rs = ps.executeQuery()
          try if rs.next() then Some(accessOf(rs)) else None
          finally rs.close()
        finally ps.close()
      }

  /** For the handlers MCP calls in the process with a token McpRoutes admitted: [[admitAccess]]'s
    * read with no resource and no stamp.
    */
  def peekAccess(token: String): Option[Access] =
    if !token.startsWith(OAuthTokens.AccessPrefix) then None
    else
      withConn { c =>
        val ps = c.prepareStatement(AccessHit)
        try
          ps.setString(1, OAuthTokens.hash(token))
          val rs = ps.executeQuery()
          try if rs.next() then Some(accessOf(rs)) else None
          finally rs.close()
        finally ps.close()
      }

  private def accessOf(rs: ResultSet): Access =
    Access(grantOf(rs), rs.getTimestamp("access_expires_at").toInstant)

  /** RFC 7009 for `clientId`: a refresh token of that client revokes its grant (`client`), and so
    * every access token of it; an access token of that client is deleted alone; anything else
    * changes nothing.
    */
  def revoke(token: String, clientId: String): Revoked =
    if token.startsWith(OAuthTokens.RefreshPrefix) then
      inTx { c =>
        refreshGrantOf(c, OAuthTokens.hash(token), clientId).flatMap(
          revokeIn(c, _, Reason.Client)
        ) match
          case Some((g, true)) => Revoked.GrantRevoked(g)
          case _               => Revoked.Unchanged
      }
    else if token.startsWith(OAuthTokens.AccessPrefix) then
      withConn { c =>
        val ps = c.prepareStatement(
          """DELETE FROM qodstate_oauth_token tk USING qodstate_oauth_grant g
            |WHERE tk.token_hash = ? AND tk.kind = 'access' AND g.id = tk.grant_id
            |  AND g.client_id = ?
            |RETURNING tk.grant_id""".stripMargin
        )
        try
          ps.setString(1, OAuthTokens.hash(token))
          ps.setString(2, clientId)
          val rs = ps.executeQuery()
          try if rs.next() then Revoked.AccessRevoked(rs.getString(1)) else Revoked.Unchanged
          finally rs.close()
        finally ps.close()
      }
    else Revoked.Unchanged

  private def refreshGrantOf(c: Connection, hash: String, clientId: String): Option[String] =
    val ps = c.prepareStatement(
      """SELECT tk.grant_id FROM qodstate_oauth_token tk
        |JOIN qodstate_oauth_grant g ON g.id = tk.grant_id
        |WHERE tk.token_hash = ? AND tk.kind = 'refresh' AND g.client_id = ?""".stripMargin
    )
    try
      ps.setString(1, hash)
      ps.setString(2, clientId)
      val rs = ps.executeQuery()
      try if rs.next() then Some(rs.getString(1)) else None
      finally rs.close()
    finally ps.close()

  /** The tenant's opt-out set to `disabled`, and, when it is on, every grant of the tenant not
    * revoked yet revoked (`opt_out`), in one transaction: the grants it revoked, or None when no
    * tenant has the id `tenantId`. It blocks on JDBC, so call it inside `IO.blocking`. It writes no
    * audit row and ends no statement: [[ai.starlake.quack.mcp.oauth.McpOAuthRevocations]] does both
    * for the grants it returns.
    */
  def setTenantOptOut(tenantId: String, disabled: Boolean): Option[List[Grant]] =
    inTx(c => optOutIn(c, tenantId, disabled).map(readGrants(c, _)))

  /** The grants a list of user `userId`'s shows (spec, "Managing grants"): every grant not revoked,
    * live or lapsed, and those revoked within [[RevokedKeptDays]] days; newest first.
    */
  def grantsOf(userId: String): List[Grant] =
    withConn { c =>
      val ps = c.prepareStatement(
        s"""SELECT * FROM ($Grants) gl
           |WHERE gl.user_id = ?
           |  AND (gl.revoked_at IS NULL
           |       OR gl.revoked_at > NOW() - INTERVAL '$RevokedKeptDays days')
           |ORDER BY gl.created_at DESC, gl.id""".stripMargin
      )
      try
        ps.setString(1, userId)
        val rs = ps.executeQuery()
        try Iterator.continually(rs).takeWhile(_.next()).map(grantOf).toList
        finally rs.close()
      finally ps.close()
    }

  /** Revoke grant `grantId` as `reason` ([[Reason.User]] or [[Reason.Admin]]) when it exists, is
    * not revoked yet and, with `owner`, is that user's: the grant as revoked, else None. The caller
    * ends its statements and audits it (`McpOAuthRevocations.revokedByCaller`).
    */
  def revokeGrant(grantId: String, owner: Option[String], reason: String): Option[Grant] =
    require(
      reason == Reason.User || reason == Reason.Admin,
      "a grant revoked by id is revoked by its user or an admin"
    )
    if !isGrantId(grantId) then None
    else
      inTx { c =>
        val owned = readGrant(c, grantId).exists(g => owner.forall(_ == g.userId))
        if !owned then None
        else revokeIn(c, grantId, reason).collect { case (g, true) => g }
      }

  /** Grants `ids`, in one read: those a manifest import revoked, to end and audit them. */
  def grantsByIds(ids: List[String]): List[Grant] =
    if ids.isEmpty then Nil else withConn(readGrants(_, ids))

  /** The client host of each grant of `ids` that still exists, for statement history (Q19): a grant
    * the sweep or a user delete removed is absent.
    */
  def clientHosts(ids: Set[String]): Map[String, String] =
    if ids.isEmpty then Map.empty
    else
      withConn { c =>
        val ps = c.prepareStatement(
          "SELECT id, client_host FROM qodstate_oauth_grant WHERE id = ANY(?)"
        )
        try
          ps.setArray(1, c.createArrayOf("text", ids.toArray[AnyRef]))
          val rs = ps.executeQuery()
          try
            Iterator
              .continually(rs)
              .takeWhile(_.next())
              .map(r => r.getString(1) -> r.getString(2))
              .toMap
          finally rs.close()
        finally ps.close()
      }

  /** Grants `ids` in one statement (`ANY(?)`), for the opt-out and the sweep, which revoke many. */
  private def readGrants(c: Connection, ids: List[String]): List[Grant] =
    if ids.isEmpty then Nil
    else
      val ps = c.prepareStatement(s"SELECT * FROM ($Grants) gl WHERE gl.id = ANY(?) ORDER BY gl.id")
      try
        ps.setArray(1, c.createArrayOf("text", ids.toArray[AnyRef]))
        val rs = ps.executeQuery()
        try Iterator.continually(rs).takeWhile(_.next()).map(grantOf).toList
        finally rs.close()
      finally ps.close()

  /** One pass of the sweep: expired codes and access tokens deleted, used refresh tokens past
    * [[IdleDays]] days and expired unused ones deleted, and live-looking grants past their cap
    * (`cap`) or unused for [[IdleDays]] days (`idle`) marked revoked, a grant past both reading
    * `cap`. A used code stays until it expires, so its second presentation still revokes its grant.
    * Grants revoked more than [[RevokedKeptDays]] days ago are deleted, their tokens and codes with
    * them; a code or refresh token of such a grant is then refused without a reuse. The grants it
    * revoked, and how many rows it deleted ([[Swept]]).
    */
  def sweep(): Swept =
    inTx { c =>
      val deleted =
        update(c, "DELETE FROM qodstate_oauth_code WHERE expires_at <= NOW()") +
          update(
            c,
            "DELETE FROM qodstate_oauth_token WHERE kind = 'access' AND expires_at <= NOW()"
          ) +
          update(
            c,
            s"""DELETE FROM qodstate_oauth_token WHERE kind = 'refresh'
               |  AND ((used_at IS NOT NULL AND used_at <= NOW() - INTERVAL '$IdleDays days')
               |    OR (used_at IS NULL AND expires_at <= NOW()))""".stripMargin
          )
      // A use stamps `last_used_at` and never moves a cap, so only the idle pass re-checks its
      // condition on the row it locked.
      val capped = revokeWhere(c, Reason.Cap, "gl.cap_at <= NOW()", recheck = None)
      val idle   = revokeWhere(c, Reason.Idle, idleOf("gl"), recheck = Some(idleOf("g")))
      val purged = update(
        c,
        s"DELETE FROM qodstate_oauth_grant WHERE revoked_at <= NOW() - INTERVAL '$RevokedKeptDays days'"
      )
      Swept(readGrants(c, capped ++ idle), deleted + purged)
    }

  /** Grant `alias` unused for [[IdleDays]] days, measured from its creation when never used. */
  private def idleOf(alias: String): String =
    s"COALESCE($alias.last_used_at, $alias.created_at) <= NOW() - INTERVAL '$IdleDays days'"

  /** Revoke as `reason` every grant not revoked yet that meets `condition` (over [[Grants]], alias
    * `gl`). `due` reads the statement's snapshot, and an UPDATE that waited on a row lock re-checks
    * only its own WHERE on the row it then locked, so `recheck`, over the grant row `g`, is what
    * keeps a grant changed meanwhile (a use stamping it) from being revoked on the stale reading.
    */
  private def revokeWhere(
      c: Connection,
      reason: String,
      condition: String,
      recheck: Option[String]
  ): List[String] =
    val again = recheck.fold("")(r => s" AND $r")
    val ps    = c.prepareStatement(
      s"""UPDATE qodstate_oauth_grant g SET revoked_at = NOW(), revoked_reason = ?
         |FROM (SELECT gl.id FROM ($Grants) gl WHERE gl.revoked_at IS NULL AND $condition) due
         |WHERE g.id = due.id AND g.revoked_at IS NULL$again
         |RETURNING g.id""".stripMargin
    )
    try
      ps.setString(1, reason)
      idsOf(ps)
    finally ps.close()

  private def idsOf(ps: java.sql.PreparedStatement): List[String] =
    val rs = ps.executeQuery()
    try Iterator.continually(rs).takeWhile(_.next()).map(_.getString(1)).toList
    finally rs.close()

  private def update(c: Connection, sql: String): Int =
    val st = c.createStatement()
    try st.executeUpdate(sql)
    finally st.close()

  /** Grant `grantId` locked for this transaction, when it is live. */
  private def lockLive(c: Connection, grantId: String): Option[Grant] =
    val lock = c.prepareStatement("SELECT id FROM qodstate_oauth_grant WHERE id = ? FOR UPDATE")
    try
      lock.setString(1, grantId)
      lock.executeQuery().close()
    finally lock.close()
    readGrant(c, grantId).filter(_.live)

  /** A new access and refresh token for live grant `g`, each expiring no later than its cap, and
    * the grant stamped used.
    */
  private def issueTokens(c: Connection, g: Grant): IssuedTokens =
    val access  = OAuthTokens.mint(OAuthTokens.AccessPrefix)
    val refresh = OAuthTokens.mint(OAuthTokens.RefreshPrefix)
    val ps      = c.prepareStatement(
      s"""INSERT INTO qodstate_oauth_token (token_hash, grant_id, kind, expires_at) VALUES
         |  (?, ?, 'access',
         |   LEAST(NOW() + INTERVAL '$AccessSeconds seconds', CAST(? AS TIMESTAMPTZ))),
         |  (?, ?, 'refresh', LEAST(NOW() + INTERVAL '$IdleDays days', CAST(? AS TIMESTAMPTZ)))
         |RETURNING kind,
         |  GREATEST(1, CAST(EXTRACT(EPOCH FROM expires_at - NOW()) AS BIGINT)) AS left_sec""".stripMargin
    )
    val expiresIn =
      try
        ps.setString(1, OAuthTokens.hash(access))
        ps.setString(2, g.id)
        setInstant(ps, 3, g.capAt)
        ps.setString(4, OAuthTokens.hash(refresh))
        ps.setString(5, g.id)
        setInstant(ps, 6, g.capAt)
        val rs = ps.executeQuery()
        try
          Iterator
            .continually(rs)
            .takeWhile(_.next())
            .map(r => (r.getString("kind"), r.getLong("left_sec")))
            .toList
            .collectFirst { case ("access", left) => left }
            .getOrElse(
              throw new IllegalStateException(
                s"the token insert for grant ${g.id} returned no access token row"
              )
            )
        finally rs.close()
      finally ps.close()
    stampUsed(c, g.id)
    IssuedTokens(access, refresh, expiresIn)

  private def stampUsed(c: Connection, grantId: String): Unit =
    val ps = c.prepareStatement("UPDATE qodstate_oauth_grant SET last_used_at = NOW() WHERE id = ?")
    try
      ps.setString(1, grantId)
      ps.executeUpdate()
      ()
    finally ps.close()

  /** Revoke grant `grantId` as `reason` unless it is revoked already: the grant as it then stands
    * and whether this call revoked it; None when there is no such grant.
    */
  private def revokeIn(c: Connection, grantId: String, reason: String): Option[(Grant, Boolean)] =
    val ps = c.prepareStatement(
      "UPDATE qodstate_oauth_grant SET revoked_at = NOW(), revoked_reason = ? " +
        "WHERE id = ? AND revoked_at IS NULL"
    )
    val changed =
      try
        ps.setString(1, reason)
        ps.setString(2, grantId)
        ps.executeUpdate() > 0
      finally ps.close()
    readGrant(c, grantId).map(g => (g, changed))

  private def readGrant(c: Connection, id: String): Option[Grant] =
    val ps = c.prepareStatement(s"SELECT * FROM ($Grants) gl WHERE gl.id = ?")
    try
      ps.setString(1, id)
      val rs = ps.executeQuery()
      try if rs.next() then Some(grantOf(rs)) else None
      finally rs.close()
    finally ps.close()

  private def firstString(c: Connection, sql: String, arg: String): Option[String] =
    val ps = c.prepareStatement(sql)
    try
      ps.setString(1, arg)
      val rs = ps.executeQuery()
      try if rs.next() then Some(rs.getString(1)) else None
      finally rs.close()
    finally ps.close()

  private def setInstant(ps: java.sql.PreparedStatement, i: Int, at: Option[Instant]): Unit =
    at match
      case Some(t) => ps.setTimestamp(i, Timestamp.from(t))
      case None    => ps.setNull(i, java.sql.Types.TIMESTAMP_WITH_TIMEZONE)

object OAuthGrantStore:

  /** An access token's life (Q11). */
  val AccessSeconds: Long = 3600L

  /** A refresh token's lapse and a grant's idle lapse (Q11). */
  val IdleDays: Int = 30

  /** A code's life. */
  val CodeSeconds: Int = 60

  /** `oag-<32 hex>`: the width of a PAT id, so the kill broadcast's batches hold as many. */
  val GrantIdPrefix: String = "oag"

  /** Days a revoked grant stays listed (and readable) before the sweep deletes it, its tokens and
    * codes with it (PR 4; the PR 2 final review's M2).
    */
  val RevokedKeptDays: Int = 30

  private val GrantIdShape = "^oag-[0-9a-f]{32}$".r

  /** Whether `id` has a grant id's shape: anything else is answered as no grant, and never written
    * to an audit row as a target (a pasted token would be one).
    */
  def isGrantId(id: String): Boolean = GrantIdShape.matches(id)

  /** The tenant's opt-out written on `c` and, when it turns on, every grant of the tenant not
    * revoked yet revoked as [[Reason.OptOut]]: the ids revoked, or None when no tenant has the id.
    * The tenant row is updated first, which orders it against [[OAuthGrantStore.approve]]'s
    * `FOR SHARE`. The one SQL of the opt-out: the REST route runs it in the grant store's
    * transaction ([[OAuthGrantStore.setTenantOptOut]]), a manifest import in the import's
    * (`PostgresControlPlaneStore.updateTenantMcpOAuthDisabled`).
    */
  private[state] def optOutIn(
      c: Connection,
      tenantId: String,
      disabled: Boolean
  ): Option[List[String]] =
    val ps    = c.prepareStatement("UPDATE qodstate_tenant SET mcp_oauth_disabled = ? WHERE id = ?")
    val found =
      try
        ps.setBoolean(1, disabled)
        ps.setString(2, tenantId)
        ps.executeUpdate() > 0
      finally ps.close()
    Option.when(found) {
      if !disabled then Nil
      else
        val rv = c.prepareStatement(
          "UPDATE qodstate_oauth_grant SET revoked_at = NOW(), revoked_reason = ? " +
            "WHERE tenant = ? AND revoked_at IS NULL RETURNING id"
        )
        try
          rv.setString(1, Reason.OptOut)
          rv.setString(2, tenantId)
          val rs = rv.executeQuery()
          try Iterator.continually(rs).takeWhile(_.next()).map(_.getString(1)).toList
          finally rs.close()
        finally rv.close()
    }

  /** The values of `qodstate_oauth_grant.revoked_reason` (changeset 0071's check). */
  object Reason:
    val Client = "client"
    val User   = "user"
    val Admin  = "admin"
    val OptOut = "opt_out"
    val Cap    = "cap"
    val Idle   = "idle"
    val Reuse  = "reuse"

  final case class NewGrant(
      userId: String,
      tenant: String,
      clientId: String,
      clientHost: String,
      clientName: Option[String],
      redirectUri: String,
      resource: String,
      verbCeiling: String
  ):
    require(verbCeiling == "RO" || verbCeiling == "RW", "a grant's access level is RO or RW")

  final case class Grant(
      id: String,
      userId: String,
      username: String,
      tenant: String,
      clientId: String,
      clientHost: String,
      clientName: Option[String],
      redirectUri: String,
      resource: String,
      verbCeiling: String,
      createdAt: Instant,
      lastUsedAt: Option[Instant],
      capAt: Option[Instant],
      revokedAt: Option[Instant],
      revokedReason: Option[String],
      live: Boolean
  )

  /** A token request's code and PKCE verifier with what they must match; `redirectUri` and
    * `resource` only when the request sends them. Its `toString` names neither the code nor the
    * verifier, so no log line or error message can carry one.
    */
  final case class CodeRedemption(
      code: String,
      verifier: String,
      redirectUri: Option[String],
      clientId: String,
      resource: Option[String]
  ):
    override def toString: String =
      s"CodeRedemption(<redacted>, <redacted>, $redirectUri, $clientId, $resource)"

  /** A token request's outcome: tokens; a refusal (one answer for every cause); or a reuse, whose
    * grant is revoked now and whose statements the caller ends.
    */
  enum Redeemed:
    case Issued(tokens: IssuedTokens, grant: Grant)
    case Refused
    case Reused(grant: Grant)

  /** The answer to [[OAuthGrantStore.approve]]. */
  sealed trait Approved

  object Approved:
    /** The grant and its raw code, shown once. */
    final case class Issued(grant: Grant, code: String) extends Approved:
      override def toString: String = s"Issued(${grant.id}, <redacted>)"

    /** The tenant is disabled, opted out or gone: nothing was written. */
    case object TenantClosed extends Approved

    /** The owner is no enabled user of the tenant: nothing was written. */
    case object UserGone extends Approved

  /** An admitted access token: its grant and its own expiry. */
  final case class Access(grant: Grant, accessExpiresAt: Instant)

  /** What a revocation request changed (RFC 7009 answers 200 whatever it is). */
  enum Revoked:
    case GrantRevoked(grant: Grant)
    case AccessRevoked(grantId: String)
    case Unchanged

  /** One sweep pass: the grants it revoked, and `deletedRows`, the rows its own DELETEs removed:
    * spent codes and tokens, plus one per grant revoked more than [[RevokedKeptDays]] days ago. The
    * tokens and codes deleted with such a grant (the foreign keys cascade) are not counted.
    */
  final case class Swept(revoked: List[Grant], deletedRows: Int)

  private final case class CodeRow(
      grantId: String,
      challenge: String,
      redirectUri: String,
      clientId: String,
      resource: String,
      fresh: Boolean
  )

  private def instant(rs: ResultSet, col: String): Option[Instant] =
    Option(rs.getTimestamp(col)).map(_.toInstant)

  private[state] def grantOf(rs: ResultSet): Grant =
    Grant(
      id = rs.getString("id"),
      userId = rs.getString("user_id"),
      username = rs.getString("username"),
      tenant = rs.getString("tenant"),
      clientId = rs.getString("client_id"),
      clientHost = rs.getString("client_host"),
      clientName = Option(rs.getString("client_name")),
      redirectUri = rs.getString("redirect_uri"),
      resource = rs.getString("resource"),
      verbCeiling = rs.getString("verb_ceiling"),
      createdAt = rs.getTimestamp("created_at").toInstant,
      lastUsedAt = instant(rs, "last_used_at"),
      capAt = instant(rs, "cap_at"),
      revokedAt = instant(rs, "revoked_at"),
      revokedReason = Option(rs.getString("revoked_reason")),
      live = rs.getBoolean("live")
    )

  /** Built from the default metastore, as [[PatStore.fromDefaultMetastore]] is. */
  def fromDefaultMetastore(
      meta: Map[String, String],
      maxTtlSec: Long,
      tls: PgTls = PgTls.fromEnv()
  ): OAuthGrantStore =
    def required(k: String) =
      meta
        .get(k)
        .filter(_.nonEmpty)
        .getOrElse(sys.error(s"defaultMetastore.$k must be set for OAuthGrantStore"))
    val url = PgJdbcUrl.build(required("pgHost"), required("pgPort"), required("dbName"), tls)
    new OAuthGrantStore(url, required("pgUser"), required("pgPassword"), maxTtlSec)
