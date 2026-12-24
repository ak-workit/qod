package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.api.SessionTokenStore.SessionBinding
import ai.starlake.quack.ondemand.state.{AccountRow, UserKind}
import com.github.benmanes.caffeine.cache.{Cache, Caffeine, Ticker}

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.atomic.AtomicLong

/** Whether the account rows a console session was opened with are still what they were
  * (GHSA-4wr4-7rgg-v3fj). A session token names its account and carries a digest of its rows: their
  * ids, tenants, kinds and password hashes. The session is good while the rows give that same
  * digest, so it ends when one of them is locked, deleted (and created again), changes kind or
  * changes password, whoever wrote it: REST, the SQL dialect, SCIM, a manifest import, `qod admin
  * reset-password`, an `UPDATE` by hand. A locked row gives no digest, so one unlocked again within
  * the session's life makes the session good again. Roles, groups, grants, the email and the failed
  * sign-in counters are not read.
  *
  * A digest is served from memory for [[AccountStanding.CacheTtl]], under the policy generation it
  * was read in, which every RBAC or user write on this replica moves, and a peer's when its
  * notification arrives; [[invalidateAll]] drops them for the writes that move no generation. One
  * that does not match is read again before the session is refused, so a session opened right after
  * a password change is never refused for a digest read before it.
  *
  * A read that fails is thrown: the caller answers that it cannot tell, never that the session has
  * ended nor that it is good.
  */
final class AccountStanding(
    /** The row of `(tenant, user name)`; a tenant of None is the tenant-less row. */
    rowOf: (Option[String], String) => Option[AccountRow],
    /** The policy generation (`PolicyVersionCache.generation`). */
    generation: () => Long,
    ticker: Ticker = Ticker.systemTicker()
):
  import AccountStanding.*

  private final case class Key(account: String, tenants: Set[Option[String]])
  private final case class Cached(generation: Long, epoch: Long, digest: Option[String])

  private val epoch = new AtomicLong(0L)

  private val cache: Cache[Key, Cached] =
    Caffeine
      .newBuilder()
      .ticker(ticker)
      .expireAfterWrite(CacheTtl)
      .maximumSize(CacheMaxEntries)
      .build[Key, Cached]()

  /** Drops every digest in memory, one being read included. For a password written past the
    * supervisor (the user's own change or reset), which moves no policy generation.
    */
  def invalidateAll(): Unit =
    epoch.incrementAndGet()
    cache.invalidateAll()

  /** The account's rows in `tenants` as they are now, for a password login to read before it checks
    * the password: [[bind]] then gives the session that digest, so a password written in between
    * ends the session at its first request.
    */
  def readNow(account: String, tenants: Set[Option[String]]): Reading =
    Reading(account, tenants, rows(account, tenants).map(digest))

  /** The binding of the session a login opens: the digest of the rows its rights come from.
    * `before` is what [[readNow]] read at the start of the login, used when it covers those very
    * rows: a row that changed since gives a session that has already ended. Without it the rows are
    * read now, and one that no longer gives the rights the login read a moment ago binds nothing.
    * None, too, when a row is missing or locked: no session may be opened.
    */
  def bind(
      account: String,
      profile: AuthenticatedProfile,
      scope: SessionScope,
      before: Option[Reading]
  ): Option[SessionBinding] =
    val tenants = rowsOf(profile, scope)
    before.filter(r => r.account == account && r.tenants == tenants) match
      case Some(r) => r.digest.map(SessionBinding(account, _))
      case None    =>
        rows(account, tenants)
          .filter(_.forall((_, row) => gives(profile, scope, row)))
          .map(rs => SessionBinding(account, digest(rs)))

  /** Whether the rows `s` was opened with are unchanged. A session with no binding (a token minted
    * before the binding existed) never holds.
    */
  def holds(s: SessionTokenStore.Session): Boolean =
    s.binding.exists { b =>
      val key = Key(b.account, rowsOf(s.profile, s.scope))
      inMemory(key).contains(b.standing) || load(key).contains(b.standing)
    }

  private def inMemory(key: Key): Option[String] =
    Option(cache.getIfPresent(key))
      .filter(c => c.generation == generation() && c.epoch == epoch.get())
      .flatMap(_.digest)

  private def load(key: Key): Option[String] =
    // Both read before the rows: a write that lands while they are read leaves an entry that is
    // never served.
    val readGeneration = generation()
    val readEpoch      = epoch.get()
    val read           = rows(key.account, key.tenants).map(digest)
    cache.put(key, Cached(readGeneration, readEpoch, read))
    read

  /** Every row of the account in `tenants`, None when one is missing or locked, or when there is
    * none to read.
    */
  private def rows(
      account: String,
      tenants: Set[Option[String]]
  ): Option[List[(Option[String], AccountRow)]] =
    val found = tenants.toList.flatMap(t => rowOf(t, account).filter(_.enabled).map(t -> _))
    Option.when(found.nonEmpty && found.size == tenants.size)(found)

object AccountStanding:

  /** How long a digest is served from memory. It bounds how long a session outlives a change this
    * replica was not told of: a peer's password change by its own user, `qod admin reset-password`.
    */
  val CacheTtl: Duration = Duration.ofSeconds(5)

  private val CacheMaxEntries = 10000L

  /** What a caller is told when the control plane does not answer: the session is not judged. */
  val Unreadable: String = "your account could not be checked right now; retry"

  /** An account's rows read at one instant: their digest, None when no session may stand on them.
    */
  final case class Reading(
      account: String,
      tenants: Set[Option[String]],
      digest: Option[String]
  )

  /** The tenants of the rows a session's rights come from: the tenant-less row for a superuser or a
    * staff user, one row per managed tenant for an admin, the user's own row for anyone else. Empty
    * when the session names none, and then it never holds.
    */
  def rowsOf(profile: AuthenticatedProfile, scope: SessionScope): Set[Option[String]] =
    if scope.superuser || isStaff(profile) then Set(None)
    else if scope.manageableTenants.nonEmpty then scope.manageableTenants.map(Some(_))
    else profile.tenant.map(Some(_)).toSet

  private def isStaff(profile: AuthenticatedProfile): Boolean =
    profile.role.equalsIgnoreCase(UserKind.Staff)

  /** Whether a row the session is bound to gives it its rights; a profile-only session has none. */
  private def gives(
      profile: AuthenticatedProfile,
      scope: SessionScope,
      row: AccountRow
  ): Boolean =
    if scope.superuser || scope.manageableTenants.nonEmpty then isKind(row, UserKind.Admin)
    else if isStaff(profile) then isKind(row, UserKind.Staff)
    else true

  private def isKind(row: AccountRow, kind: String): Boolean = row.kind.trim.equalsIgnoreCase(kind)

  /** 16 hex characters of a SHA-256 over the rows, sorted by id. Each field is written after its
    * length, so no two sets of rows read alike.
    */
  private def digest(rows: List[(Option[String], AccountRow)]): String =
    val text = rows
      .sortBy((_, r) => r.id)
      .flatMap((t, r) => List(r.id, t.fold("-")("+" + _), r.kind, r.passwordHash))
      .map(f => s"${f.length}:$f")
      .mkString
    MessageDigest
      .getInstance("SHA-256")
      .digest(text.getBytes(StandardCharsets.UTF_8))
      .take(8)
      .map(b => f"${b & 0xff}%02x")
      .mkString
