package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.ondemand.state.PatRecord

import java.time.{Duration, Instant}

/** Which bound ends a token: its own stored expiry, or the owner's maximum and where it came from.
  * The wire value is what `POST /api/auth/pat/list` answers as `limitedBy`.
  */
enum PatLimit(val wire: String):
  case Token  extends PatLimit("token")
  case User   extends PatLimit("user")
  case Tenant extends PatLimit("tenant")
  case Global extends PatLimit("global")

object PatLimit:
  def fromWire(s: String): Option[PatLimit] = PatLimit.values.find(_.wire == s)

/** The owner's maximum token lifetime M and the setting it came from. */
final case class PatMaximum(seconds: Long, source: PatLimit)

/** What a Flight SQL session learns when it reads its token again ([[PatStore.recheck]]). */
enum PatRecheck:
  /** Not revoked and before its effective expiry, which the session's deadline follows. */
  case Live(effectiveExpiresAt: Option[Instant])

  /** Revoked, past its effective expiry, or gone. */
  case Stopped

  /** The control plane could not be read: the statement is retryable and the session stays. */
  case Unavailable

/** What the tenant and user writes need from the token side: the global ceiling and the ids of the
  * live tokens a new tenant value would stop (`PatStore.stoppedBy`, tenant id then new value).
  */
final case class PatPolicy(ceilingSec: Long, stoppedBy: (String, Option[Long]) => List[String])

object PatPolicy:
  /** No ceiling and no token to stop: for handlers built where no token store exists. */
  val NoTokens: PatPolicy = PatPolicy(0L, (_, _) => Nil)

/** What the expiry warnings read of one token: its creation, its effective expiry (the earlier of
  * its own and its maximum's), its stored expiry, what sets the effective one, its last use and
  * whether it was revoked.
  */
final case class PatLife(
    createdAt: Instant,
    expiresAt: Option[Instant],
    storedExpiresAt: Option[Instant],
    limitedBy: Option[PatLimit],
    lastUsedAt: Option[Instant],
    revoked: Boolean
)

/** A token named in a warning: the console banner, whoami and the email. */
final case class PatNotice(
    id: String,
    name: String,
    expiresAt: Instant,
    limitedBy: Option[PatLimit]
)

/** A user's tokens worth a warning: those expiring and those a maximum stopped. */
final case class PatNotices(expiring: List[PatNotice], stopped: List[PatNotice])

object PatNotices:
  val Empty: PatNotices = PatNotices(Nil, Nil)

  /** `r` was replaced (owner, Q12): its owner holds another token with exactly its name, created
    * after it, not revoked and not past its effective expiry, that ends later than `r` or never.
    * Replace keeps the name and leaves the old token working, so the old one stops being named.
    * `owners` is every token of `r`'s owner.
    */
  def replaced(r: PatRecord, owners: List[PatRecord], now: Instant): Boolean =
    owners.exists(o =>
      o.id != r.id && o.userId == r.userId && o.name == r.name &&
        o.createdAt.isAfter(r.createdAt) && o.revokedAt.isEmpty &&
        o.expiresAt.forall(_.isAfter(now)) &&
        (o.expiresAt.isEmpty || r.expiresAt.exists(re => o.expiresAt.exists(_.isAfter(re))))
    )

  /** Named by the email and the banner at all (owner, Q13 and Q4): created from a sign-in (no
    * parent: children are the minting agent's concern, and keep the headers) and not replaced.
    */
  def warnable(r: PatRecord, owners: List[PatRecord], now: Instant): Boolean =
    r.parentId.isEmpty && !replaced(r, owners, now)

  /** The notices of `records` (every token of one owner) at `now`, each list by expiry. */
  def of(records: List[PatRecord], now: Instant): PatNotices =
    def notice(r: PatRecord): Option[PatNotice] =
      r.expiresAt.map(e => PatNotice(r.id, r.name, e, r.limitedBy))
    val named = records.filter(r => warnable(r, records, now))
    PatNotices(
      expiring = named
        .filter(r => PatLifetime.worthWarning(r.life, now) && PatLifetime.expiring(r.life, now))
        .flatMap(notice)
        .sortBy(_.expiresAt),
      stopped = named
        .filter(r => PatLifetime.reportStopped(r.life, now))
        .flatMap(notice)
        .sortBy(_.expiresAt)
    )

/** The maximum lifetime rules (spec 2026-12-16-pat-max-lifetime-design.md). `PatStore` computes M
  * in SQL with the same rule as [[maximum]]; `PatStoreLifetimeSpec` pins the two equal.
  */
object PatLifetime:

  /** The least value a ceiling, a tenant value or a user value may take, in seconds. */
  val MinSec: Long = 3600L

  /** The largest maximum M ever applied (100 years), so the expiry arithmetic stays in range. */
  val MaxSec: Long = 3153600000L

  /** A requested expiry this far past the bound is clamped to it rather than refused: a client
    * computing "now + 7 days" on its own clock lands slightly past the server's.
    */
  val ClampSlack: Duration = Duration.ofMinutes(5)

  /** How old a Flight SQL session's last read of its token may be before a statement reads it again
    * (the spec's `PatSessionRecheckSec`).
    */
  val RecheckSec: Long = 10L

  /** The longest a token reads as expiring before it ends. */
  val WarnWindowCap: Duration = Duration.ofDays(7)

  /** A token unused for this long gets no warning. */
  val RecentUse: Duration = Duration.ofDays(7)

  /** A token living less than this gets no warning (an agent's tokens of a few hours). */
  val MinWarnedLifetime: Duration = Duration.ofDays(1)

  /** How long before its end a token reads as expiring: min(7 days, a quarter of its lifetime). */
  def warningWindow(createdAt: Instant, expiresAt: Instant): Duration =
    val lifetime = Duration.between(createdAt, expiresAt)
    val quarter  = if lifetime.isNegative then Duration.ZERO else lifetime.dividedBy(4)
    if quarter.compareTo(WarnWindowCap) < 0 then quarter else WarnWindowCap

  /** The instant after which a token reads as expiring. */
  def expiringFrom(createdAt: Instant, expiresAt: Instant): Instant =
    expiresAt.minus(warningWindow(createdAt, expiresAt))

  /** Live and less than [[warningWindow]] from its effective expiry. The one rule of every channel:
    * the list's mark, the banner, the email and the `X-QoD-Token-Expiring` header.
    */
  def expiring(life: PatLife, now: Instant): Boolean =
    !life.revoked && life.expiresAt.exists(e =>
      e.isAfter(now) && now.isAfter(expiringFrom(life.createdAt, e))
    )

  /** Not revoked, living at least [[MinWarnedLifetime]], used within [[RecentUse]] of `now`. */
  def worthWarning(life: PatLife, now: Instant): Boolean =
    !life.revoked &&
      life.expiresAt.exists(e =>
        Duration.between(life.createdAt, e).compareTo(MinWarnedLifetime) >= 0
      ) &&
      life.lastUsedAt.exists(u => !u.isBefore(now.minus(RecentUse)))

  /** Past its effective expiry, ended by a maximum before its own stored expiry (or with none). A
    * token created under a maximum stores that bound, so reaching it is a natural end, not a stop.
    */
  def stoppedByMaximum(life: PatLife, now: Instant): Boolean =
    !life.revoked && life.limitedBy.exists(_ != PatLimit.Token) &&
      life.expiresAt.exists(e => !e.isAfter(now) && life.storedExpiresAt.forall(_.isAfter(e)))

  /** The email job's rule for a run at `runAt` whose next run is `nextRun`: worth a warning, live
    * at `runAt`, and expiring before `nextRun`, so no schedule lets a token slip between two runs.
    */
  def warnAt(life: PatLife, runAt: Instant, nextRun: Instant): Boolean =
    worthWarning(life, runAt) && life.expiresAt.exists(e =>
      e.isAfter(runAt) && expiringFrom(life.createdAt, e).isBefore(nextRun)
    )

  /** A stop worth reporting: [[stoppedByMaximum]] and [[worthWarning]]. */
  def reportStopped(life: PatLife, now: Instant): Boolean =
    stoppedByMaximum(life, now) && worthWarning(life, now)

  /** `90d`, `12h`, `45m`, or seconds. */
  def show(sec: Long): String =
    if sec > 0 && sec % 86400 == 0 then s"${sec / 86400}d"
    else if sec > 0 && sec % 3600 == 0 then s"${sec / 3600}h"
    else if sec > 0 && sec % 60 == 0 then s"${sec / 60}m"
    else s"${sec}s"

  /** "7d (the tenant's maximum)". */
  def describe(max: PatMaximum): String =
    val whose = max.source match
      case PatLimit.User   => "this user's maximum"
      case PatLimit.Tenant => "the tenant's maximum"
      case PatLimit.Global => "the manager's ceiling, QOD_PAT_MAX_TTL_SEC"
      case PatLimit.Token  => "the token's own expiry"
    s"${show(max.seconds)} ($whose)"

  /** Why a tenant or user value cannot be stored: `(code, message)`. `0` clears and is valid. */
  def valueError(v: Long, ceilingSec: Long): Option[(String, String)] =
    if v == 0 then None
    else if v < 0 || v < MinSec then
      Some(
        "invalid_pat_ttl" ->
          s"a maximum token lifetime is 0 (none) or at least $MinSec seconds (1h); got $v"
      )
    else if ceilingSec > 0 && v > ceilingSec then
      Some(
        (
          "pat_ttl_above_ceiling",
          s"a maximum token lifetime of ${show(v)} is above this manager's ceiling of " +
            s"${show(ceilingSec)} (QOD_PAT_MAX_TTL_SEC)"
        )
      )
    else None

  /** Why boot refuses the global ceiling. */
  def ceilingError(v: Long): Option[String] =
    if v < 0 || (v > 0 && v < MinSec) then
      Some(
        s"QOD_PAT_MAX_TTL_SEC (quack-on-demand.pat.maxTtlSec) is $v: it is 0 (no ceiling) or at " +
          s"least $MinSec seconds (1h)"
      )
    else None

  /** M: the global ceiling (when set) capped by (the user's value, else the tenant's value). A
    * tenant-less row takes neither value. The seconds are capped at [[MaxSec]], the source kept.
    */
  def maximum(
      ceilingSec: Long,
      tenantSec: Option[Long],
      userSec: Option[Long],
      tenantLess: Boolean
  ): Option[PatMaximum] =
    val own =
      if tenantLess then None
      else
        userSec
          .map(PatMaximum(_, PatLimit.User))
          .orElse(tenantSec.map(PatMaximum(_, PatLimit.Tenant)))
    val chosen = own match
      case Some(o) if ceilingSec == 0 || o.seconds <= ceilingSec => Some(o)
      case _ if ceilingSec > 0 => Some(PatMaximum(ceilingSec, PatLimit.Global))
      case _                   => None
    chosen.map(m => m.copy(seconds = math.min(m.seconds, MaxSec)))

  /** A root token's stored expiry: the bound when none is asked, the asked one when it is at or
    * before the bound, the bound when it is within [[ClampSlack]] past it; `pat_ttl_exceeded`
    * further. No maximum: the asked expiry as is.
    */
  def rootExpiry(
      requested: Option[Instant],
      now: Instant,
      max: Option[PatMaximum]
  ): Either[(String, String), Option[Instant]] =
    max match
      case None    => Right(requested)
      case Some(m) =>
        val bound = now.plusSeconds(m.seconds)
        requested match
          case None                                          => Right(Some(bound))
          case Some(r) if !r.isAfter(bound)                  => Right(Some(r))
          case Some(r) if !r.isAfter(bound.plus(ClampSlack)) => Right(Some(bound))
          case Some(_)                                       =>
            Left(
              (
                "pat_ttl_exceeded",
                s"tokens of this account live at most ${describe(m)}; the latest allowed " +
                  s"expiry is $bound"
              )
            )

  /** A child token's stored expiry: what `TokenRestriction.narrow` left (the parent's effective
    * expiry at the latest), then no later than the chain's bound. Never refused.
    */
  def childExpiry(
      narrowed: Option[Instant],
      chainStart: Instant,
      max: Option[PatMaximum]
  ): Option[Instant] =
    max match
      case None    => narrowed
      case Some(m) =>
        val bound = chainStart.plusSeconds(m.seconds)
        Some(narrowed.filter(_.isBefore(bound)).getOrElse(bound))
