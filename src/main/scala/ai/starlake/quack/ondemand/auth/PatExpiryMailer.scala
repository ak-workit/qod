package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.mail.{MailSender, MailText}
import ai.starlake.quack.ondemand.maintenance.CronExpr
import ai.starlake.quack.ondemand.state.{
  PatRecord,
  PatWarnCandidate,
  PatWarningSource,
  ScheduledRuns
}
import cats.effect.{FiberIO, IO}
import com.typesafe.scalalogging.LazyLogging

import java.time.Instant
import java.time.temporal.ChronoUnit
import scala.concurrent.duration.*
import scala.util.control.NonFatal

/** One token in an expiry email. `previous` is the mark the run read, put back when the send fails.
  */
final case class PatMailItem(
    id: String,
    name: String,
    expiresAt: Instant,
    limitedBy: Option[PatLimit],
    lastUsedAt: Option[Instant],
    stopped: Boolean,
    previous: Option[Instant]
)

/** One user's email of a run. */
final case class PatMailNotice(
    userId: String,
    username: String,
    email: String,
    items: List[PatMailItem]
)

/** What a run did: users it had tokens to name for, emails sent, emails that failed. */
final case class PatMailRun(notices: Int, sent: Int, failed: Int):
  /** This run with `o`'s emails added (its `notices` are not). */
  def plus(o: PatMailRun): PatMailRun = copy(sent = sent + o.sent, failed = failed + o.failed)

/** The token expiry email (spec 2026-12-16-pat-max-lifetime-design.md, "Expiry warnings"). On the
  * HA leader, once a minute, it asks whether `cronText` is due since the slot recorded in
  * `qodstate_scheduled_run` and claims the slot by moving it from the value it read, so missed runs
  * give one catch-up run and two replicas never run one slot. A run claims each token's
  * `expiry_warned_for` before sending and puts it back when the send fails. Main starts it only
  * when SMTP is configured and the schedule is on (`PatExpirySchedule.On`), so nothing is marked
  * warned while nothing is sent.
  *
  * A run is a chain of `IO.blocking` steps, one per user's email (its claims, its send, its
  * releases), never one around the whole run: `IO.blocking` is uncancelable while it runs, so the
  * manager's shutdown, which cancels this job's fiber, waits only for the step in progress (one
  * user's email, its send bounded by the sender's timeouts), never for every user's (same shape as
  * `ManagedStoreWiring.tick`).
  */
final class PatExpiryMailer(
    cron: CronExpr,
    cronText: String,
    runs: ScheduledRuns,
    tokens: PatWarningSource,
    mail: MailSender,
    publicBaseUrl: String,
    isLeader: () => Boolean,
    now: () => Instant
) extends LazyLogging:

  /** One check: create the run row at the first boot, else run when a slot is due and claimed. A
    * failure before the slot is claimed fails the check (nothing is spent, the next check retries);
    * one after it is logged at ERROR here, as it spent the slot.
    *
    * IO.defer: `fiber` binds this to one IO value, so the leadership and the clock are read again
    * on every check.
    */
  def tick(): IO[Unit] = IO.defer {
    if !isLeader() then IO.unit
    else
      val at = now().truncatedTo(ChronoUnit.MICROS)
      IO.blocking(claimSlot(at)).flatMap { claimed =>
        if !claimed then IO.unit
        else
          run(at).attempt.flatMap {
            case Right(r) =>
              IO.delay(
                logger.info(
                  s"token expiry email: ${r.notices} user(s) to warn, ${r.sent} sent, " +
                    s"${r.failed} failed"
                )
              )
            case Left(t) =>
              // ERROR, the default level (owner, Q6): the slot is spent, so what this run did not
              // send waits for the next scheduled run. A store error names no address.
              val why = PatExpiryMailer.messageOf(t)
              IO.delay(
                logger.error(
                  s"token expiry email: the run of $at failed after claiming its slot, so it " +
                    s"sends nothing more; the next scheduled run tries again: $why"
                )
              )
          }
      }
  }

  /** One minute's check, which never fails: a failure before the slot claim is logged at WARN. */
  private[auth] def check(): IO[Unit] =
    tick().handleErrorWith(t =>
      IO.delay(
        logger.warn(
          s"token expiry email: check failed, continuing: ${PatExpiryMailer.messageOf(t)}"
        )
      )
    )

  /** Creates the run row at the first boot (and claims nothing), else claims the slot at `at` when
    * one is due. True when this replica now owns the slot.
    */
  private def claimSlot(at: Instant): Boolean =
    runs.lastRun(PatExpiryMailer.JobName) match
      case None =>
        runs.start(PatExpiryMailer.JobName, at)
        false
      case Some(last) =>
        CronExpr.due(cronText, 0, Some(last), at) &&
        runs.claim(PatExpiryMailer.JobName, last, at)

  /** One run at `at`: reads and plans in one step, then sends each user's email in a step of its
    * own, so a cancel lands between users.
    */
  private[auth] def run(at: Instant): IO[PatMailRun] =
    IO.blocking(notices(at)).flatMap { notices =>
      notices.foldLeft(IO.pure(PatMailRun(notices.size, 0, 0))) { (acc, notice) =>
        acc.flatMap(r => IO.blocking(deliver(notice)).map(r.plus))
      }
    }

  /** The emails of a run at `at`. */
  private def notices(at: Instant): List[PatMailNotice] =
    val next =
      cron.next(at).getOrElse(at.plus(java.time.Duration.ofDays(CronExpr.MaxLookbackDays)))
    val owners = scala.collection.mutable.Map.empty[String, List[PatRecord]]
    PatExpiryMailer.plan(
      tokens.warningCandidates(at, next),
      userId => owners.getOrElseUpdate(userId, tokens.tokensOf(userId)),
      at,
      next
    )

  /** One user's email, whole: claims its tokens, sends, and on a failed send or any failure on the
    * way (a claim, the send, a release) puts back every token it claimed. What it adds to the run.
    */
  private def deliver(notice: PatMailNotice): PatMailRun =
    // The tokens claimed so far, latest first: what a failure puts back.
    var claimed = List.empty[PatMailItem]
    try
      notice.items.foreach { i =>
        if tokens.claimWarning(i.id, i.previous, i.expiresAt) then claimed = i :: claimed
      }
      if claimed.isEmpty then PatMailRun(0, 0, 0)
      else
        val (subject, body) =
          PatExpiryMailer.compose(notice.copy(items = claimed.reverse), publicBaseUrl)
        mail.send(notice.email, subject, body) match
          case Right(())    => PatMailRun(0, 1, 0)
          case Left(reason) => notSent(notice, claimed.reverse, reason)
    catch case NonFatal(e) => notSent(notice, claimed.reverse, PatExpiryMailer.messageOf(e))

  /** Puts back each of `claimed` (each on its own, best effort) and logs the failure. */
  private def notSent(
      notice: PatMailNotice,
      claimed: List[PatMailItem],
      reason: String
  ): PatMailRun =
    val stuck = claimed.count { i =>
      try
        tokens.releaseWarning(i.id, i.expiresAt, i.previous)
        false
      catch case NonFatal(_) => true
    }
    val kept =
      if stuck == 0 then ""
      else s"; $stuck of its tokens could not be put back and stay marked warned for their expiry"
    // ERROR, the default level (owner, Q6): a failing relay must show. Never the address: a
    // relay's refusal often quotes it, in any case.
    logger.error(
      s"token expiry email to user ${notice.userId} not sent " +
        s"(${MailText.withoutAddress(reason, notice.email)}); retried at the next run$kept"
    )
    PatMailRun(0, 0, 1)

  /** A check every minute; a failing check is logged and the loop goes on. */
  def fiber: IO[FiberIO[Unit]] =
    (check() *> IO.sleep(1.minute)).foreverM.void.start

object PatExpiryMailer:
  /** The job's row in `qodstate_scheduled_run`. */
  val JobName: String = "pat-expiry-mail"

  /** The emails of a run at `runAt` whose next run is `nextRun`: per user row with an address, the
    * warnable tokens ([[PatNotices.warnable]]: from a sign-in, not replaced) becoming expiring
    * before `nextRun` and those a maximum stopped, not yet warned for their effective expiry. Users
    * by id, tokens by expiry. `tokensOf` answers every token of an owner; it is asked only for
    * users with an address.
    */
  def plan(
      candidates: List[PatWarnCandidate],
      tokensOf: String => List[PatRecord],
      runAt: Instant,
      nextRun: Instant
  ): List[PatMailNotice] =
    candidates
      .filter(c =>
        c.email.isDefined && c.warnedFor != c.record.expiresAt &&
          PatNotices.warnable(c.record, tokensOf(c.record.userId), runAt)
      )
      .flatMap { c =>
        val life    = c.record.life
        val stopped = PatLifetime.reportStopped(life, runAt)
        val warned  = !stopped && PatLifetime.warnAt(life, runAt, nextRun)
        c.record.expiresAt
          .filter(_ => stopped || warned)
          .map(e =>
            c -> PatMailItem(
              c.record.id,
              c.record.name,
              e,
              c.record.limitedBy,
              c.record.lastUsedAt,
              stopped,
              c.warnedFor
            )
          )
      }
      .groupBy(_._1.record.userId)
      .toList
      .sortBy(_._1)
      .flatMap { (userId, pairs) =>
        val c = pairs.head._1
        c.email.map(e => PatMailNotice(userId, c.username, e, pairs.map(_._2).sortBy(_.expiresAt)))
      }

  /** An exception's message, else its class's name. */
  private[auth] def messageOf(t: Throwable): String =
    Option(t.getMessage).getOrElse(t.getClass.getSimpleName)

  private def reason(limit: Option[PatLimit]): String = limit match
    case Some(PatLimit.User)   => "your own maximum token lifetime"
    case Some(PatLimit.Tenant) => "the tenant's maximum token lifetime"
    case Some(PatLimit.Global) => "the manager's ceiling on token lifetimes"
    case _                     => "its own expiry"

  private def utc(i: Instant): String = i.truncatedTo(ChronoUnit.SECONDS).toString

  /** The subject and the plain-text body of `notice`'s email. Never a token value or hash. */
  def compose(notice: PatMailNotice, publicBaseUrl: String): (String, String) =
    val n    = notice.items.size
    val noun = if n == 1 then "1 access token" else s"$n access tokens"
    val what =
      if notice.items.forall(!_.stopped) then if n == 1 then "expires soon" else "expire soon"
      else if notice.items.forall(_.stopped) then if n == 1 then "has stopped" else "have stopped"
      else "expire soon or have stopped"
    def line(i: PatMailItem): String =
      val used = i.lastUsedAt.fold("never used")(u => s"last used ${utc(u)}")
      val when =
        if i.stopped then s"stopped at ${utc(i.expiresAt)}" else s"expires ${utc(i.expiresAt)}"
      s"- ${i.name} (${i.id}): $when, set by ${reason(i.limitedBy)}; $used"
    val (stopped, expiring) = notice.items.partition(_.stopped)
    val page                = publicBaseUrl.trim.stripSuffix("/")
    val sections            = List(
      Option.when(expiring.nonEmpty)(
        ("Your personal access tokens on QoD that expire soon:" :: "" :: expiring.map(line))
          .mkString("\n")
      ),
      Option.when(stopped.nonEmpty)(
        ("Your personal access tokens on QoD that a maximum token lifetime has stopped:" :: "" ::
          stopped.map(line)).mkString("\n")
      )
    ).flatten
    val howTo = List(
      "Replace a token with a new one carrying the same settings:",
      "",
      "  qod auth pat replace <token id>"
    ) ++ Option
      .when(page.nonEmpty)(
        s"or with Replace on the Access tokens page: $page/ui/settings/profile/tokens"
      )
      .toList
    val body =
      (s"Hello ${notice.username}," :: "" :: sections.flatMap(s => List(s, "")) ++ howTo ++
        List("", "Each token is named once per expiry.")).mkString("\n")
    (s"QoD: $noun $what", body)
