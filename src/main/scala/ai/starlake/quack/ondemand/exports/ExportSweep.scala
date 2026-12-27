package ai.starlake.quack.ondemand.exports

import cats.effect.IO
import cats.effect.std.Supervisor
import cats.syntax.all.*
import org.slf4j.LoggerFactory

import scala.concurrent.duration.*
import scala.util.control.NonFatal

/** The HA leader's export sweep (decisions 20 and 23), every 30 s: it ends the jobs whose manager
  * replica stopped answering, audits each, deletes old job records, and aborts the uploads those
  * jobs left open.
  *
  *   - After an outage of the control plane or a pause of the machine, every live job reads as
  *     silent until its runner's next heartbeat. So a pass ends jobs only once this replica has led
  *     and reached the store, without a gap, for `SilentSec` ([[loop]]). The price: after a
  *     failover or a restart, a dead manager's jobs end up to about a minute later.
  *   - A user whose export is silent can start no other until a pass ends it, so nothing holds a
  *     pass back for long: it waits for its audits `AuditBound` at most, and never for an abort.
  *   - The jobs are ended in one statement, so what fails for one of them afterwards must cost no
  *     other its audit or its abort: each is handled by itself.
  *   - An upload that could not be aborted gets one WARN and no other try: the bucket's lifecycle
  *     rule for incomplete uploads removes it.
  *
  * A line of this class names a failure by its class, never by its message, which can quote what a
  * store or Postgres said. An audit write that fails is logged by `AuditRecorder`, with its
  * message.
  */
object ExportSweep:
  private val log = LoggerFactory.getLogger("ai.starlake.quack.ondemand.exports.ExportSweep")

  val Every: FiniteDuration = 30.seconds

  /** Three 10 s heartbeats, at least 60 s. */
  val SilentSec: Int = 60

  /** The longest from one good pass to the next that is no gap: `SilentSec` less one heartbeat, as
    * a live job's last one can be 10 s old when a pass begins, and less 5 s of margin. Never 40 s
    * or less: a pass that waits its whole `AuditBound` comes 40 s before the next.
    */
  val MaxGap: FiniteDuration = 45.seconds

  val KeepDays: Int = 30

  /** The longest a pass waits for its audits, and a run ([[ExportRunner]]) for one of its own. */
  val AuditBound: FiniteDuration = 10.seconds

  /** The longest one abort is waited for, the read of its destination included. */
  val AbortBound: FiniteDuration = 30.seconds

  /** The longest a pass's aborts take together. */
  val BatchBound: FiniteDuration = 2.minutes

  private val Silent       = SilentSec.seconds
  private val AbortsAtOnce = 4

  /** What is kept of an ended job for its abort: never its statement, which can be long. */
  private final case class OpenUpload(
      exportId: String,
      destinationId: Option[String],
      location: String,
      key: String,
      uploadId: String
  )

  /** One pass. It ends the silent jobs only when `reap` says so, and then hands `apart` the aborts
    * of the uploads they left open. It fails when a call on the export tables did. `notAllowed`
    * says why a destination may not be used now ([[ExportDestinationRules.notAllowed]]): no request
    * goes to such a store.
    */
  def once(
      store: ExportStore,
      objectStore: ExportDestination => ExportObjectStore,
      notAllowed: ExportDestination => Option[String],
      audit: ExportAudit,
      auditBound: FiniteDuration = AuditBound,
      abortBound: FiniteDuration = AbortBound,
      batchBound: FiniteDuration = BatchBound
  )(reap: Boolean, apart: IO[Unit] => IO[Unit]): IO[Unit] =
    val purge = IO.blocking(store.purgeFinished(KeepDays)).void
    if !reap then purge
    else
      endSilent(store, audit, auditBound).flatMap(uploads =>
        purge.guarantee(
          apart(aborts(abort(store, objectStore, notAllowed, _), uploads, abortBound, batchBound))
        )
      )

  /** Ends and audits every silent job, and answers the uploads they left open. The audits run in
    * order on a fiber of their own, as a write waits for the audit log's lock with no bound: past
    * `bound` they are left to end when they can. A cancel waits for all of this.
    */
  private def endSilent(
      store: ExportStore,
      audit: ExportAudit,
      bound: FiniteDuration
  ): IO[List[OpenUpload]] =
    IO.uncancelable { _ =>
      for
        jobs   <- IO.blocking(store.reapSilent(SilentSec))
        left   <- IO.ref(jobs.map(_.id))
        audits <- jobs.traverse_(j => audited(audit, j) >> left.update(_.tail)).start
        _      <- audits.join.void.timeoutTo(
          bound,
          left.get.flatMap(ids =>
            IO.whenA(ids.nonEmpty)(
              IO(log.error(s"exports ended and not audited yet: ${ids.mkString(", ")}"))
            )
          )
        )
      yield jobs.flatMap(j =>
        j.uploadId.map(OpenUpload(j.id, j.destinationId, j.location, j.key, _))
      )
    }

  /** `AuditRecorder` never throws: the handler is for any other emitter. */
  private def audited(audit: ExportAudit, j: ExportJob): IO[Unit] =
    IO.blocking(audit.finished(j, ExportOutcome.ReplicaLost))
      .handleErrorWith(t =>
        IO(log.error(s"export ${j.id}: its end could not be audited: ${t.getClass.getName}"))
      )

  /** Aborts a pass's uploads, a few at a time. The passes do not wait, so batches overlap, at most
    * `BatchBound / Every` = 4 at once. Of the calls a hanging store holds, a batch begins 4 every
    * `AbortBound`, 16 in all, and the store's client ends each within its own limit
    * ([[S3ExportObjectStore]]).
    */
  private def aborts(
      abort: OpenUpload => Option[String],
      uploads: List[OpenUpload],
      abortBound: FiniteDuration,
      batchBound: FiniteDuration
  ): IO[Unit] =
    IO.monotonic.flatMap { began =>
      IO.parTraverseN_(AbortsAtOnce)(uploads) { u =>
        for
          now  <- IO.monotonic
          kept <- within((began + batchBound - now).min(abortBound))(abort(u))
          _    <- IO(
            kept.foreach(why => log.warn(s"export ${u.exportId}: its upload was not aborted: $why"))
          )
        yield ()
      }
    }

  /** Aborts `u` with its destination's keys, and answers what kept it from doing so, None once it
    * is aborted. Only where the upload is: a destination moved since holds keys for another folder.
    * The store's client is closed after its last call, whatever became of that call.
    */
  private def abort(
      store: ExportStore,
      objectStore: ExportDestination => ExportObjectStore,
      notAllowed: ExportDestination => Option[String],
      u: OpenUpload
  ): Option[String] =
    // A step that ran on this thread before can have left its interrupt flag set, and the store's
    // client answers an interrupted call as a failure at once. From here on only the bound sets it.
    Thread.interrupted()
    u.destinationId.flatMap(store.destinationById) match
      case None                                          => Some("its destination is gone")
      case Some(d) if !u.location.startsWith(d.location) =>
        Some("its destination names another folder now")
      case Some(d) =>
        notAllowed(d).orElse {
          val os = objectStore(d)
          try
            os.abort(u.key, u.uploadId) match
              // 404: the upload is gone already.
              case Right(()) | Left(StoreFailure(Some(404), _)) => None
              case Left(f)                                      => Some(f.text)
          finally
            try os.close()
            catch case NonFatal(_) => ()
        }

  /** What `abort` answers, waited for `bound` at most. Past it, or when the sweep itself is
    * cancelled, the call is interrupted and left to end alone, closing its client then: a read on a
    * socket does not heed the interrupt, and the store's client has longer limits of its own
    * ([[S3ExportObjectStore]]). A call left so no longer counts among the batch's aborts at once.
    */
  private def within(bound: FiniteDuration)(abort: => Option[String]): IO[Option[String]] =
    if bound <= Duration.Zero then IO.pure(TimeUp)
    else
      IO.uncancelable { poll =>
        IO.interruptible(abort).handleError(t => Some(t.getClass.getName)).start.flatMap { call =>
          val leave = call.cancel.start.void
          poll(call.joinWithNever.timeoutTo(bound, leave.as(TimeUp))).onCancel(leave)
        }
      }

  private val TimeUp = Some("the sweep's time for it was up")

  /** A lead held without a gap: since the end of its first good pass, when the store had answered.
    * `last` is when its latest good pass began (its first one: ended).
    */
  private final case class Held(since: FiniteDuration, last: FiniteDuration)

  /** `pass` every `every`, on the leader only, told whether it may end silent jobs: once the lead
    * is held for `SilentSec`. A pass that fails is logged and ends the hold, and so does a turn
    * without the lead, more than `MaxGap` between two good passes, or a clock that steps back.
    * `clock` is the wall clock, as a monotonic one may stand still while the machine sleeps. The
    * gap is read on this machine's clock and silence on the database's, so a suspended host whose
    * clock lags after it resumes is not covered. The aborts a pass hands over run apart and are
    * cancelled with the loop.
    */
  def loop(
      isLeader: () => Boolean,
      pass: (Boolean, IO[Unit] => IO[Unit]) => IO[Unit],
      every: FiniteDuration = Every,
      clock: IO[FiniteDuration] = IO.realTime
  ): IO[Nothing] =
    Supervisor[IO](await = false).use { aborts =>
      def lead(held: Option[Held]): IO[Option[Held]] =
        for
          now <- clock
          unbroken = held.filter(h => now >= h.last && now - h.last <= MaxGap)
          _   <- pass(unbroken.exists(h => now - h.since >= Silent), aborts.supervise(_).void)
          end <- clock
        yield Some(unbroken.fold(Held(end, end))(_.copy(last = now)))

      def turn(held: Option[Held]): IO[Nothing] =
        (IO.sleep(every) >> IO(isLeader())
          .ifM(lead(held), IO.none)
          .handleErrorWith(t =>
            IO(log.error(s"export sweep failed, retried next pass: ${t.getClass.getName}"))
              .as(None)
          )).flatMap(turn)

      turn(None)
    }
