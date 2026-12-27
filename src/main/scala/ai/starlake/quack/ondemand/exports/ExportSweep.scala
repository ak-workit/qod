package ai.starlake.quack.ondemand.exports

import cats.effect.IO
import org.slf4j.LoggerFactory

import scala.concurrent.duration.*
import scala.util.control.NonFatal

/** The HA leader's export sweep (decisions 20 and 23), every 30 s: it ends the jobs whose manager
  * replica stopped answering, audits each, deletes old job records, then aborts the uploads those
  * jobs left open.
  *
  *   - A user whose export is silent can start no other until a pass ends it, so nothing a store
  *     does may hold a pass back for long: each abort is waited for `abortBound` at most, and all
  *     of a pass's together `passBound`.
  *   - The jobs are ended in one statement, so what fails for one of them afterwards must cost no
  *     other its audit or its abort: each is handled by itself.
  *   - An upload that could not be aborted gets one WARN and no other try: the bucket's lifecycle
  *     rule for incomplete uploads removes it.
  *
  * No line holds a failure's own message, which can quote what a store or Postgres said.
  */
object ExportSweep:
  private val log = LoggerFactory.getLogger("ai.starlake.quack.ondemand.exports.ExportSweep")

  val Every: FiniteDuration = 30.seconds

  /** Three 10 s heartbeats, at least 60 s. */
  val SilentSec: Int = 60

  val KeepDays: Int = 30

  /** The longest a pass waits for one abort, the read of its destination included. */
  val AbortBound: FiniteDuration = 30.seconds

  /** The longest a pass waits for its aborts together. */
  val PassBound: FiniteDuration = 2.minutes

  private val AbortsAtOnce = 4

  private val ReplicaLost =
    ExportOutcome.failed(ExportStore.ReplicaLost, ExportStore.ReplicaLostText)

  /** What is kept of an ended job for its abort: never its statement, which can be long. */
  private final case class OpenUpload(
      exportId: String,
      destinationId: Option[String],
      location: String,
      key: String,
      uploadId: String
  )

  /** One pass. It fails only when the silent jobs could not be read. */
  def once(
      store: ExportStore,
      objectStore: ExportDestination => ExportObjectStore,
      audit: ExportAudit,
      abortBound: FiniteDuration = AbortBound,
      passBound: FiniteDuration = PassBound
  ): IO[Unit] =
    for
      // One step, which a cancel waits for: a job that was ended is audited.
      uploads <- IO.blocking(endSilent(store, audit))
      _       <- IO
        .blocking(store.purgeFinished(KeepDays))
        .void
        .handleErrorWith(t =>
          IO(log.error(s"old export records were not deleted: ${t.getClass.getName}"))
        )
      began <- IO.monotonic
      _     <- IO.parTraverseN_(AbortsAtOnce)(uploads) { u =>
        for
          now  <- IO.monotonic
          kept <- within((began + passBound - now).min(abortBound))(abort(store, objectStore, u))
          _    <- IO(
            kept.foreach(why => log.warn(s"export ${u.exportId}: its upload was not aborted: $why"))
          )
        yield ()
      }
    yield ()

  /** Ends and audits every silent job, and answers the uploads they left open. */
  private def endSilent(store: ExportStore, audit: ExportAudit): List[OpenUpload] =
    store.reapSilent(SilentSec).flatMap { j =>
      try audit.finished(j, ReplicaLost)
      catch
        case NonFatal(t) =>
          log.error(s"export ${j.id}: its end could not be audited: ${t.getClass.getName}")
      j.uploadId.map(OpenUpload(j.id, j.destinationId, j.location, j.key, _))
    }

  /** Aborts `u` with its destination's keys, and answers what kept it from doing so, None once it
    * is aborted. Only where the upload is: a destination moved since holds keys for another folder.
    * The store's client is closed after its last call, whatever became of that call.
    */
  private def abort(
      store: ExportStore,
      objectStore: ExportDestination => ExportObjectStore,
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
        val os = objectStore(d)
        try os.abort(u.key, u.uploadId).left.toOption.map(_.text)
        finally
          try os.close()
          catch case NonFatal(_) => ()

  /** What `abort` answers, waited for `bound` at most. Past it, or when the sweep itself is
    * cancelled, the call is interrupted and left to end alone, closing its client then: a read on a
    * socket does not heed the interrupt, and the store's client has longer limits of its own
    * ([[S3ExportObjectStore]]). A call left so no longer counts among the pass's aborts at once.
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

  /** `once` every `every`, on the leader only. A pass that fails is logged, and the next one runs
    * as usual.
    */
  def loop(isLeader: () => Boolean, once: IO[Unit], every: FiniteDuration = Every): IO[Nothing] =
    (IO.sleep(every) >> IO
      .defer(IO.whenA(isLeader())(once))
      .handleErrorWith(t =>
        IO(log.error(s"export sweep failed, retried next pass: ${t.getClass.getName}"))
      )).foreverM
