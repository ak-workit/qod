package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.{
  FlightSqlRouter,
  QueryResult,
  RouterFailure,
  StatementStopped,
  StoppableReader
}
import ai.starlake.quack.model.PoolKey
import ai.starlake.quack.ondemand.api.{BoundedWait, ExecCaller}
import cats.effect.{Deferred, IO, Ref}
import org.apache.arrow.vector.ipc.ArrowReader
import org.slf4j.LoggerFactory

import java.util.concurrent.atomic.{AtomicBoolean, AtomicReference}
import scala.concurrent.duration.*
import scala.util.control.NonFatal

/** One export to run: its row, its destination as read when it started, the caller it runs as, its
  * pool, the credential to check again, what to write, and its statement limit.
  */
final case class ExportTask(
    job: ExportJob,
    destination: ExportDestination,
    caller: ExecCaller,
    pool: PoolKey,
    credential: ExportCredential,
    plan: ExportWriter.Plan,
    limit: Option[FiniteDuration]
)

/** Runs one export to its end on this replica (decisions 1, 11, 14 to 16, 19, 20, 22).
  *
  *   - The job's tries race a cancel another replica asked for, the sweep's reaping of the job
  *     (both read by the heartbeat) and the local stop signal. The heartbeat goes on until the
  *     job's end is recorded, as a stop can wait minutes for a part in flight.
  *   - A try runs the statement, then starts a multipart upload, then writes the answer into it on
  *     a fiber of its own. A cancel or the time limit stops the answer and the upload's sink, and
  *     waits for that fiber, `stopBound` at most. Nothing is ever interrupted: an interrupted store
  *     call reads as a refusal.
  *   - The writer's fiber closes the answer as soon as the writer ended, on every path, before the
  *     last checks, so its node's slot and its statement's registration do not wait for the store.
  *     A writer that outlives its stop keeps the answer and the store's client until it ends, and
  *     the run ends without it.
  *   - A kill of the statement, or its deadline, ends the export as such whenever it comes before
  *     that close, also once the whole answer was read: nothing is published then, or run again.
  *   - The last checks and the upload's completion are one step nothing cancels, and what they
  *     ended as stands over a cancel that came meanwhile (`settled`). Any other end of a started
  *     upload aborts it, once.
  *   - A completion the store did not confirm is settled by an abort, then a look at the object
  *     (`publish`).
  *   - A failure that may not repeat runs the whole export once more; nothing else is retried.
  *   - What the job's row keeps of a failure in the router's words is decided once, when the export
  *     ends (`outcomeOf`): the row is then read as it is, by everyone.
  *   - The job's start is audited first, its heartbeat running: an audit write that waits must not
  *     read as a silent job to the sweep. Its end is recorded once, then audited by whoever
  *     recorded it, or by the run when its row went with the user or the tenant. Neither audit is
  *     waited for longer than `auditBound`.
  *
  * A run's outcome says that nothing was published only where the store was never asked to complete
  * the upload, or showed afterwards that no object came of it and none can.
  */
final class ExportRunner(
    store: ExportStore,
    execute: (ExecCaller, PoolKey, String) => IO[Either[RouterFailure, QueryResult]],
    objectStore: ExportDestination => ExportObjectStore,
    writer: ExportWriter,
    recheck: ExportRecheck,
    audit: ExportAudit,
    /** Whether the pool still admits the caller, by the pool's handshake decision. It must THROW
      * when the decision is unavailable (an unreachable OPA, the control plane down) or cannot be
      * asked, never answer false: false ends the export as one whose owner lost the pool
      * ([[ExportRecheck.PoolAccessLost]]), a throw as one whose checks could not be read
      * ([[ExportRecheck.Unavailable]]).
      */
    poolAdmits: (ExecCaller, PoolKey) => Boolean,
    /** Notes that the pool is in use, on every heartbeat of a run: an answer may be read for longer
      * than the pool's idle window, whose sweep sees a statement only as it starts.
      */
    touch: PoolKey => Unit,
    /** A failure's text as a tenant's user may read it: itself, or another in its place
      * ([[ExportFailures.kept]]).
      */
    shownToTenant: String => String,
    heartbeat: FiniteDuration = 10.seconds,
    retryPause: FiniteDuration = 1.second,
    checkBound: FiniteDuration = ExportRunner.CheckBound,
    stopBound: FiniteDuration = ExportRunner.StopBound,
    endBound: FiniteDuration = ExportRunner.EndBound,
    auditBound: FiniteDuration = ExportSweep.AuditBound
):
  import ExportRunner.*

  private val log = LoggerFactory.getLogger(classOf[ExportRunner])

  /** Runs `task`; `stop` completes with the outcome to end as when this replica stops the job (its
    * owner's cancel, the manager's shutdown). A run whose own fiber is cancelled ends the job as
    * [[ExportOutcome.ManagerStopped]].
    */
  def run(task: ExportTask, stop: IO[ExportOutcome]): IO[ExportOutcome] =
    val id = task.job.id
    for
      settled <- Ref.of[IO, Option[ExportOutcome]](None)
      ended   <- Deferred[IO, ExportOutcome]
      outcome <- IO.uncancelable { poll =>
        beats(task, ended).start.flatMap { beating =>
          val work = IO
            .race(attempts(task, settled), IO.race(ended.get, stop).map(_.merge))
            .map(_.merge)
            .handleErrorWith(t =>
              IO(log.error(s"export $id failed: ${t.getClass.getName}")).as(Failed)
            )
          def end(o: ExportOutcome) = settled.get.map(_.getOrElse(o)).flatMap(record(task, _))
          (audited(id, "start")(audit.started(task.job)) >>
            poll(work).onCancel(end(ExportOutcome.ManagerStopped).void).flatMap(end))
            // Not waited for: a heartbeat the control plane never answers would hold the job here.
            .guarantee(beating.cancel.start.void)
        }
      }
    yield outcome

  /** The heartbeat, until it is cancelled or the job no longer runs. A cancel another replica asked
    * for, or a job the sweep reaped, completes `ended`. A beat that cannot be written is logged and
    * the job goes on; the sweep decides. Each also keeps the pool in use (`touch`), whatever the
    * control plane then answers.
    */
  private def beats(task: ExportTask, ended: Deferred[IO, ExportOutcome]): IO[Unit] =
    val id = task.job.id
    IO.sleep(heartbeat) >> IO(touch(task.pool)).attempt >>
      IO.blocking(store.heartbeat(id)).attempt.flatMap {
        case Right(ExportStore.Beat.Running(cancel)) =>
          IO.whenA(cancel)(ended.complete(ExportOutcome.Cancelled).void) >> beats(task, ended)
        case Right(ExportStore.Beat.Gone) => ended.complete(ExportOutcome.ReplicaLost).void
        case Left(t)                      =>
          IO(log.warn(s"export $id: heartbeat not written: ${t.getClass.getName}")) >>
            beats(task, ended)
      }

  /** An audit write, which ends nothing when it fails. It waits for the audit log's lock with no
    * bound, so the run waits for it `auditBound` at most: past that it is left to end by itself.
    */
  private def audited(id: String, what: String)(write: => Unit): IO[Unit] =
    IO.blocking(write)
      .handleErrorWith(t =>
        IO(log.error(s"export $id: its $what could not be audited: ${t.getClass.getName}"))
      )
      .start
      .flatMap(
        _.join.void
          .timeoutTo(auditBound, IO(log.error(s"export $id: its $what is not audited yet")))
      )

  /** Records the job's end, however long the control plane fails the write (`endBound` at most: the
    * file may be there while the row still says running), then audits it, unless the row had
    * already ended: the sweep that ended it audited it. A write that failed may have landed all the
    * same, its answer lost, and the next then finds the row ended: one that holds this very end is
    * this run's.
    *
    * A row that is gone went with its user or its tenant, so nobody else audits this end. The beat
    * that found no row reads as a lost replica's, which it was not.
    */
  private def record(task: ExportTask, o: ExportOutcome): IO[ExportOutcome] =
    val id = task.job.id
    // The sweep wrote, and audited, an end that reads as the outcome of a run it reaped.
    def holdsThisEnd(j: ExportJob): Boolean = o != ExportOutcome.ReplicaLost &&
      (j.status, j.errorCode, j.rowCount, j.byteCount) ==
      (o.status, o.errorCode, o.rowCount, o.byteCount)
    def write(tried: Int): Recorded =
      if store.finishJob(id, o) then Recorded.Here
      else
        store.job(id) match
          case None                                    => Recorded.RowGone
          case Some(j) if tried > 0 && holdsThisEnd(j) => Recorded.Here
          case Some(_)                                 => Recorded.Elsewhere
    def recorded(until: FiniteDuration, tried: Int): IO[Either[Throwable, Recorded]] =
      IO.blocking(write(tried)).attempt.flatMap {
        case Left(t) =>
          val pause = if tried < QuickEndTries then retryPause else retryPause * SlowEndPause
          IO.whenA(tried == 0)(
            IO(
              log.warn(
                s"export $id: its end is not recorded yet, tried again for up to $endBound: " +
                  t.getClass.getName
              )
            )
          ) >> IO.monotonic.flatMap { now =>
            if now + pause > until then IO.pure(Left(t))
            else IO.sleep(pause) >> recorded(until, tried + 1)
          }
        case r => IO.pure(r)
      }
    // The file is there, or may be, and the job's row will not say so.
    val mayBeThere =
      if o.status == ExportStatus.Succeeded then Some("was published")
      else if o == ExportFailures.PublishUnknown then Some("may have been published")
      else None
    def finished(end: ExportOutcome) =
      audited(id, "end")(audit.finished(task.job, end)).as(end)
    IO.monotonic.flatMap(now => recorded(now + endBound, tried = 0)).flatMap {
      case Right(Recorded.Here)    => finished(o)
      case Right(Recorded.RowGone) =>
        IO(mayBeThere.foreach(was => log.error(s"export $id $was, but its job is gone"))) >>
          finished(if o == ExportOutcome.ReplicaLost then ExportRecheck.AccountDisabled else o)
      case Right(Recorded.Elsewhere) =>
        IO(
          mayBeThere.foreach(was => log.error(s"export $id $was, but its job had already ended"))
        ).as(o)
      case Left(t) =>
        val was = mayBeThere.fold(s"ended ${o.errorCode.getOrElse(o.status.wire)}")(identity)
        IO(log.error(s"export $id $was, but recording its end failed: ${t.getClass.getName}")).as(o)
    }

  private def attempts(
      task: ExportTask,
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[ExportOutcome] =
    attempt(task, settled).flatMap {
      case TryOutcome.Retry(_) =>
        IO.sleep(retryPause) >> IO.blocking(store.nextTry(task.job.id)).flatMap {
          case true  => attempt(task, settled).flatMap(outcomeOf(task.job.id, _))
          case false => IO.pure(ExportOutcome.ReplicaLost)
        }
      case other => outcomeOf(task.job.id, other)
    }

  /** What the try that ended the export came to, as the job's row keeps it. A reason withheld from
    * the row is logged, where the row's text in its place says to look.
    */
  private def outcomeOf(id: String, t: TryOutcome): IO[ExportOutcome] =
    def failed(code: String, reason: String) = IO.blocking {
      val (text, withheld) = ExportFailures.kept(reason, shownToTenant)
      withheld.foreach(r =>
        log.error(s"export $id: its error is withheld from its row: ${printable(r)}")
      )
      ExportOutcome.failed(code, text)
    }
    t match
      case TryOutcome.Published(r, b)      => IO.pure(ExportOutcome.published(r, b))
      case TryOutcome.Retry(reason)        => failed("unavailable", reason)
      case TryOutcome.Failed(code, reason) => failed(code, reason)
      case TryOutcome.Ended(o)             => IO.pure(o)

  /** One try, its time limit counted from here: the statement first, so a refused one starts no
    * upload, then the upload.
    *
    * The answer is taken in the masked region and registered in the same step that hands it over: a
    * cancel that takes effect right there drops the value, and `onCancel` still finds the answer.
    * An answer no writer got is closed here, any other by its writer's fiber.
    */
  private def attempt(
      task: ExportTask,
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[TryOutcome] =
    IO.monotonic.flatMap { startedAt =>
      val deadline = task.limit.map(startedAt + _)
      IO.uncancelable { poll =>
        val taken = new AtomicReference[Option[Answer]](None)
        val drop  = IO.defer(taken.get.fold(IO.unit)(a => a.unread(a.release)))
        poll(IO.defer(execute(task.caller, task.pool, task.job.sql)).map {
          _.map { qr =>
            val answer = new Answer(task.job.id, qr)
            taken.set(Some(answer))
            answer
          }
        }).onCancel(drop).flatMap {
          case Left(f)       => IO.pure(ExportFailures.ofRouter(f))
          case Right(answer) => poll(upload(task, answer, deadline, settled)).guarantee(drop)
        }
      }
    }

  /** The upload of `answer`, aborted on every end that settled nothing. Its start is masked: a
    * cancel then waits for the store's answer, which names the upload to abort. One that fails ends
    * the try as the statement's kill or deadline when one came by then, which is never run again.
    * The store's client is closed after its last call, a writer's that outlived its stop included.
    */
  private def upload(
      task: ExportTask,
      answer: Answer,
      deadline: Option[FiniteDuration],
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[TryOutcome] =
    IO.blocking(objectStore(task.destination))
      .bracket { os =>
        IO.uncancelable { poll =>
          storeCall(os.start(task.job.key)).flatMap {
            case Left(f) =>
              // No writer has the answer yet. Closed first, as in `write`: a later kill finds no
              // statement, and says so.
              answer.release >> IO(
                answer.stoppedByRouter.fold(ExportFailures.ofStore(f))(ExportFailures.ofRouter)
              )
            case Right(uploadId) =>
              val upload = new Upload(task.job, os, uploadId)
              poll(IO.blocking(store.startUpload(task.job.id, uploadId)).flatMap {
                case true  => write(task, answer, upload, deadline, settled)
                case false => IO.pure(TryOutcome.Ended(ExportOutcome.ReplicaLost))
              }).guarantee(settled.get.flatMap(s => IO.whenA(s.isEmpty)(upload.abortOnce)))
          }
        }
      }(os => answer.unread(IO.blocking(os.close()).attempt.void))

  private def remaining(deadline: Option[FiniteDuration]): IO[Option[FiniteDuration]] =
    deadline.fold(IO.none)(d => IO.monotonic.map(now => Some((d - now).max(Duration.Zero))))

  private def write(
      task: ExportTask,
      answer: Answer,
      upload: Upload,
      deadline: Option[FiniteDuration],
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[TryOutcome] =
    // The same limit as the writer's own (`plan.maxBytes`), so neither lets through what the other
    // refuses.
    val sink = new MultipartSink(upload.store, task.job.key, upload.id, task.plan.maxBytes)
    remaining(deadline).flatMap(left => writeAll(task, answer, sink, left)).flatMap { written =>
      // Read once the answer is closed: a later kill finds no statement, and says so. First of all:
      // what the writer came to does not matter for a statement that history calls killed.
      (answer.stoppedByRouter, written) match
        case (Some(f), _)          => IO.pure(ExportFailures.ofRouter(f))
        case (_, None)             => IO.pure(TryOutcome.Ended(ExportFailures.TimedOut))
        case (_, Some(Left(t)))    => failed(task, t)
        case (_, Some(Right(end))) =>
          remaining(deadline).flatMap {
            case Some(left) if left <= Duration.Zero =>
              IO.pure(TryOutcome.Ended(ExportFailures.TimedOut))
            case _ => publish(task, upload, end, settled)
          }
    }

  /** The try a writer's failure ends. What the caller is not told is logged: whole for a failure of
    * the writer's own, and by its class only for the node's, whose text can hold a value of the
    * data.
    */
  private def failed(task: ExportTask, t: Throwable): IO[TryOutcome] =
    val end = ExportFailures.ofThrown(t)
    IO {
      if end == ExportFailures.Unexplained then
        log.error(s"export ${task.job.id}: its writer failed", t)
      else if end == ExportFailures.NodeFailed then
        log.warn(s"export ${task.job.id}: its query failed on its node: ${t.getClass.getName}")
    }.as(end)

  /** The writer on a fiber of its own, which closes the answer once the writer ended. A cancel or
    * the time limit stops the sink and the answer, so that the writer's next read, write or part
    * throws, then waits for that fiber. The sink comes first: its stop never waits, while the
    * answer's asks the node to interrupt the statement, and does nothing once the answer was read
    * to its end. None: the time limit came first.
    *
    * That wait is bounded as a whole (`stopBound`), the interrupt included: a node whose host
    * vanished answers neither it nor the read in flight. Past it the writer goes on alone, able to
    * upload nothing more, and its fiber still closes the answer whenever it ends.
    */
  private def writeAll(
      task: ExportTask,
      answer: Answer,
      sink: MultipartSink,
      within: Option[FiniteDuration]
  ): IO[Option[Either[Throwable, ExportWriter.Written]]] =
    IO.uncancelable { poll =>
      Deferred[IO, Either[Throwable, ExportWriter.Written]].flatMap { end =>
        val writing = IO
          .blocking(writer.write(task.plan, answer.rows, sink))
          .attempt
          .flatMap(r => answer.release >> end.complete(r))
        val stopped = IO(sink.stop(StatementStopped(Stopped))) >>
          (IO.blocking(answer.stop()).attempt >> end.get).start.flatMap(
            _.join.void.timeoutTo(stopBound, outlived(task))
          )
        val written = end.get.map(Option(_))
        answer.readUntil(end.get.void, end.tryGet.map(_.isDefined)) >> writing.start >>
          poll(within.fold(written)(d => written.timeoutTo(d, IO.none)))
            .onCancel(stopped)
            .flatTap(w => IO.whenA(w.isEmpty)(stopped))
      }
    }

  private def outlived(task: ExportTask): IO[Unit] = IO {
    val folder =
      if task.plan.format == ExportFormat.Parquet then " and its temporary folder" else ""
    log.error(
      s"export ${task.job.id}: its writer did not end within $stopBound of its stop; the export " +
        s"ends without it, and the writer keeps its node slot$folder until its node connection " +
        "breaks"
    )
  }

  /** The last checks and the upload's completion, as one step nothing cancels: once the store was
    * asked to complete, what that came to is the job's end, whatever came meanwhile.
    *
    * A completion that failed proves nothing by itself: the store may have made the object and its
    * answer been lost. Nor does an abort the store takes: some answer one for an upload that is
    * gone. So the upload is aborted, once, then the object looked for, in this order: a completion
    * still under way in the store cannot land once the upload is gone.
    *   - The object is there: published, as the writer counted it.
    *   - It is not, and the upload is gone (the abort was taken, or answered HTTP 404): nothing was
    *     published, and the completion's failure says whether to run again.
    *   - Anything else (an abort that failed, a look the store refused, as it does for keys that
    *     may only write): unknown, which is never retried.
    */
  private def publish(
      task: ExportTask,
      upload: Upload,
      result: ExportWriter.Written,
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[TryOutcome] =
    def settle(o: ExportOutcome)  = settled.set(Some(o))
    def published: IO[TryOutcome] =
      settle(ExportOutcome.published(result.rows, result.bytes))
        .as(TryOutcome.Published(result.rows, result.bytes))
    IO.uncancelable { _ =>
      lastChecks(task).flatMap {
        case Left(o)   => IO.pure(TryOutcome.Ended(o))
        case Right(()) =>
          upload.complete(result.parts).flatMap {
            case Right(()) => published
            case Left(f)   =>
              for
                gone  <- upload.abort
                there <- upload.exists
                end   <- there match
                  case Right(true)          => published
                  case Right(false) if gone => IO.pure(ExportFailures.ofStore(f))
                  case _                    =>
                    settle(ExportFailures.PublishUnknown)
                      .as(TryOutcome.Ended(ExportFailures.PublishUnknown))
              yield end
          }
      }
    }

  /** Whether the job may publish: it still runs and nobody asked for its cancel since the last
    * heartbeat, then [[ExportRecheck]]. Bounded as a whole by `checkBound`: the export store bounds
    * its own calls, but the other stores the checks read do not, and this step cannot be cancelled.
    * Past the bound, and on anything thrown, the answer is [[ExportRecheck.Unavailable]]; one that
    * comes later is dropped.
    */
  private def lastChecks(task: ExportTask): IO[Either[ExportOutcome, Unit]] =
    val checked = IO
      .blocking {
        store.heartbeat(task.job.id) match
          case ExportStore.Beat.Gone           => Left(ExportOutcome.ReplicaLost)
          case ExportStore.Beat.Running(true)  => Left(ExportOutcome.Cancelled)
          case ExportStore.Beat.Running(false) =>
            recheck.check(
              ExportRecheck.Subject(
                task.credential,
                task.job.userId,
                task.destination,
                () => poolAdmits(task.caller, task.pool)
              )
            )
      }
      .handleErrorWith { t =>
        IO(log.warn(s"export ${task.job.id}: last checks not read: ${t.getClass.getName}"))
          .as(Left(ExportRecheck.Unavailable))
      }
    BoundedWait.closingLate[ExportOutcome, Unit](
      checked,
      checkBound,
      ExportRecheck.Unavailable,
      _ => ()
    )

  /** The statement's answer, ended once whatever path ends it. */
  private final class Answer(job: String, qr: QueryResult):
    private val released = new AtomicBoolean(false)

    /** The end of the writer that got the answer, to wait for and to look at; None before. */
    private val reader = new AtomicReference[Option[(IO[Unit], IO[Boolean])]](None)

    def rows: ArrowReader = qr.rows

    /** A writer gets the answer, and its fiber closes it: the router then no longer closes a
      * stopped one by itself, as the writer may be working on a batch, a part in flight, for longer
      * than it waits.
      */
    def readUntil(end: IO[Unit], ended: IO[Boolean]): IO[Unit] = IO.blocking {
      qr.rows match
        case s: StoppableReader => s.closedByConsumer()
        case _                  => ()
      reader.set(Some((end, ended)))
    }

    /** `io` once no writer reads the answer: now, or, apart, whenever one that outlived its stop
      * ends.
      */
    def unread(io: IO[Unit]): IO[Unit] = IO.defer {
      reader.get.fold(io) { (end, ended) =>
        ended.ifM(io, (end >> io).start.void)
      }
    }

    /** What a kill of the statement or its deadline ended it with, also when that came after its
      * last row. Never the runner's own stop, nor the Parquet writer's for its size limit.
      */
    def stoppedByRouter: Option[RouterFailure] = qr.rows match
      case s: StoppableReader =>
        s.stoppedAfterEnd.orElse(s.stoppedWith).filter(FlightSqlRouter.stoppedFailure)
      case _ => None

    /** Makes the writer's next read throw, and has the node interrupt the statement, which can wait
      * for the node. Nothing for an answer already read to its end.
      */
    def stop(): Unit = qr.rows match
      case s: StoppableReader =>
        s.stop(Stopped)
        ()
      case _ => ()

    /** Closes the answer, after recording in history that it was left when it was
      * (`FlightProducerImpl.recordLeft` does so for a client that went away): the router wrote the
      * statement's row when it handed the answer out, and writes no second one for a statement that
      * a kill or its deadline ended. Called once no writer reads it any more.
      */
    val release: IO[Unit] = IO
      .blocking {
        if released.compareAndSet(false, true) then
          try
            qr.rows match
              case s: StoppableReader if s.cutShort => qr.left()
              case _                                => ()
          catch
            case NonFatal(t) =>
              log.warn(s"export $job: its answer's end is not in history: ${t.getClass.getName}")
          finally qr.close()
      }
      .handleErrorWith(t => IO(log.warn(s"export $job: answer not closed: ${t.getClass.getName}")))

  /** A started upload, aborted at most once. */
  private final class Upload(job: ExportJob, val store: ExportObjectStore, val id: String):
    private val aborted = new AtomicBoolean(false)

    def complete(parts: List[UploadedPart]): IO[Either[StoreFailure, Unit]] =
      storeCall(store.complete(job.key, id, parts))

    /** True when the upload is gone: the store took the abort, or knows no such upload. */
    def abort: IO[Boolean] =
      IO(aborted.set(true)) >> storeCall(store.abort(job.key, id)).flatMap {
        case Right(()) | Left(StoreFailure(Some(404), _)) => IO.pure(true)
        case Left(f)                                      =>
          IO(log.warn(s"export ${job.id}: its upload was not aborted: ${f.text}")).as(false)
      }

    /** Whether the export's object is there. */
    def exists: IO[Either[StoreFailure, Boolean]] =
      storeCall(store.exists(job.key, ExportObjectStore.CallBound)).flatTap {
        case Left(f) =>
          IO(log.warn(s"export ${job.id}: the store does not say whether it is there: ${f.text}"))
        case Right(_) => IO.unit
      }

    /** [[abort]], unless it was already asked for. */
    def abortOnce: IO[Unit] = IO.defer(IO.unlessA(aborted.get)(abort.void))

  /** A call on the object store with the thread's interrupt flag clear. Nothing here interrupts a
    * store call, but a reader of the last checks (the OPA call, a connection pool) can leave the
    * flag set on its thread, consecutive blocking steps may run on one thread, and the store's
    * client answers an interrupted call as a failure at once: an abort would be skipped. A call
    * that throws is a failure nothing is known of.
    */
  private def storeCall[A](call: => Either[StoreFailure, A]): IO[Either[StoreFailure, A]] =
    IO.blocking {
      Thread.interrupted()
      call
    }.handleError(_ => Left(StoreFailure(None, transient = false)))

object ExportRunner:

  /** The longest the last checks may take, the heartbeat before them included. */
  val CheckBound: FiniteDuration = 30.seconds

  /** The longest a run waits for its writer once it is stopped: longer than one call on the object
    * store may take ([[ExportObjectStore.CallBound]], 5 minutes), so that a part in flight is
    * waited for. Not the longest a stop takes: the abort that follows is one more such call, and a
    * stop that comes during the last step waits for the completion, its abort and its look, one
    * call each. Recording the end may then take [[EndBound]].
    */
  val StopBound: FiniteDuration = 6.minutes

  /** The longest a run writes its job's end while the control plane fails the write. */
  val EndBound: FiniteDuration = 10.minutes

  /** The tries of that write `retryPause` apart, before those [[SlowEndPause]] times that apart. */
  private val QuickEndTries = 5
  private val SlowEndPause  = 5L

  /** What writing a job's end came to: the row holds it (`Here`), the row holds another
    * (`Elsewhere`), or there is no row.
    */
  private enum Recorded:
    case Here, Elsewhere, RowGone

  /** `text` for a log line: every control character shown as an escape, so it forges no line. */
  private def printable(text: String): String =
    text.flatMap(c => if c.isControl then f"\\u${c.toInt}%04x" else c.toString)

  private val Failed = ExportOutcome.failed("failed", "the export failed; nothing was published")

  /** What a stopped answer and its sink throw to the writer. The run's own outcome says why. */
  private val Stopped = RouterFailure.Cancelled("the export was stopped")
