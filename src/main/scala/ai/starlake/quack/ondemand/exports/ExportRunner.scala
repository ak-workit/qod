package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.{QueryResult, RouterFailure, StatementStopped, StoppableReader}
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
  *     waits for that fiber. Nothing is ever interrupted: an interrupted store call reads as a
  *     refusal.
  *   - The answer is closed as soon as the writer ended, on every path, before the last checks, so
  *     its node's slot and its statement's registration do not wait for the store.
  *   - The last checks and the upload's completion are one step nothing cancels, and what they
  *     ended as stands over a cancel that came meanwhile (`settled`). Any other end of a started
  *     upload aborts it, once.
  *   - A failure that may not repeat runs the whole export once more; nothing else is retried.
  *   - The job's end is recorded once, then audited by whoever recorded it.
  *
  * A run's outcome says that nothing was published only where the store was never asked to complete
  * the upload, or let it be aborted afterwards.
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
    heartbeat: FiniteDuration = 10.seconds,
    retryPause: FiniteDuration = 1.second,
    checkBound: FiniteDuration = ExportRunner.CheckBound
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
        beats(id, ended).start.flatMap { beating =>
          val work = IO
            .race(attempts(task, settled), IO.race(ended.get, stop).map(_.merge))
            .map(_.merge)
            .handleErrorWith(t => IO(log.error(s"export $id failed", t)).as(Failed))
          def end(o: ExportOutcome) = settled.get.map(_.getOrElse(o)).flatMap(record(task, _))
          poll(work)
            .onCancel(end(ExportOutcome.ManagerStopped).void)
            .flatMap(end)
            // Not waited for: a heartbeat the control plane never answers would hold the job here.
            .guarantee(beating.cancel.start.void)
        }
      }
    yield outcome

  /** The heartbeat, until it is cancelled or the job no longer runs. A cancel another replica asked
    * for, or a job the sweep reaped, completes `ended`. A beat that cannot be written is logged and
    * the job goes on; the sweep decides.
    */
  private def beats(id: String, ended: Deferred[IO, ExportOutcome]): IO[Unit] =
    IO.sleep(heartbeat) >> IO.blocking(store.heartbeat(id)).attempt.flatMap {
      case Right(ExportStore.Beat.Running(cancel)) =>
        IO.whenA(cancel)(ended.complete(ExportOutcome.Cancelled).void) >> beats(id, ended)
      case Right(ExportStore.Beat.Gone) => ended.complete(ReplicaLost).void
      case Left(t)                      =>
        IO(log.warn(s"export $id: heartbeat not written: ${t.getClass.getName}")) >>
          beats(id, ended)
    }

  /** Records the job's end, over a short outage of the control plane ([[EndTries]]), then audits
    * it, unless the row had already ended: the sweep that ended it audited it.
    */
  private def record(task: ExportTask, o: ExportOutcome): IO[ExportOutcome] =
    val id                                                   = task.job.id
    def recorded(tries: Int): IO[Either[Throwable, Boolean]] =
      IO.blocking(store.finishJob(id, o)).attempt.flatMap {
        case Left(_) if tries > 1 => IO.sleep(retryPause) >> recorded(tries - 1)
        case r                    => IO.pure(r)
      }
    // The file is there, or may be, and the job's row will not say so.
    val mayBeThere =
      if o.status == ExportStatus.Succeeded then Some("was published")
      else if o == ExportFailures.PublishUnknown then Some("may have been published")
      else None
    recorded(EndTries)
      .flatMap {
        case Right(true) =>
          IO.blocking(audit.finished(task.job, o))
            .handleErrorWith(t =>
              IO(log.error(s"export $id: its end could not be audited: ${t.getClass.getName}"))
            )
        case Right(false) =>
          IO(
            mayBeThere.foreach(was => log.error(s"export $id $was, but its job had already ended"))
          )
        case Left(t) =>
          val was = mayBeThere.fold(s"ended ${o.errorCode.getOrElse(o.status.wire)}")(identity)
          IO(log.error(s"export $id $was, but its end was not recorded: ${t.getClass.getName}"))
      }
      .as(o)

  private def attempts(
      task: ExportTask,
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[ExportOutcome] =
    attempt(task, settled).flatMap {
      case TryOutcome.Retry(_) =>
        IO.sleep(retryPause) >> IO.blocking(store.nextTry(task.job.id)).flatMap {
          case true  => attempt(task, settled).map(outcomeOf)
          case false => IO.pure(ReplicaLost)
        }
      case other => IO.pure(outcomeOf(other))
    }

  private def outcomeOf(t: TryOutcome): ExportOutcome = t match
    case TryOutcome.Published(r, b) => ExportOutcome.published(r, b)
    case TryOutcome.Retry(reason)   => ExportOutcome.failed("unavailable", reason)
    case TryOutcome.Ended(o)        => o

  /** One try, its time limit counted from here: the statement first, so a refused one starts no
    * upload, then the upload.
    *
    * The answer is taken in the masked region and registered in the same step that hands it over: a
    * cancel that takes effect right there drops the value, and `onCancel` still finds the answer.
    */
  private def attempt(
      task: ExportTask,
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[TryOutcome] =
    IO.monotonic.flatMap { startedAt =>
      val deadline = task.limit.map(startedAt + _)
      IO.uncancelable { poll =>
        val taken = new AtomicReference[Option[Answer]](None)
        val drop  = IO.defer(taken.get.fold(IO.unit)(_.release))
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
    * cancel then waits for the store's answer, which names the upload to abort.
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
            case Left(f)         => IO.pure(ExportFailures.ofStore(f))
            case Right(uploadId) =>
              val upload = new Upload(task.job, os, uploadId)
              poll(IO.blocking(store.startUpload(task.job.id, uploadId)).flatMap {
                case true  => write(task, answer, upload, deadline, settled)
                case false => IO.pure(TryOutcome.Ended(ReplicaLost))
              }).guarantee(settled.get.flatMap(s => IO.whenA(s.isEmpty)(upload.abortOnce)))
          }
        }
      }(os => IO.blocking(os.close()).attempt.void)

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
    remaining(deadline).flatMap(left => writeAll(task, answer, sink, left)).flatMap {
      case None          => IO.pure(TryOutcome.Ended(ExportFailures.TimedOut))
      case Some(Left(t)) =>
        val end = ExportFailures.ofThrown(t)
        IO.whenA(end == ExportFailures.Unexplained)(
          IO(log.error(s"export ${task.job.id}: its writer failed", t))
        ).as(end)
      case Some(Right(result)) =>
        remaining(deadline).flatMap {
          case Some(left) if left <= Duration.Zero =>
            IO.pure(TryOutcome.Ended(ExportFailures.TimedOut))
          case _ => publish(task, upload, result, settled)
        }
    }

  /** The writer on a fiber of its own, and the answer closed once it ended. A cancel or the time
    * limit stops the sink and the answer, so that the writer's next read, write or part throws,
    * then waits for the writer. The sink comes first: its stop never waits, while the answer's asks
    * the node to interrupt the statement, and does nothing once the answer was read to its end.
    * None: the time limit came first.
    */
  private def writeAll(
      task: ExportTask,
      answer: Answer,
      sink: MultipartSink,
      within: Option[FiniteDuration]
  ): IO[Option[Either[Throwable, ExportWriter.Written]]] =
    IO.uncancelable { poll =>
      IO.blocking(writer.write(task.plan, answer.rows, sink))
        .attempt
        .start
        .flatMap { writing =>
          val stopped = IO(sink.stop(StatementStopped(Stopped))) >>
            IO.blocking(answer.stop()).attempt >> writing.join.void
          val written = writing.joinWithNever.map(Option(_))
          poll(within.fold(written)(d => written.timeoutTo(d, stopped.as(None))))
            .onCancel(stopped)
        }
        .guarantee(answer.release)
    }

  /** The last checks and the upload's completion, as one step nothing cancels: once the store was
    * asked to complete, what that came to is the job's end, whatever came meanwhile.
    *
    * A completion that failed proves nothing by itself: the store may have made the object and its
    * answer been lost. An abort the store then takes proves that the upload was still open, so
    * nothing was published; any other leaves the end unknown, which is never retried.
    */
  private def publish(
      task: ExportTask,
      upload: Upload,
      result: ExportWriter.Written,
      settled: Ref[IO, Option[ExportOutcome]]
  ): IO[TryOutcome] =
    def settle(o: ExportOutcome) = settled.set(Some(o))
    IO.uncancelable { _ =>
      lastChecks(task).flatMap {
        case Left(o)   => IO.pure(TryOutcome.Ended(o))
        case Right(()) =>
          upload.complete(result.parts).flatMap {
            case Right(()) =>
              settle(ExportOutcome.published(result.rows, result.bytes))
                .as(TryOutcome.Published(result.rows, result.bytes))
            case Left(f) =>
              upload.abort.flatMap {
                case true  => IO.pure(ExportFailures.ofStore(f))
                case false =>
                  settle(ExportFailures.PublishUnknown)
                    .as(TryOutcome.Ended(ExportFailures.PublishUnknown))
              }
          }
      }
    }

  /** Whether the job may publish: it still runs and nobody asked for its cancel since the last
    * heartbeat, then [[ExportRecheck]]. Bounded as a whole by `checkBound`, as neither the export
    * store nor what the checks read bounds a call to a Postgres that takes a connection and never
    * answers, and this step cannot be cancelled. Past the bound, and on anything thrown, the answer
    * is [[ExportRecheck.Unavailable]]; one that comes later is dropped.
    */
  private def lastChecks(task: ExportTask): IO[Either[ExportOutcome, Unit]] =
    val checked = IO
      .blocking {
        store.heartbeat(task.job.id) match
          case ExportStore.Beat.Gone           => Left(ReplicaLost)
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

    def rows: ArrowReader = qr.rows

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

    /** True when the store took the abort. */
    def abort: IO[Boolean] =
      IO(aborted.set(true)) >> storeCall(store.abort(job.key, id)).flatMap {
        case Right(()) => IO.pure(true)
        case Left(f)   =>
          IO(log.warn(s"export ${job.id}: its upload was not aborted: ${f.text}")).as(false)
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

  /** How many times a job's end is written while the control plane fails the write. */
  private val EndTries = 3

  private val Failed = ExportOutcome.failed("failed", "the export failed; nothing was published")

  private val ReplicaLost =
    ExportOutcome.failed(ExportStore.ReplicaLost, ExportStore.ReplicaLostText)

  /** What a stopped answer and its sink throw to the writer. The run's own outcome says why. */
  private val Stopped = RouterFailure.Cancelled("the export was stopped")
