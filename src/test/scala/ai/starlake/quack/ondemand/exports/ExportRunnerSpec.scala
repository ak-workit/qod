package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.ExportConfig
import ai.starlake.quack.edge.adapter.{QuackWireError, TestArrow}
import ai.starlake.quack.edge.{
  FlightSqlRouter,
  QueryResult,
  RouterFailure,
  StatementStopped,
  StoppableReader
}
import ai.starlake.quack.model.PoolKey
import ai.starlake.quack.ondemand.api.ExecCaller
import ai.starlake.quack.ondemand.auth.TokenRestriction
import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import cats.effect.unsafe.implicits.global
import cats.effect.{Deferred, IO}
import ch.qos.logback.classic.Level
import org.apache.arrow.vector.ipc.ArrowReader
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.collection.mutable
import scala.concurrent.duration.*

class ExportRunnerSpec extends AnyFlatSpec with Matchers:

  private val dest = ExportDestination(
    ExportDestination.newId(),
    "acme",
    "finance",
    "s3://exports/finance/",
    None,
    None,
    None,
    "AKIA",
    "s",
    None,
    900,
    0L,
    0L,
    None
  )

  /** An answer the executor hands out once: `ends` records what the runner did with it at its end,
    * in order (`left`, `close`).
    */
  private final class Served(reader: ArrowReader):
    val rows                         = new StoppableReader(reader)
    private val recorded             = mutable.ListBuffer.empty[String]
    private def say(s: String): Unit = recorded.synchronized { recorded += s; () }
    def ends: List[String]           = recorded.synchronized(recorded.toList)
    val result: QueryResult          = QueryResult(
      rows,
      () => { say("close"); reader.close() },
      "n1",
      1L,
      () => say("left")
    )
    def io: IO[Either[RouterFailure, QueryResult]] = IO(Right(result))

  private final class World(
      answers: List[IO[Either[RouterFailure, QueryResult]]],
      patLive: Option[Boolean] = Some(true),
      heartbeat: FiniteDuration = 50.millis,
      admits: () => Boolean = () => true,
      checkBound: FiniteDuration = 20.seconds,
      writer: Option[ExportWriter] = None
  ):
    val store         = new InMemoryExportStore
    val stored        = new HookedStore(store)
    val objects       = new FakeExportObjectStore
    val hooks         = new HookedObjects(objects)
    val events        = mutable.ArrayBuffer.empty[ExportAudit.Event]
    val calls         = new AtomicInteger(0)
    private val queue = mutable.Queue.from(answers)
    store.insertDestination(dest)
    val job = ExportJob(
      ExportJob.newId(),
      "acme",
      "u-alice",
      "alice",
      Some("pat-1"),
      Some(dest.id),
      dest.name,
      "sales",
      "bi",
      "SELECT 1",
      ExportFormat.Csv,
      false,
      ExportStatus.Running,
      1,
      "s3://exports/finance/alice/x.csv",
      None,
      None,
      None,
      None,
      None,
      false,
      0L,
      0L,
      None
    )
    store.insertJob(job)
    private val recheck =
      new ExportRecheck(_ => true, _ => patLive, _ => true, _ => true, store.destinationById)
    val runner = new ExportRunner(
      store = stored,
      execute = (_, _, _) => IO.defer { calls.incrementAndGet(); queue.dequeue() },
      objectStore = _ => hooks,
      writer = writer.getOrElse(new ManagerExportWriter(Files.createTempDirectory("qod-runner"))),
      recheck = recheck,
      audit = new ExportAudit(e => events.synchronized { events += e; () }),
      poolAdmits = (_, _) => admits(),
      heartbeat = heartbeat,
      retryPause = 10.millis,
      checkBound = checkBound
    )
    def task(
        limit: Option[FiniteDuration] = None,
        format: ExportFormat = ExportFormat.Csv,
        maxBytes: Long = 1L << 30,
        maxRows: Option[Long] = None
    ) = ExportTask(
      job,
      dest,
      ExecCaller(
        "export-" + job.id,
        "alice",
        TokenRestriction.Unrestricted,
        superuserAdmissible = false
      ),
      PoolKey("acme", "sales", "bi"),
      ExportCredential.Pat("pat-1"),
      ExportWriter.Plan(format, false, maxBytes, maxRows),
      limit
    )
    def row: ExportJob            = store.job(job.id).get
    def actions: List[String]     = events.synchronized(events.map(_.action).toList)
    def called(name: String): Int = objects.synchronized(objects.calls.count(_ == name))
    def reap(): Unit              =
      store.age(job.id, 120000)
      store.reapSilent(60)
      ()

    /** The task run to its end. A run that hangs fails the test. */
    def run(t: ExportTask = task(), stop: IO[ExportOutcome] = IO.never): ExportOutcome =
      ended(runner.run(t, stop))

    /** The task run to its end, `during` running beside it with its local stop signal. */
    def stoppedBy(t: ExportTask = task())(
        during: Deferred[IO, ExportOutcome] => IO[Unit]
    ): ExportOutcome =
      ended(
        for
          stop  <- Deferred[IO, ExportOutcome]
          fiber <- runner.run(t, stop.get).start
          _     <- during(stop)
          out   <- fiber.joinWithNever
        yield out
      )

  private def ended[A](io: IO[A], within: FiniteDuration = 60.seconds): A =
    io.unsafeRunTimed(within).getOrElse(fail(s"the run did not end within $within"))

  private def await(
      latch: CountDownLatch,
      what: String,
      within: FiniteDuration = 20.seconds
  ): Unit =
    if !latch.await(within.toMillis, TimeUnit.MILLISECONDS) then
      throw new IllegalStateException(s"$what: no signal")

  private def awaiting(latch: CountDownLatch, what: String): IO[Unit] =
    IO.blocking(await(latch, what))

  /** Whether `cond` held within `within`. */
  private def eventually(within: FiniteDuration)(cond: => Boolean): Boolean =
    val until = System.nanoTime() + within.toNanos
    var held  = cond
    while !held && System.nanoTime() < until do
      Thread.sleep(5)
      held = cond
    held

  private def served(sql: String) = new Served(TestArrow.readerFor(sql))

  private def rows(sql: String) = IO.defer(served(sql).io)

  /** An answer whose first batch arrives and whose next read fails as a cut node stream. */
  private def cut(sql: String): Served =
    new Served(
      new FailingReader(TestArrow.readerFor(sql), QuackWireError.Transient("connection reset"))
    )

  /** An answer that never ends: a batch every 50 ms until it is stopped. `reading` opens once the
    * second batch is asked for.
    */
  private def endless(reading: CountDownLatch = new CountDownLatch(1)): Served =
    new Served(new SlowReader(TestArrow.readerFor("SELECT 1 AS x"), reading))

  private def refused(f: RouterFailure): IO[Either[RouterFailure, QueryResult]] = IO(Left(f))

  private val NoNode = RouterFailure.Unavailable("no routable node")

  "run" should "publish the whole result and record it" in {
    val answer = served("SELECT i FROM range(0, 3) t(i)")
    val w      = new World(List(answer.io))
    w.run() shouldBe ExportOutcome.published(3, 12)
    w.objects.text(w.job.key) shouldBe "i\r\n0\r\n1\r\n2\r\n"
    (w.row.status, w.row.rowCount, w.row.byteCount) shouldBe
      (ExportStatus.Succeeded, Some(3L), Some(12L))
    w.actions shouldBe List("export.finish")
    w.called("abort") shouldBe 0
    answer.ends shouldBe List("close")
  }

  it should "publish nothing when the last check fails, and abort the upload" in {
    val answer = served("SELECT 1 AS x")
    val w      = new World(List(answer.io), patLive = Some(false))
    w.run().errorCode shouldBe Some("credential_ended")
    w.objects.completed shouldBe empty
    w.objects.aborted.size shouldBe 1
    w.actions shouldBe List("export.fail")
    answer.ends shouldBe List("close")
  }

  it should "answer a router refusal without a retry" in {
    val w = new World(List(refused(RouterFailure.AccessDenied("access denied: QoD: no grant"))))
    val o = w.run()
    (o.status, o.errorCode) shouldBe (ExportStatus.Failed, Some("refused"))
    w.calls.get shouldBe 1
    w.objects.started shouldBe empty
  }

  it should "run once more after a cut stream, then publish" in {
    val answer = cut("SELECT i FROM range(0, 5000) t(i)")
    val w      = new World(List(answer.io, rows("SELECT 1 AS x")))
    w.run().status shouldBe ExportStatus.Succeeded
    w.calls.get shouldBe 2
    w.row.tries shouldBe 2
    w.objects.aborted.size shouldBe 1
    w.objects.text(w.job.key) shouldBe "x\r\n1\r\n"
    // The node broke: the statement failed on its own, and nobody left it.
    answer.ends shouldBe List("close")
  }

  it should "fail after a second transient failure" in {
    val w = new World(List(refused(NoNode), refused(NoNode)))
    val o = w.run()
    (o.status, o.errorCode) shouldBe (ExportStatus.Failed, Some("unavailable"))
    w.calls.get shouldBe 2
  }

  it should "end killed when the statement was killed before it answered" in {
    val w = new World(List(refused(RouterFailure.AccessDenied(FlightSqlRouter.KilledReason))))
    w.run().status shouldBe ExportStatus.Killed
    w.calls.get shouldBe 1
  }

  it should "end killed when the statement is killed while its answer is read" in {
    val reading = new CountDownLatch(1)
    val answer  = endless(reading)
    val w       = new World(List(answer.io))
    w.stoppedBy()(_ =>
      awaiting(reading, "the first batch") >> IO.blocking {
        answer.rows.stop(RouterFailure.AccessDenied(FlightSqlRouter.KilledReason))
        ()
      }
    ).status shouldBe ExportStatus.Killed
    w.calls.get shouldBe 1
    w.objects.aborted.size shouldBe 1
  }

  it should "stop at the time limit, abort the upload and not retry" in {
    val answer = endless()
    val w      = new World(List(answer.io))
    w.run(w.task(limit = Some(300.millis))).errorCode shouldBe Some("timeout")
    w.calls.get shouldBe 1
    w.objects.completed shouldBe empty
    w.objects.aborted.size shouldBe 1
    answer.ends shouldBe List("left", "close")
  }

  it should "end cancelled on the local stop signal" in {
    val reading = new CountDownLatch(1)
    val answer  = endless(reading)
    val w       = new World(List(answer.io))
    w.stoppedBy()(stop =>
      awaiting(reading, "the first batch") >> stop.complete(ExportOutcome.Cancelled).void
    ) shouldBe ExportOutcome.Cancelled
    w.row.status shouldBe ExportStatus.Cancelled
    w.objects.aborted.size shouldBe 1
    w.actions shouldBe List("export.fail")
    answer.ends shouldBe List("left", "close")
  }

  it should "end cancelled when another replica asks, through the heartbeat" in {
    val reading = new CountDownLatch(1)
    val w       = new World(List(endless(reading).io))
    w.stoppedBy()(_ =>
      awaiting(reading, "the first batch") >> IO { w.store.requestCancel(w.job.id); () }
    ).status shouldBe ExportStatus.Cancelled
    w.objects.aborted.size shouldBe 1
  }

  it should "stop when the sweep reaped the job, and leave its audit to the sweep" in {
    val reading = new CountDownLatch(1)
    val w       = new World(List(endless(reading).io))
    w.stoppedBy()(_ => awaiting(reading, "the first batch") >> IO(w.reap())).errorCode shouldBe
      Some("replica_lost")
    w.row.errorCode shouldBe Some("replica_lost")
    w.objects.aborted.size shouldBe 1
    w.actions shouldBe empty
  }

  it should "answer a store refusal of a part without a retry" in {
    val answer = served("SELECT 1 AS x")
    val w      = new World(List(answer.io))
    w.objects.failPart = Some(StoreFailure(Some(403), transient = false))
    val o = w.run()
    (o.errorCode, o.error.exists(_.contains("403"))) shouldBe (Some("store_failed"), true)
    w.calls.get shouldBe 1
    w.objects.aborted.size shouldBe 1
    answer.ends shouldBe List("close")
  }

  it should "fail over the size limit without a retry" in {
    val answer = served("SELECT i FROM range(0, 100000) t(i)")
    val w      = new World(List(answer.io))
    w.run(w.task(maxBytes = 1024)).errorCode shouldBe Some("too_large")
    w.calls.get shouldBe 1
    w.objects.completed shouldBe empty
    answer.ends shouldBe List("left", "close")
  }

  it should "name the size limit when the Parquet writer stops the answer for it" in {
    val answer = served("SELECT i, md5(i::VARCHAR) AS h FROM range(0, 200000) t(i)")
    val w      = new World(List(answer.io))
    val o      = w.run(w.task(format = ExportFormat.Parquet, maxBytes = 1024))
    o.errorCode shouldBe Some("too_large")
    w.calls.get shouldBe 1
    w.objects.completed shouldBe empty
  }

  // C1: a stop once the answer was read to its end, the upload still running.

  /** A run of a writer that reads the whole answer, then uploads three full parts, the first of
    * which waits until the sink was stopped (3 s at most, so that a sink nothing stops shows as
    * parts uploaded).
    */
  private def stoppedDuringUpload(limit: Option[FiniteDuration])(
      stopping: Deferred[IO, ExportOutcome] => IO[Unit]
  ): (World, Served, ExportOutcome) =
    val writer = new CopyingWriter(parts = 3)
    val answer = served("SELECT 1 AS x")
    val w      = new World(List(answer.io), writer = Some(writer))
    val inPart = new CountDownLatch(1)
    w.hooks.onPart = () =>
      if inPart.getCount > 0 then
        inPart.countDown()
        eventually(3.seconds)(writer.sink.stoppedWith.isDefined)
        ()
    val o = w.stoppedBy(w.task(limit = limit))(stop =>
      awaiting(inPart, "the first part") >> stopping(stop)
    )
    (w, answer, o)

  it should "stop an upload after the part in flight when it is cancelled" in {
    val (w, answer, o) = stoppedDuringUpload(None)(_.complete(ExportOutcome.Cancelled).void)
    o shouldBe ExportOutcome.Cancelled
    w.called("part") shouldBe 1
    w.called("complete") shouldBe 0
    w.objects.aborted.size shouldBe 1
    answer.ends shouldBe List("close")
  }

  it should "stop an upload after the part in flight at the time limit" in {
    val (w, _, o) = stoppedDuringUpload(Some(1.second))(_ => IO.unit)
    o.errorCode shouldBe Some("timeout")
    w.called("part") shouldBe 1
    w.called("complete") shouldBe 0
    w.objects.aborted.size shouldBe 1
  }

  /** A run asked to stop by `stopping` during its only part, and whether its heartbeat went on
    * until that part was over.
    */
  private def beatsDuringStop(
      stopping: (World, Deferred[IO, ExportOutcome]) => IO[Unit]
  ): (Boolean, ExportOutcome) =
    val w            = new World(List(rows("SELECT 1 AS x")), heartbeat = 10.millis)
    val inPart       = new CountDownLatch(1)
    val go           = new CountDownLatch(1)
    @volatile var on = false
    w.hooks.onPart = () => { inPart.countDown(); await(go, "the part's release") }
    val o = w.stoppedBy() { stop =>
      for
        _ <- awaiting(inPart, "the part")
        _ <- stopping(w, stop)
        // Past the stop by far: the heartbeat has ended if it ends with it.
        _    <- IO.sleep(200.millis)
        from <- IO(w.stored.beats.get)
        _    <- IO.blocking { on = eventually(5.seconds)(w.stored.beats.get >= from + 3) }
        _    <- IO(go.countDown())
      yield ()
    }
    (on, o)

  it should "keep the job's heartbeat while a local stop waits for the part in flight" in {
    beatsDuringStop((_, stop) => stop.complete(ExportOutcome.Cancelled).void) shouldBe
      (true, ExportOutcome.Cancelled)
  }

  it should "keep the job's heartbeat while another replica's cancel waits for that part" in {
    beatsDuringStop((w, _) => IO { w.store.requestCancel(w.job.id); () }) shouldBe
      (true, ExportOutcome.Cancelled)
  }

  // C2: every open answer is closed.

  it should "close the answer a cancel meets as it is handed over" in {
    val answer = served("SELECT 1 AS x")
    var stop   = Option.empty[Deferred[IO, ExportOutcome]]
    // The cancel is asked for and reaches the attempt while the executor's last step still runs, so
    // it takes effect right after the answer was handed over. One thunk: a cancel seen before it
    // would end the attempt with no answer at all.
    val handing: IO[Either[RouterFailure, QueryResult]] = IO.blocking {
      stop.get.complete(ExportOutcome.Cancelled).unsafeRunSync()
      Thread.sleep(300)
      Right(answer.result)
    }
    val w = new World(List(handing))
    val o = ended(
      for
        s   <- Deferred[IO, ExportOutcome]
        _   <- IO { stop = Some(s) }
        out <- w.runner.run(w.task(), s.get)
      yield out
    )
    o shouldBe ExportOutcome.Cancelled
    answer.ends shouldBe List("left", "close")
    w.called("start") shouldBe 0
  }

  it should "abort an upload a cancel meets as the store starts it, and close the answer" in {
    val answer  = served("SELECT 1 AS x")
    val w       = new World(List(answer.io))
    val started = new CountDownLatch(1)
    w.hooks.onStarted = () => { started.countDown(); Thread.sleep(300) }
    w.stoppedBy()(stop =>
      awaiting(started, "the upload's start") >> stop.complete(ExportOutcome.Cancelled).void
    ) shouldBe ExportOutcome.Cancelled
    w.objects.aborted.size shouldBe 1
    w.called("part") shouldBe 0
    answer.ends shouldBe List("left", "close")
  }

  // C3: an answer left before its end has a row of its own in history.

  it should "record an answer the store's refusal left unread, and close it" in {
    val answer = served("SELECT 1 AS x")
    val w      = new World(List(answer.io))
    w.objects.failStart = Some(StoreFailure(Some(403), transient = false))
    w.run().errorCode shouldBe Some("store_failed")
    w.called("abort") shouldBe 0
    answer.ends shouldBe List("left", "close")
  }

  it should "record an answer the row limit left, and close it" in {
    val answer = served("SELECT i FROM range(0, 5000) t(i)")
    val w      = new World(List(answer.io))
    w.run(w.task(maxRows = Some(10L))).errorCode shouldBe Some("too_many_rows")
    answer.ends shouldBe List("left", "close")
  }

  it should "close an answer whose end cannot be recorded in history" in {
    val answer  = served("SELECT i FROM range(0, 5000) t(i)")
    val failing = answer.result.copy(left = () => throw new IllegalStateException("down"))
    val w       = new World(List(IO(Right(failing))))
    val (o, _)  = logged(w.run(w.task(maxRows = Some(10L))))
    o.errorCode shouldBe Some("too_many_rows")
    answer.ends shouldBe List("close")
  }

  // C4: nothing is published for a job that no longer runs, or that someone asked to cancel.
  // The heartbeat is an hour apart, so only the publish step's own beat can see it.

  it should "publish nothing for a job the sweep reaped since the last heartbeat" in {
    val w = new World(List(rows("SELECT 1 AS x")), heartbeat = 1.hour)
    w.hooks.onPart = () => w.reap()
    w.run().errorCode shouldBe Some("replica_lost")
    w.called("complete") shouldBe 0
    w.objects.aborted.size shouldBe 1
    w.actions shouldBe empty
  }

  it should "publish nothing for a job asked to cancel since the last heartbeat" in {
    val w = new World(List(rows("SELECT 1 AS x")), heartbeat = 1.hour)
    w.hooks.onPart = () => { w.store.requestCancel(w.job.id); () }
    w.run() shouldBe ExportOutcome.Cancelled
    w.called("complete") shouldBe 0
    w.objects.aborted.size shouldBe 1
    w.row.status shouldBe ExportStatus.Cancelled
  }

  it should "publish nothing when that last heartbeat cannot be read" in {
    val w = new World(List(rows("SELECT 1 AS x")), heartbeat = 1.hour)
    w.stored.onHeartbeat = () => throw new IllegalStateException("control plane down")
    val (o, _) = logged(w.run())
    o shouldBe ExportRecheck.Unavailable
    w.called("complete") shouldBe 0
    w.objects.aborted.size shouldBe 1
  }

  it should "go no further when the job ended before its upload was recorded" in {
    val answer = served("SELECT 1 AS x")
    val w      = new World(List(answer.io), heartbeat = 1.hour)
    w.hooks.onStarted = () => w.reap()
    w.run().errorCode shouldBe Some("replica_lost")
    w.called("part") shouldBe 0
    w.objects.aborted.size shouldBe 1
    answer.ends shouldBe List("left", "close")
  }

  it should "not run once more when the job ended meanwhile" in {
    lazy val w: World = new World(
      List(IO { w.reap(); Left(NoNode) }, rows("SELECT 1 AS x")),
      heartbeat = 1.hour
    )
    w.run().errorCode shouldBe Some("replica_lost")
    w.calls.get shouldBe 1
    w.objects.started shouldBe empty
  }

  it should "log what its writer threw, and tell the caller none of it" in {
    val failing = new ExportWriter:
      def write(
          plan: ExportWriter.Plan,
          reader: ArrowReader,
          sink: MultipartSink
      ): ExportWriter.Written = throw new java.io.IOException("/tmp/qod-export-1/x: disk full")
    val w          = new World(List(rows("SELECT 1 AS x")), writer = Some(failing))
    val (o, lines) = logged(w.run())
    o.errorCode shouldBe Some("failed")
    o.error.exists(_.contains("disk")) shouldBe false
    w.calls.get shouldBe 1
    w.objects.aborted.size shouldBe 1
    val errors = lines.filter(_.getLevel == Level.ERROR)
    errors.map(e =>
      (e.getFormattedMessage.contains(w.job.id), e.getThrowableProxy.getMessage)
    ) shouldBe
      List((true, "/tmp/qod-export-1/x: disk full"))
  }

  // C5: a completion whose answer was lost.

  it should "run once more when the store failed the completion and the upload was still open" in {
    val w = new World(List(rows("SELECT 1 AS x"), rows("SELECT 2 AS x")))
    w.objects.failComplete = Some(StoreFailure(Some(503), transient = true))
    w.hooks.onAbort = () => w.objects.failComplete = None
    w.run().status shouldBe ExportStatus.Succeeded
    w.calls.get shouldBe 2
    w.called("abort") shouldBe 1
    w.objects.text(w.job.key) shouldBe "x\r\n2\r\n"
  }

  it should "fail when the store refused the completion and the upload was still open" in {
    val w = new World(List(rows("SELECT 1 AS x")))
    w.objects.failComplete = Some(StoreFailure(Some(403), transient = false))
    w.run().errorCode shouldBe Some("store_failed")
    w.calls.get shouldBe 1
    w.called("abort") shouldBe 1
  }

  private val Unknown =
    "the object store did not confirm the export's last step; the file may be at its destination"

  it should "say it does not know when neither the completion nor the abort is confirmed" in {
    val w = new World(List(rows("SELECT 1 AS x"), rows("SELECT 1 AS x")))
    w.objects.failComplete = Some(StoreFailure(None, transient = true))
    w.objects.failAbort = Some(StoreFailure(Some(404), transient = false))
    val (o, _) = logged(w.run())
    (o.status, o.errorCode, o.error) shouldBe
      (ExportStatus.Failed, Some("publish_unknown"), Some(Unknown))
    w.calls.get shouldBe 1
    w.called("abort") shouldBe 1
    w.row.errorCode shouldBe Some("publish_unknown")
    w.actions shouldBe List("export.fail")
  }

  /** A run cancelled while the store completes its upload, `completing` held 300 ms so that the
    * cancel is seen first.
    */
  private def cancelledDuringCompletion(w: World): ExportOutcome =
    val completing = new CountDownLatch(1)
    w.hooks.onComplete = () => { completing.countDown(); Thread.sleep(300) }
    w.stoppedBy()(stop =>
      awaiting(completing, "the completion") >> stop.complete(ExportOutcome.Cancelled).void
    )

  it should "never say that nothing was published when a cancel meets an unknown end" in {
    val w = new World(List(rows("SELECT 1 AS x")))
    w.objects.failComplete = Some(StoreFailure(None, transient = true))
    w.objects.failAbort = Some(StoreFailure(Some(404), transient = false))
    val (o, _) = logged(cancelledDuringCompletion(w))
    o.errorCode shouldBe Some("publish_unknown")
    w.row.errorCode shouldBe Some("publish_unknown")
    w.called("abort") shouldBe 1
  }

  it should "record a published export whatever came while the store completed it" in {
    val w = new World(List(rows("SELECT 1 AS x")))
    cancelledDuringCompletion(w).status shouldBe ExportStatus.Succeeded
    w.row.status shouldBe ExportStatus.Succeeded
    w.actions shouldBe List("export.finish")
    w.called("abort") shouldBe 0
  }

  // C7: the end is recorded over a short outage, and audited by whoever recorded it.

  private def logged[A](body: => A) = LogCapture.logged(classOf[ExportRunner].getName)(body)

  it should "record the end over a short outage of the control plane" in {
    val w     = new World(List(rows("SELECT 1 AS x")))
    val tries = new AtomicInteger(0)
    w.stored.onFinish =
      () => if tries.incrementAndGet() < 3 then throw new IllegalStateException("down")
    val (o, lines) = logged(w.run())
    o.status shouldBe ExportStatus.Succeeded
    tries.get shouldBe 3
    w.row.status shouldBe ExportStatus.Succeeded
    w.actions shouldBe List("export.finish")
    lines.filter(_.getLevel == Level.ERROR) shouldBe empty
  }

  it should "say in the log that a published export's end could not be recorded" in {
    val w     = new World(List(rows("SELECT 1 AS x")))
    val tries = new AtomicInteger(0)
    w.stored.onFinish = () => { tries.incrementAndGet(); throw new IllegalStateException("down") }
    val (o, lines) = logged(w.run())
    o.status shouldBe ExportStatus.Succeeded
    tries.get shouldBe 3
    val errors = lines.filter(_.getLevel == Level.ERROR).map(_.getFormattedMessage)
    errors.size shouldBe 1
    errors.head should include(w.job.id)
    w.actions shouldBe empty
  }

  it should "leave the audit to the sweep that ended the job, and say it was published" in {
    val w = new World(List(rows("SELECT 1 AS x")), heartbeat = 1.hour)
    w.hooks.onComplete = () => w.reap()
    val (o, lines) = logged(w.run())
    o.status shouldBe ExportStatus.Succeeded
    w.row.errorCode shouldBe Some("replica_lost")
    w.actions shouldBe empty
    val errors = lines.filter(_.getLevel == Level.ERROR).map(_.getFormattedMessage)
    errors.size shouldBe 1
    errors.head should include(w.job.id)
  }

  // C9, C10, C12: the last checks.

  it should "publish nothing when a last check is interrupted, and abort" in {
    val w = new World(
      List(rows("SELECT 1 AS x")),
      admits = () => throw new InterruptedException("interrupted")
    )
    val (o, _) = logged(w.run())
    o shouldBe ExportRecheck.Unavailable
    w.called("complete") shouldBe 0
    w.objects.aborted.size shouldBe 1
  }

  it should "abort with a clear interrupt flag, whatever the last checks left" in {
    @volatile var flagged = false
    val w                 = new World(
      List(rows("SELECT 1 AS x")),
      admits = () => {
        Thread.currentThread().interrupt()
        throw new IllegalStateException("the call was interrupted")
      }
    )
    w.hooks.onAbort = () => flagged = Thread.currentThread().isInterrupted
    w.run() shouldBe ExportRecheck.Unavailable
    w.objects.aborted.size shouldBe 1
    flagged shouldBe false
  }

  it should "abort with a clear interrupt flag after a completion that left it set" in {
    @volatile var flagged = false
    val w                 = new World(List(rows("SELECT 1 AS x")))
    w.objects.failComplete = Some(StoreFailure(None, transient = false))
    // The abort follows on the same thread, so the flag is still set unless the runner clears it.
    w.hooks.onComplete = () => Thread.currentThread().interrupt()
    w.hooks.onAbort = () => flagged = Thread.currentThread().isInterrupted
    w.run().errorCode shouldBe Some("store_failed")
    w.objects.aborted.size shouldBe 1
    flagged shouldBe false
  }

  /** `w`'s run while a last check waits for `go`, which opens once the run ended, or after 10 s:
    * the check itself waits far longer, so only a bound of the runner's own ends the run before.
    */
  private def endedBefore(go: CountDownLatch)(w: World): ExportOutcome =
    try ended(w.runner.run(w.task(), IO.never), within = 10.seconds)
    finally go.countDown()

  it should "give up on last checks that do not answer, and never publish on a late answer" in {
    val go   = new CountDownLatch(1)
    val late = new CountDownLatch(1)
    val w    = new World(
      List(rows("SELECT 1 AS x")),
      admits = () => { await(go, "the late answer", 60.seconds); late.countDown(); true },
      checkBound = 200.millis
    )
    endedBefore(go)(w) shouldBe ExportRecheck.Unavailable
    w.objects.aborted.size shouldBe 1
    w.row.errorCode shouldBe Some("check_unavailable")
    await(late, "the check's end")
    eventually(300.millis)(w.called("complete") > 0) shouldBe false
    w.called("abort") shouldBe 1
  }

  it should "give up on a last heartbeat that does not answer" in {
    val go = new CountDownLatch(1)
    val w  = new World(
      List(rows("SELECT 1 AS x")),
      heartbeat = 1.hour,
      checkBound = 200.millis
    )
    w.stored.onHeartbeat = () => await(go, "the late answer", 60.seconds)
    endedBefore(go)(w) shouldBe ExportRecheck.Unavailable
    eventually(300.millis)(w.called("complete") > 0) shouldBe false
    w.objects.aborted.size shouldBe 1
  }

  it should "record the job's end when the run itself is cancelled" in {
    val reading = new CountDownLatch(1)
    val answer  = endless(reading)
    val w       = new World(List(answer.io))
    ended(
      w.runner
        .run(w.task(), IO.never)
        .start
        .flatMap(f => awaiting(reading, "the first batch") >> f.cancel)
    )
    w.row.errorCode shouldBe Some("manager_stopped")
    w.objects.aborted.size shouldBe 1
    answer.ends shouldBe List("left", "close")
  }

  // Failure classes.

  private def code(t: TryOutcome): Option[String] = t match
    case TryOutcome.Ended(o)        => o.errorCode
    case TryOutcome.Retry(_)        => Some("retry")
    case TryOutcome.Published(_, _) => None

  private def text(t: TryOutcome): String = t match
    case TryOutcome.Ended(o)        => o.error.getOrElse("")
    case TryOutcome.Retry(r)        => r
    case TryOutcome.Published(_, _) => ""

  "ExportFailures" should "retry only a node or store failure that may not repeat" in {
    import ExportFailures.*
    code(ofRouter(NoNode)) shouldBe Some("retry")
    code(ofRouter(RouterFailure.Unavailable("authorization service unavailable: x"))) shouldBe
      Some("unavailable")
    code(ofRouter(RouterFailure.TimedOut("x"))) shouldBe Some("timeout")
    code(ofRouter(RouterFailure.AccessDenied("no", Some("{}")))) shouldBe Some("refused")
    code(ofRouter(RouterFailure.BadRequest("no"))) shouldBe Some("failed")
    code(ofStore(StoreFailure(Some(503), transient = true))) shouldBe Some("retry")
    code(ofStore(StoreFailure(Some(403), transient = false))) shouldBe Some("store_failed")
    code(ofThrown(new RuntimeException(QuackWireError.Transient("cut")))) shouldBe Some("retry")
    code(ofThrown(new java.io.IOException("No space left on device"))) shouldBe Some("failed")
    code(ofThrown(StatementStopped(RouterFailure.TimedOut("x")))) shouldBe Some("timeout")
    code(ofThrown(ExportLimitExceeded.tooLarge(1))) shouldBe Some("too_large")
  }

  it should "quote neither the statement, a NUL nor what a writer threw" in {
    import ExportFailures.*
    val node = "Binder Error: no column\u0000 a\n\nLINE 1: SELECT a FROM t\n               ^"
    text(ofRouter(RouterFailure.BadRequest(node))) shouldBe "Binder Error: no column a"
    text(ofThrown(new RuntimeException("/tmp/qod-export-1/x: disk full"))) should not include "tmp"
  }

  // The audit.

  "ExportAudit" should "record an end under its credential's id, a grant's too, in known words" in {
    val telemetry = new RecordingTelemetryStore
    val audit     = ExportAudit.over(new AuditRecorder(telemetry, _ => None))
    val w         = new World(Nil)
    val grant     = "oag-" + "a" * 32
    audit.started(w.job)
    audit.finished(w.job.copy(patId = Some(grant)), ExportOutcome.published(3, 12))
    audit.finished(w.job, ExportOutcome.Cancelled)
    telemetry.events.map(e => (e.family, e.action, e.outcome, e.patId)).toList shouldBe List(
      ("data-export", "export.start", "ok", Some("pat-1")),
      ("data-export", "export.finish", "ok", Some(grant)),
      ("data-export", "export.fail", "error", Some("pat-1"))
    )
    val finished = telemetry.events(1)
    (finished.actor, finished.tenant, finished.target) shouldBe
      ("alice", Some("acme"), Some(w.job.id))
    finished.detail shouldBe Map(
      "export"      -> w.job.id,
      "destination" -> "finance",
      "location"    -> w.job.location,
      "format"      -> "csv",
      "database"    -> "sales",
      "pool"        -> "bi",
      "status"      -> "succeeded",
      "rows"        -> "3",
      "bytes"       -> "12"
    )
    val cancelled = telemetry.events(2).detail
    (cancelled("status"), cancelled("reason")) shouldBe ("cancelled", "cancelled")
  }

  it should "record a destination's change as every other tenant setting" in {
    val telemetry = new RecordingTelemetryStore
    ExportAudit
      .over(new AuditRecorder(telemetry, _ => None))
      .destination("root", None, "tenant.export-destination.add", "ok", "acme", "finance")
    telemetry.events.map(e => (e.family, e.action, e.target)).toList shouldBe
      List(("control-plane", "tenant.export-destination.add", Some("finance")))
  }

/** Reads the answer to its end, then uploads `parts` full parts, as the Parquet writer copies its
  * finished file.
  */
private final class CopyingWriter(parts: Int) extends ExportWriter:
  @volatile var sink: MultipartSink = null
  def write(
      plan: ExportWriter.Plan,
      reader: ArrowReader,
      into: MultipartSink
  ): ExportWriter.Written =
    sink = into
    while reader.loadNextBatch() do ()
    val part = new Array[Byte](ExportConfig.PartBytes)
    (1 to parts).foreach(_ => into.write(part))
    val uploaded = into.finish()
    ExportWriter.Written(1, into.bytes, uploaded)

/** `inner` with a hook run by the calls a job's end depends on, before each (a hook that throws is
  * the control plane failing the call), and a count of the heartbeats.
  */
private final class HookedStore(inner: InMemoryExportStore) extends ExportStore:
  export inner.{finishJob as _, heartbeat as _, *}
  @volatile var onHeartbeat: () => Unit       = () => ()
  @volatile var onFinish: () => Unit          = () => ()
  val beats                                   = new AtomicInteger(0)
  def heartbeat(id: String): ExportStore.Beat =
    beats.incrementAndGet()
    onHeartbeat()
    inner.heartbeat(id)
  def finishJob(id: String, outcome: ExportOutcome): Boolean =
    onFinish()
    inner.finishJob(id, outcome)

/** `inner` with a hook run after an upload is started and before each other call of it. */
private final class HookedObjects(inner: FakeExportObjectStore) extends ExportObjectStore:
  @volatile var onStarted: () => Unit                  = () => ()
  @volatile var onPart: () => Unit                     = () => ()
  @volatile var onComplete: () => Unit                 = () => ()
  @volatile var onAbort: () => Unit                    = () => ()
  def start(key: String): Either[StoreFailure, String] =
    val r = inner.start(key)
    onStarted()
    r
  def part(
      key: String,
      uploadId: String,
      number: Int,
      bytes: Array[Byte],
      length: Int
  ): Either[StoreFailure, UploadedPart] =
    onPart()
    inner.part(key, uploadId, number, bytes, length)
  def complete(
      key: String,
      uploadId: String,
      parts: List[UploadedPart]
  ): Either[StoreFailure, Unit] =
    onComplete()
    inner.complete(key, uploadId, parts)
  def abort(key: String, uploadId: String): Either[StoreFailure, Unit] =
    onAbort()
    inner.abort(key, uploadId)
  def link(key: String, seconds: Int): String = inner.link(key, seconds)
  def close(): Unit                           = inner.close()

/** Serves `inner`'s first batch again every 50 ms, without end, as a slow node stream does.
  * `reading` opens once a second batch is asked for.
  */
private final class SlowReader(inner: ArrowReader, reading: CountDownLatch)
    extends ArrowReader(new org.apache.arrow.memory.RootAllocator(0L)):
  private var loaded                    = false
  override def loadNextBatch(): Boolean =
    if loaded then
      reading.countDown()
      Thread.sleep(50)
    else loaded = inner.loadNextBatch()
    true
  override def getVectorSchemaRoot               = inner.getVectorSchemaRoot
  override def getDictionaryVectors              = inner.getDictionaryVectors
  override def lookup(id: Long)                  = inner.lookup(id)
  override def getDictionaryIds                  = inner.getDictionaryIds
  override def bytesRead(): Long                 = 0L
  override protected def closeReadSource(): Unit = inner.close()
  override protected def readSchema()            = inner.getVectorSchemaRoot.getSchema

/** Serves `inner`'s first batch, then throws `failure`, as a node stream cut short does. */
private final class FailingReader(inner: ArrowReader, failure: Throwable)
    extends ArrowReader(new org.apache.arrow.memory.RootAllocator(0L)):
  private var served                    = false
  override def loadNextBatch(): Boolean =
    if served then throw failure
    served = true
    inner.loadNextBatch()
  override def getVectorSchemaRoot               = inner.getVectorSchemaRoot
  override def getDictionaryVectors              = inner.getDictionaryVectors
  override def lookup(id: Long)                  = inner.lookup(id)
  override def getDictionaryIds                  = inner.getDictionaryIds
  override def bytesRead(): Long                 = 0L
  override protected def closeReadSource(): Unit = inner.close()
  override protected def readSchema()            = inner.getVectorSchemaRoot.getSchema
