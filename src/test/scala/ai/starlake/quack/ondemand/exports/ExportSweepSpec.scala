package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import ch.qos.logback.classic.Level
import ch.qos.logback.classic.spi.ILoggingEvent
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger}
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.collection.mutable
import scala.concurrent.duration.*

class ExportSweepSpec extends AnyFlatSpec with Matchers:

  /** What a failure's own text holds, which no log line may repeat. */
  private val Quoted = "bucket policy of AKIA-quoted"

  private def broken(): Nothing = throw new IllegalStateException(Quoted)

  /** A destination's client: `onAbort` runs before the abort of the store behind it, `onClose`
    * after the close.
    */
  private final class Client extends ExportObjectStore:
    val objects                       = new FakeExportObjectStore
    val opened                        = new AtomicInteger(0)
    @volatile var onAbort: () => Unit = () => ()
    @volatile var onClose: () => Unit = () => ()
    export objects.{complete, exists, link, part, start}
    def abort(key: String, uploadId: String): Either[StoreFailure, Unit] =
      onAbort()
      objects.abort(key, uploadId)
    def close(): Unit =
      objects.close()
      onClose()
    def calls: List[String] = objects.synchronized(objects.calls.toList)

  /** A store call that hangs until `go` opens. As a read on a socket, it does not heed an
    * interrupt, which `interrupted` records.
    */
  private final class Hang(callers: Int = 1):
    val reached              = new CountDownLatch(callers)
    val interrupted          = new CountDownLatch(1)
    val go                   = new CountDownLatch(1)
    val running, most, calls = new AtomicInteger(0)
    def apply(): Unit        =
      calls.incrementAndGet()
      val now = running.incrementAndGet()
      most.updateAndGet(math.max(_, now))
      reached.countDown()
      val until = System.nanoTime() + 60.seconds.toNanos
      while go.getCount > 0 && System.nanoTime() < until do
        try go.await(1, TimeUnit.SECONDS)
        catch case _: InterruptedException => interrupted.countDown()
      running.decrementAndGet()

  /** A control plane holding one silent export per name of `silent`, each of its own user, at its
    * own destination, with an upload started.
    */
  private final class World(silent: String*):
    val rows                                         = new InMemoryExportStore
    val reaped, purged                               = mutable.ListBuffer.empty[Int]
    val events                                       = mutable.ListBuffer.empty[ExportAudit.Event]
    val clients                                      = silent.map(_ -> new Client).toMap
    @volatile var onPurge: () => Unit                = () => ()
    @volatile var onDestination: String => Unit      = _ => ()
    @volatile var onOpen: String => Unit             = _ => ()
    @volatile var onAudit: ExportAudit.Event => Unit = _ => ()

    private val store: ExportStore = new ExportStore:
      export rows.{age as _, destinationById as _, purgeFinished as _, reapSilent as _, *}
      def reapSilent(silentSec: Int): List[ExportJob] =
        reaped.synchronized(reaped += silentSec)
        rows.reapSilent(silentSec)
      def purgeFinished(keepDays: Int): Int =
        purged.synchronized(purged += keepDays)
        onPurge()
        rows.purgeFinished(keepDays)
      def destinationById(id: String): Option[ExportDestination] =
        val d = rows.destinationById(id)
        d.foreach(x => onDestination(x.name))
        d

    val destinations: Map[String, ExportDestination] = silent.map { name =>
      val d = ExportDestination(
        ExportDestination.newId(),
        "acme",
        name,
        s"s3://exports/$name/",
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
      rows.insertDestination(d) shouldBe ExportStore.Insert.Inserted
      name -> d
    }.toMap

    val jobs: Map[String, ExportJob] = silent.map { name =>
      val j = running(name, name)
      rows.startUpload(j.id, s"up-$name")
      rows.age(j.id, 120000)
      name -> j
    }.toMap

    /** An export of `user` that runs, at `destination`, with no upload yet. */
    def running(user: String, destination: String): ExportJob =
      val d = destinations(destination)
      val j = ExportJob(
        ExportJob.newId(),
        "acme",
        s"u-$user",
        user,
        None,
        Some(d.id),
        d.name,
        "sales",
        "bi",
        "SELECT 1",
        ExportFormat.Csv,
        false,
        ExportStatus.Running,
        1,
        s"${d.location}$user/x.csv",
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
      rows.insertJob(j) shouldBe true
      j

    def once(
        abortBound: FiniteDuration = 30.seconds,
        passBound: FiniteDuration = 2.minutes
    ): IO[Unit] =
      ExportSweep.once(
        store,
        d =>
          onOpen(d.name)
          clients(d.name).opened.incrementAndGet()
          clients(d.name)
        ,
        new ExportAudit(e =>
          onAudit(e)
          events.synchronized { events += e; () }
        ),
        abortBound,
        passBound
      )

    def status(j: ExportJob): Option[ExportStatus] = rows.job(j.id).map(_.status)

    /** The exports audited as failed because their replica was lost, by name, each once. */
    def audited: Set[String] =
      val names = events
        .synchronized(events.toList)
        .filter(e => e.action == "export.fail" && e.detail.get("reason").contains("replica_lost"))
        .map(_.actor)
      names.distinct shouldBe names
      names.toSet

    /** The exports whose upload the store aborted, by name. */
    def aborted: Set[String] = clients.collect {
      case (name, c) if c.objects.aborted.toList == List((jobs(name).key, s"up-$name")) => name
    }.toSet

  private def ended[A](io: IO[A], within: FiniteDuration = 30.seconds): A =
    io.unsafeRunTimed(within).getOrElse(fail(s"it did not end within $within"))

  private def logged[A](body: => A): (A, List[ILoggingEvent]) =
    LogCapture.logged("ai.starlake.quack.ondemand.exports.ExportSweep")(body)

  private def await(latch: CountDownLatch, what: String): Unit =
    withClue(s"$what: ")(latch.await(20, TimeUnit.SECONDS) shouldBe true)

  private def eventually(what: String)(holds: => Boolean): Unit =
    val until = System.nanoTime() + 20.seconds.toNanos
    while !holds && System.nanoTime() < until do Thread.sleep(5)
    withClue(s"$what: ")(holds shouldBe true)

  /** The one WARN about `j`, and no other line about it. */
  private def warned(lines: List[ILoggingEvent], j: ExportJob): String =
    val about = lines.filter(_.getFormattedMessage.contains(j.id))
    about.map(_.getLevel) shouldBe List(Level.WARN)
    about.head.getFormattedMessage

  /** No line repeats a failure's own text, nor says where an export went or with which key. */
  private def sayNothingOfTheStore(lines: List[ILoggingEvent]): Unit =
    lines.foreach { l =>
      val text = l.getFormattedMessage
      Option(l.getThrowableProxy) shouldBe None
      List(Quoted, "s3://", "exports/", "AKIA", "up-").foreach(text should not include _)
    }

  "once" should "fail silent jobs, abort their uploads and audit them" in {
    val w          = new World("ann")
    val alive      = w.running("bob", "ann")
    val (_, lines) = logged(ended(w.once()))
    w.rows.job(w.jobs("ann").id).map(_.errorCode) shouldBe Some(Some("replica_lost"))
    w.status(alive) shouldBe Some(ExportStatus.Running)
    w.aborted shouldBe Set("ann")
    w.clients("ann").calls shouldBe List("abort", "close")
    w.events.map(e => (e.action, e.target, e.detail("status"))).toList shouldBe
      List(("export.fail", w.jobs("ann").id, "failed"))
    w.reaped.toList shouldBe List(60)
    w.purged.toList shouldBe List(30)
    lines shouldBe empty
  }

  it should "open no store for a job that had started no upload" in {
    val w = new World("ann")
    ended(w.once())
    val early = w.running("bob", "ann")
    w.rows.age(early.id, 120000)
    val (_, lines) = logged(ended(w.once()))
    w.status(early) shouldBe Some(ExportStatus.Failed)
    w.audited shouldBe Set("ann", "bob")
    w.clients("ann").opened.get shouldBe 1
    lines shouldBe empty
  }

  // W1: every job is handled by itself.

  it should "audit and abort every other job when one fails" in {
    val w =
      new World("unread", "unopened", "unaborted", "unclosed", "unaudited", "ann", "bob", "cid")
    w.onDestination = name => if name == "unread" then broken()
    w.onOpen = name => if name == "unopened" then broken()
    w.clients("unaborted").onAbort = () => broken()
    w.clients("unclosed").onClose = () => broken()
    w.onAudit = e => if e.actor == "unaudited" then broken()
    val (_, lines) = logged(ended(w.once()))
    w.jobs.values.map(w.status).toSet shouldBe Set(Some(ExportStatus.Failed))
    w.audited shouldBe w.jobs.keySet - "unaudited"
    w.aborted shouldBe Set("unclosed", "unaudited", "ann", "bob", "cid")
    w.purged.toList shouldBe List(30)
    // Every client that was opened is closed, after its last call.
    w.clients.values.map(_.calls).toSet shouldBe Set(Nil, List("close"), List("abort", "close"))
    w.clients.collect { case (n, c) if c.calls.isEmpty => n }.toSet shouldBe
      Set("unread", "unopened")
    w.clients("unaborted").calls shouldBe List("close")
    List("unread", "unopened", "unaborted").foreach { name =>
      warned(lines, w.jobs(name)) should include("java.lang.IllegalStateException")
    }
    lines.filter(_.getLevel == Level.ERROR).map(_.getFormattedMessage) match
      case List(one) =>
        one should (include(w.jobs("unaudited").id) and include("IllegalStateException"))
      case other => fail(s"${other.size} errors")
    lines should have size 4
    sayNothingOfTheStore(lines)
  }

  // W2: what costs nothing first, then the aborts, a few at a time.

  it should "audit every job and delete old records while the aborts hang" in {
    val w    = new World("ann", "bob", "cid", "dan", "eve", "fay")
    val hang = new Hang(callers = 4)
    w.clients.values.foreach(_.onAbort = () => hang())
    val fifth = new CountDownLatch(5)
    w.onOpen = _ => fifth.countDown()
    val pass = w.once().start.unsafeRunSync()
    try
      await(hang.reached, "four aborts")
      w.audited shouldBe w.jobs.keySet
      w.purged.toList shouldBe List(30)
      w.aborted shouldBe empty
      // A fifth one would come at once.
      fifth.await(500, TimeUnit.MILLISECONDS) shouldBe false
    finally hang.go.countDown()
    ended(pass.joinWithNever)
    w.aborted shouldBe w.jobs.keySet
    hang.most.get shouldBe 4
  }

  it should "abort the uploads though the old records could not be deleted" in {
    val w = new World("ann", "bob")
    w.onPurge = () => broken()
    val (_, lines) = logged(ended(w.once()))
    w.purged.toList shouldBe List(30)
    w.audited shouldBe w.jobs.keySet
    w.aborted shouldBe w.jobs.keySet
    lines.map(_.getLevel) shouldBe List(Level.ERROR)
    lines.head.getFormattedMessage should include("IllegalStateException")
    sayNothingOfTheStore(lines)
  }

  // W3: an abort only where the upload is.

  it should "leave an upload whose destination is gone or names another folder" in {
    val w = new World("gone", "moved", "ann")
    w.rows.deleteDestination("acme", "gone").isDefined shouldBe true
    val d = w.destinations("moved")
    w.rows.updateDestination(
      d.copy(location = "s3://exports/elsewhere/", updatedAt = 1L),
      d.updatedAt
    ) shouldBe a[ExportStore.Update.Updated]
    val (_, lines) = logged(ended(w.once()))
    w.audited shouldBe w.jobs.keySet
    w.aborted shouldBe Set("ann")
    w.clients.map((n, c) => n -> c.opened.get) shouldBe Map("gone" -> 0, "moved" -> 0, "ann" -> 1)
    warned(lines, w.jobs("gone")) should include("its destination is gone")
    warned(lines, w.jobs("moved")) should include("its destination names another folder now")
    lines should have size 2
    sayNothingOfTheStore(lines)
  }

  it should "say what a store answered that refused an abort, by its status only" in {
    val w = new World("refused", "silent", "ann")
    w.clients("refused").objects.failAbort = Some(StoreFailure(Some(403), transient = false))
    w.clients("silent").objects.failAbort = Some(StoreFailure(None, transient = true))
    val (_, lines) = logged(ended(w.once()))
    w.audited shouldBe w.jobs.keySet
    w.aborted shouldBe Set("ann")
    warned(lines, w.jobs("refused")) should endWith("the object store answered HTTP 403")
    warned(lines, w.jobs("silent")) should endWith("the object store did not answer")
    w.clients.values.map(_.calls).toSet shouldBe Set(List("abort", "close"))
    lines should have size 2
    sayNothingOfTheStore(lines)
  }

  // W5: a store that hangs holds a pass back only so long.

  it should "interrupt an abort past its bound, and go on without waiting for it" in {
    val w    = new World("hung", "ann")
    val hang = new Hang
    w.clients("hung").onAbort = () => hang()
    try
      val (_, lines) = logged(ended(w.once(abortBound = 1.second)))
      w.audited shouldBe w.jobs.keySet
      w.aborted shouldBe Set("ann")
      warned(lines, w.jobs("hung"))
      lines should have size 1
      sayNothingOfTheStore(lines)
      await(hang.interrupted, "the interrupt")
      // The call still runs: its client is closed after it, not under it.
      hang.running.get shouldBe 1
      w.clients("hung").calls shouldBe empty
    finally hang.go.countDown()
    eventually("closed after its last call")(w.clients("hung").calls == List("abort", "close"))
  }

  it should "close the client of an abort that its interrupt ended" in {
    val w       = new World("hung")
    val reached = new CountDownLatch(1)
    w.clients("hung").onAbort = () =>
      reached.countDown()
      new CountDownLatch(1).await(60, TimeUnit.SECONDS)
      ()
    val (_, lines) = logged(ended(w.once(abortBound = 1.second)))
    await(reached, "the abort")
    warned(lines, w.jobs("hung"))
    eventually("closed")(w.clients("hung").calls == List("close"))
  }

  it should "end a pass at its own bound, and name each upload it did not abort" in {
    val w    = new World("ann", "bob", "cid", "dan", "eve", "fay")
    val hang = new Hang(callers = 4)
    w.clients.values.foreach(_.onAbort = () => hang())
    try
      val (_, lines) = logged(ended(w.once(abortBound = 60.seconds, passBound = 1.second)))
      w.audited shouldBe w.jobs.keySet
      w.jobs.values.foreach(warned(lines, _))
      lines should have size 6
      sayNothingOfTheStore(lines)
      await(hang.reached, "four aborts")
      // The last two were never begun: the time was up when their turn came.
      hang.calls.get shouldBe 4
      w.clients.values.map(_.opened.get).sum shouldBe 4
    finally hang.go.countDown()
    eventually("closed")(w.clients.values.count(_.calls == List("abort", "close")) == 4)
  }

  it should "not hold up its own cancel behind a store that hangs" in {
    val w    = new World("hung")
    val hang = new Hang
    w.clients("hung").onAbort = () => hang()
    val pass = w.once().start.unsafeRunSync()
    try
      await(hang.reached, "the abort")
      ended(pass.cancel)
      await(hang.interrupted, "the interrupt")
    finally hang.go.countDown()
    eventually("closed")(w.clients("hung").calls == List("abort", "close"))
  }

  "loop" should "run only on the leader" in {
    val runs   = new AtomicInteger(0)
    val leader = new AtomicBoolean(false)
    val asked  = new CountDownLatch(3)
    val ran    = new CountDownLatch(2)
    val pass   = IO { runs.incrementAndGet(); ran.countDown() }
    val fiber  = ExportSweep
      .loop(() => { asked.countDown(); leader.get }, pass, every = 10.millis)
      .start
      .unsafeRunSync()
    try
      await(asked, "three turns as a follower")
      runs.get shouldBe 0
      leader.set(true)
      await(ran, "two passes as the leader")
    finally ended(fiber.cancel)
  }

  it should "go on after a pass, or a look at who leads, that failed" in {
    val asks       = new AtomicInteger(0)
    val ran        = new CountDownLatch(3)
    val (_, lines) = logged {
      val fiber = ExportSweep
        .loop(
          () => if asks.incrementAndGet() == 1 then broken() else true,
          IO { ran.countDown(); if ran.getCount == 2 then broken() },
          every = 10.millis
        )
        .start
        .unsafeRunSync()
      try await(ran, "passes after the failures")
      finally ended(fiber.cancel)
    }
    lines.map(_.getLevel) shouldBe List(Level.ERROR, Level.ERROR)
    lines.foreach(_.getFormattedMessage should include("IllegalStateException"))
    sayNothingOfTheStore(lines)
  }
