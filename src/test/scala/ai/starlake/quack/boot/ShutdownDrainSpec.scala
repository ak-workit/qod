package ai.starlake.quack.boot

import ai.starlake.quack.ondemand.ha.{HaCoordinator, LockSession}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.util.concurrent.{ConcurrentLinkedQueue, CountDownLatch}
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger, AtomicReference}
import scala.concurrent.duration.*

/** The graceful drain of `ShutdownCoordinator`: its deadline runs from the shutdown, not from the
  * boot that built it (#413), an HA leader hands over leadership before it drains (#414), and the
  * query exports stop while it drains (#495).
  */
class ShutdownDrainSpec extends AnyFlatSpec with Matchers:

  "awaitDrain" should "wait for in-flight work when it runs later than the timeout after it was built" in {
    val polls = new AtomicInteger(0)
    // Busy for the first three polls, then drained.
    val inFlight = IO.delay(if polls.incrementAndGet() <= 3 then 1 else 0)
    // Built at "boot", run after the timeout has passed, as Main builds the chain at boot.
    val drain = ShutdownCoordinator.awaitDrain(inFlight, 1.second, pollEvery = 100.millis)
    val left  = (IO.sleep(1500.millis) *> drain).unsafeRunSync()
    left shouldBe None
    polls.get() shouldBe 4
  }

  it should "give up at the deadline and answer what is still in flight" in {
    val drain   = ShutdownCoordinator.awaitDrain(IO.pure(2), 300.millis, pollEvery = 50.millis)
    val started = System.nanoTime()
    val left    = drain.unsafeRunSync()
    val tookMs  = (System.nanoTime() - started) / 1_000_000L
    left shouldBe Some(2)
    tookMs should be >= 300L
  }

  it should "answer at once when nothing is in flight" in {
    ShutdownCoordinator.awaitDrain(IO.pure(0), 0.seconds).unsafeRunSync() shouldBe None
  }

  "drainPhase" should "stop taking work before it awaits the in-flight work" in {
    val events = new java.util.concurrent.ConcurrentLinkedQueue[String]()
    val left   = ShutdownCoordinator
      .drainPhase(
        coordinator = None,
        stopIntake = IO.delay(events.add("intake stopped")).void,
        inFlight = IO.delay { events.add("polled"); 0 },
        timeout = 1.second
      )
      .unsafeRunSync()
    left shouldBe None
    events.toArray.toList shouldBe List("intake stopped", "polled")
  }

  it should "let another replica lead while this one still drains" in {
    if !TestPostgres.reachable then
      cancel(
        s"local Postgres not reachable at ${TestPostgres.pgHost}:${TestPostgres.pgPort} " +
          "(SL_TEST_PG_* envs); skipping"
      )
    import TestPostgres.{pgHost, pgPass, pgPort, pgUser}
    val url    = s"jdbc:postgresql://$pgHost:$pgPort/postgres"
    val leader = new HaCoordinator(url, pgUser, pgPass, LockSession(1), Map.empty, () => ())
    val other  = new HaCoordinator(url, pgUser, pgPass, LockSession(1), Map.empty, () => ())
    try
      leader.tickNow()
      other.tickNow()
      leader.isLeader shouldBe true
      other.isLeader shouldBe false
      // A statement stays in flight until the other replica leads: the drain ends only if the
      // lock was released before it, else it runs to its deadline.
      val inFlight = IO.blocking {
        other.tickNow()
        if other.isLeader then 0 else 1
      }
      val left = ShutdownCoordinator
        .drainPhase(Some(leader), IO.unit, inFlight, 10.seconds)
        .unsafeRunSync()
      left shouldBe None
      other.isLeader shouldBe true
      leader.isLeader shouldBe false
    finally
      leader.close()
      other.close()
  }

  /** `io`'s answer and the time it took. */
  private def timed[A](io: IO[A]): (A, FiniteDuration) =
    val (took, a) = io.timed.unsafeRunSync()
    (a, took)

  "drainBeside" should "not wait out the drain when only an export runs" in {
    // The export's statement is in flight until the stop reaches it, whatever the drain's timeout.
    val running  = new AtomicBoolean(true)
    val asked    = new AtomicInteger(0)
    val shutdown = ShutdownCoordinator.drainBeside(
      ShutdownCoordinator
        .drainPhase(None, IO.unit, IO.delay(if running.get() then 1 else 0), 60.seconds),
      stopExports = within =>
        IO.delay(asked.set(within.toSeconds.toInt)) *> IO.sleep(200.millis) *>
          IO.delay(running.set(false)),
      within = ShutdownCoordinator.exportStopTime(60)
    )(left => IO.delay(left shouldBe None).void)
    timed(shutdown)._2 should be < 5.seconds
    asked.get() shouldBe 30
  }

  it should "stop the nodes only once the exports have ended" in {
    val events = new ConcurrentLinkedQueue[String]()
    ShutdownCoordinator
      .drainBeside(
        IO.delay { events.add("drained"); Option.empty[Int] },
        stopExports = _ => IO.sleep(500.millis) *> IO.delay(events.add("exports ended")).void,
        within = 10.seconds
      )(_ => IO.delay(events.add("nodes stopped")).void)
      .unsafeRunSync()
    events.toArray.toList shouldBe List("drained", "exports ended", "nodes stopped")
  }

  it should "go on past its bound when the exports' stop never answers, or fails" in {
    val stops = List[FiniteDuration => IO[Unit]](
      _ => IO.never,
      // One that no cancel ends either.
      _ => IO.never[Unit].uncancelable,
      _ => IO.raiseError(new IllegalStateException("the control plane is gone"))
    )
    stops.foreach { stop =>
      val seen     = new AtomicReference[Option[Int]](None)
      val shutdown = ShutdownCoordinator
        .drainBeside(IO.pure(Some(3)), stop, within = 300.millis)(left => IO.delay(seen.set(left)))
      timed(shutdown)._2 should be < 5.seconds
      seen.get() shouldBe Some(3)
    }
  }

  it should "give the exports no longer than the drain, and 30 s at most" in {
    ShutdownCoordinator.exportStopTime(60) shouldBe 30.seconds
    ShutdownCoordinator.exportStopTime(5) shouldBe 5.seconds
    ShutdownCoordinator.exportStopTime(0) shouldBe 0.seconds
  }

  "The export sweep's stop" should "not wait for a pass stuck in a database call" in {
    val release = new CountDownLatch(1)
    val stuck   = new CountDownLatch(1)
    try
      val sweep = ai.starlake.quack.ondemand.exports.ExportSweep
        .loop(
          () => true,
          (_, _) => IO.blocking { stuck.countDown(); release.await() },
          every = 10.millis
        )
        .start
        .unsafeRunSync()
      stuck.await(10, java.util.concurrent.TimeUnit.SECONDS) shouldBe true
      // What the shutdown chain runs, inside a finalizer as there.
      val stop = IO.unit.guarantee(ExportWiring.stopSweep(sweep, within = 300.millis))
      timed(stop)._2 should (be >= 300.millis and be < 5.seconds)
      // The plain cancel waits for that call.
      timed(sweep.cancel.start.flatMap(_.join.timeout(300.millis)).attempt)._1.isLeft shouldBe true
    finally release.countDown()
  }
