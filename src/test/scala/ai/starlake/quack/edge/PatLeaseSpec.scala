package ai.starlake.quack.edge

import ai.starlake.quack.model.PoolKey
import ai.starlake.quack.ondemand.auth.PatRecheck
import org.scalatest.BeforeAndAfterEach
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import java.util.concurrent.atomic.{AtomicInteger, AtomicReference}

class PatLeaseSpec extends AnyFlatSpec with Matchers with BeforeAndAfterEach:

  override def afterEach(): Unit = ConnectionContext.clear()

  private final class Fixture(initial: PatRecheck):
    val start                      = Instant.now()
    val now                        = new AtomicReference[Instant](start)
    val answer                     = new AtomicReference[PatRecheck](initial)
    val reads                      = new AtomicInteger(0)
    val read: String => PatRecheck = _ =>
      reads.incrementAndGet()
      answer.get()
    val bound                    = start.plusSeconds(3600)
    val lease                    = new PatLease("pat-1", read, bound, start, () => now.get())
    def advance(sec: Long): Unit =
      now.updateAndGet(_.plusSeconds(sec))
      ()

  "a lease" should "make no read within 10 s of the last one" in {
    val f = Fixture(PatRecheck.Live(None))
    f.lease.check() shouldBe a[PatRecheck.Live]
    f.advance(9)
    f.lease.check() shouldBe a[PatRecheck.Live]
    f.reads.get() shouldBe 0
  }

  it should "read again once the last read is 10 s old" in {
    val f = Fixture(PatRecheck.Live(None))
    f.advance(10)
    f.lease.check() shouldBe a[PatRecheck.Live]
    f.reads.get() shouldBe 1
    f.lease.check()
    f.reads.get() shouldBe 1
  }

  it should "end when the token is stopped" in {
    val f = Fixture(PatRecheck.Stopped)
    f.advance(11)
    f.lease.check() shouldBe PatRecheck.Stopped
  }

  it should "end when a lowered maximum stops the token, not at its handshake bound" in {
    // A token 6 d 23 h 50 min old, its maximum lowered from 90 d to 7 d: it ends in 10 minutes.
    val f = Fixture(PatRecheck.Live(None))
    f.advance(11)
    f.answer.set(PatRecheck.Live(Some(f.now.get().plusSeconds(600))))
    f.lease.check() shouldBe a[PatRecheck.Live]
    f.lease.deadline shouldBe f.now.get().plusSeconds(600)
    f.advance(601)
    f.answer.set(PatRecheck.Live(None)) // never read: the deadline alone ends it
    f.reads.set(0)
    f.lease.check() shouldBe PatRecheck.Stopped
    f.lease.deadline.isBefore(f.bound) shouldBe true
  }

  it should "end at the deadline of its last read between reads" in {
    val f = Fixture(PatRecheck.Live(None))
    f.advance(10)
    f.answer.set(PatRecheck.Live(Some(f.now.get().plusSeconds(5))))
    f.lease.check() shouldBe a[PatRecheck.Live]
    f.advance(6)
    f.lease.check() shouldBe PatRecheck.Stopped
    f.reads.get() shouldBe 1
  }

  it should "answer Unavailable and read again at the next statement" in {
    val f = Fixture(PatRecheck.Unavailable)
    f.advance(11)
    f.lease.check() shouldBe PatRecheck.Unavailable
    f.answer.set(PatRecheck.Live(None))
    f.lease.check() shouldBe a[PatRecheck.Live]
    f.reads.get() shouldBe 2
  }

  it should "answer Unavailable when the read throws, and keep the lease as it was" in {
    val f     = Fixture(PatRecheck.Live(None))
    val lease = new PatLease(
      "pat-1",
      _ => throw new IllegalStateException("pool closed"),
      f.bound,
      f.start,
      () => f.now.get()
    )
    f.advance(11)
    lease.check() shouldBe PatRecheck.Unavailable
    lease.deadline shouldBe f.bound
  }

  it should "keep the later of two reads when the older one finishes last" in {
    // Two statements of one session read at once: the first read starts at t+10 and is held
    // until the second, started at t+12 and answering a shorter expiry, has finished.
    val start                      = Instant.now()
    val now                        = new AtomicReference[Instant](start)
    val bound                      = start.plusSeconds(3600)
    val firstIn                    = new java.util.concurrent.CountDownLatch(1)
    val releaseOld                 = new java.util.concurrent.CountDownLatch(1)
    val calls                      = new AtomicInteger(0)
    val later                      = start.plusSeconds(600)
    val read: String => PatRecheck = _ =>
      if calls.incrementAndGet() == 1 then
        firstIn.countDown()
        // Bounded, so a failing test never leaves this thread waiting.
        releaseOld.await(10, java.util.concurrent.TimeUnit.SECONDS)
        PatRecheck.Live(None)
      else PatRecheck.Live(Some(later))
    val lease = new PatLease("pat-1", read, bound, start, () => now.get())
    now.set(start.plusSeconds(10))
    val older = new Thread(() => { lease.check(); () })
    // A daemon, so a thread still blocked cannot keep the forked test JVM alive.
    older.setDaemon(true)
    older.start()
    try
      firstIn.await(10, java.util.concurrent.TimeUnit.SECONDS) shouldBe true
      now.set(start.plusSeconds(12))
      lease.check() shouldBe PatRecheck.Live(Some(later))
    finally releaseOld.countDown()
    older.join(10000)
    older.isAlive shouldBe false
    lease.deadline shouldBe later
    // Within 10 s of the later read: no new read, still the later read's deadline.
    now.set(start.plusSeconds(21))
    lease.check() shouldBe PatRecheck.Live(Some(later))
    calls.get() shouldBe 2
  }

  private val poolKey = PoolKey("acme", "db", "bi")

  "statementEntry" should "drop a session whose token stopped" in {
    val now    = new AtomicReference[Instant](Instant.now())
    val answer = new AtomicReference[PatRecheck](PatRecheck.Stopped)
    ConnectionContext.bind(
      "p1",
      poolKey,
      "c1",
      "alice",
      None,
      pat = Some(ConnectionContext.BoundPat("pat-1", _ => answer.get(), () => now.get())),
      workloadMappingId = None
    )
    ConnectionContext.statementEntry("p1").map(_.isDefined) shouldBe Right(true)
    now.updateAndGet(_.plusSeconds(11))
    ConnectionContext.statementEntry("p1") shouldBe Right(None)
    ConnectionContext.entry("p1") shouldBe None
  }

  it should "keep a session whose token cannot be read, answering Unavailable" in {
    val now = new AtomicReference[Instant](Instant.now())
    ConnectionContext.bind(
      "p2",
      poolKey,
      "c2",
      "alice",
      None,
      pat = Some(
        ConnectionContext.BoundPat("pat-2", _ => PatRecheck.Unavailable, () => now.get())
      ),
      workloadMappingId = None
    )
    now.updateAndGet(_.plusSeconds(11))
    ConnectionContext.statementEntry("p2") match
      case Left(RouterFailure.Unavailable(_)) => ()
      case other                              => fail(s"expected Unavailable, got $other")
    ConnectionContext.entry("p2").isDefined shouldBe true
  }

  it should "read nothing for a session opened without a token" in {
    ConnectionContext.bind("p3", poolKey, "c3", "alice", None, pat = None, workloadMappingId = None)
    ConnectionContext.statementEntry("p3").map(_.map(_.patId)) shouldBe Right(Some(None))
  }
