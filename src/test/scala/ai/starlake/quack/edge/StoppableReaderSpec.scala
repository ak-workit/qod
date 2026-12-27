package ai.starlake.quack.edge

import ai.starlake.quack.edge.adapter.{CommitOnClose, InterruptsNode, TestArrow}
import org.apache.arrow.vector.ipc.ArrowReader
import org.apache.arrow.vector.types.pojo.Schema
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger}
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.concurrent.duration.*

/** GHSA-5px6-7m8w-p99q: a stopped answer ends with the stop, never as complete. */
class StoppableReaderSpec extends AnyFlatSpec with Matchers:

  private val killed  = RouterFailure.AccessDenied(FlightSqlRouter.KilledReason)
  private val tooLong = RouterFailure.TimedOut(FlightSqlRouter.timedOutReason(Some(3.seconds)))

  /** A node's answer: `batches` batches, then `end` (false, or a raised error), and the commit and
    * interrupt hooks of a stamped write's reader. `onRead` runs at the start of each read.
    */
  private class Scripted(
      batches: Int,
      end: () => Boolean = () => false,
      commitAtEnd: Boolean = false,
      onRead: () => Unit = () => (),
      atEnd: () => Unit = () => ()
  ) extends ArrowReader(TestArrow.sharedAllocator)
      with CommitOnClose
      with InterruptsNode:
    val interrupts                        = new AtomicInteger(0)
    val disarmed                          = new AtomicBoolean(false)
    val closed                            = new AtomicBoolean(false)
    @volatile var committed               = false
    private var left                      = batches
    def disarm(): Unit                    = disarmed.set(true)
    override def committedAtEnd: Boolean  = committed
    def interruptNode(): Unit             = { interrupts.incrementAndGet(); () }
    override def loadNextBatch(): Boolean =
      onRead()
      if left > 0 then
        left -= 1
        true
      else
        val more = end()
        if !more && commitAtEnd && !disarmed.get() then committed = true
        if !more then atEnd()
        more
    override def bytesRead(): Long                 = 0L
    override protected def closeReadSource(): Unit = closed.set(true)
    override protected def readSchema(): Schema    = new Schema(java.util.List.of())

  private def stopOf(reader: StoppableReader): Option[RouterFailure] =
    try
      while reader.loadNextBatch() do ()
      None
    catch case s: StatementStopped => Some(s.failure)

  "cutShort" should "be true while rows are still to come, and once a stop ended the answer" in:
    val reader = new StoppableReader(new Scripted(batches = 3))
    reader.cutShort shouldBe true
    reader.loadNextBatch() shouldBe true
    reader.cutShort shouldBe true
    reader.stop(killed) shouldBe true
    stopOf(reader) shouldBe Some(killed)
    reader.cutShort shouldBe true

  it should "be false for an answer read to its end, whatever comes after" in:
    val reader = new StoppableReader(new Scripted(batches = 1))
    stopOf(reader) shouldBe None
    reader.cutShort shouldBe false
    reader.stop(killed) shouldBe false
    reader.cutShort shouldBe false

  it should "be false for an answer the node broke, also when a stop comes after" in:
    val reader =
      new StoppableReader(new Scripted(1, end = () => throw new RuntimeException("Out of Memory")))
    reader.loadNextBatch() shouldBe true
    a[RuntimeException] should be thrownBy reader.loadNextBatch()
    reader.cutShort shouldBe false
    reader.stop(killed)
    reader.cutShort shouldBe false

  "a stopped answer" should "end with the stop at the next read, never as complete" in:
    val node   = new Scripted(batches = 3)
    val reader = new StoppableReader(node)
    reader.loadNextBatch() shouldBe true
    reader.stop(killed) shouldBe true
    node.disarmed.get shouldBe true
    node.interrupts.get shouldBe 1
    stopOf(reader) shouldBe Some(killed)

  it should "end with the stop when the node then ends the stream, as an interrupted one may" in:
    val node   = new Scripted(batches = 0)
    val reader = new StoppableReader(node)
    reader.stop(tooLong) shouldBe true
    stopOf(reader) shouldBe Some(tooLong)

  it should "answer the stop for the node's error to the interrupt" in:
    val reader = new StoppableReader(
      new Scripted(batches = 0, end = () => throw new RuntimeException("INTERRUPT Error"))
    )
    reader.stop(tooLong) shouldBe true
    stopOf(reader) shouldBe Some(tooLong)

  it should "answer the stop for a read in flight when the stop came" in:
    val inRead  = new CountDownLatch(1)
    val release = new CountDownLatch(1)
    val node    = new Scripted(
      batches = 0,
      end = () => { release.await(5, TimeUnit.SECONDS); false },
      onRead = () => inRead.countDown()
    )
    val reader  = new StoppableReader(node)
    var outcome = Option.empty[RouterFailure]
    val t       = new Thread(() => outcome = stopOf(reader))
    t.start()
    inRead.await(5, TimeUnit.SECONDS) shouldBe true
    reader.stop(killed) shouldBe true
    release.countDown()
    t.join(5000)
    outcome shouldBe Some(killed)

  it should "keep an end its reader saw before the stop: the statement completed" in:
    val node   = new Scripted(batches = 1)
    val reader = new StoppableReader(node)
    reader.loadNextBatch() shouldBe true
    reader.loadNextBatch() shouldBe false
    reader.stop(killed) shouldBe false
    node.disarmed.get shouldBe false
    node.interrupts.get shouldBe 0
    reader.loadNextBatch() shouldBe false

  it should "keep the end of a stamped write whose COMMIT ran before the stop came" in:
    var reader: StoppableReader = null
    // The COMMIT runs inside the read that sees the end, and the stop lands right after it.
    val node =
      new Scripted(batches = 0, commitAtEnd = true, atEnd = () => { reader.stop(killed); () })
    reader = new StoppableReader(node)
    reader.loadNextBatch() shouldBe false
    node.committed shouldBe true

  it should "end a stamped write it disarmed with the stop: no COMMIT, no acknowledgement" in:
    val node   = new Scripted(batches = 0, commitAtEnd = true)
    val reader = new StoppableReader(node)
    reader.stop(killed) shouldBe true
    stopOf(reader) shouldBe Some(killed)
    node.committed shouldBe false

  /** A stamped write through the reader production uses, counting its COMMITs. */
  private def stamped() =
    val commits = new AtomicInteger(0)
    val reader  = new StoppableReader(
      TestArrow.stampedReader { () => commits.incrementAndGet(); () }
    )
    (reader, commits)

  "fence" should "disarm a stamped write without the node, at the read's end and at close" in:
    val (reader, commits) = stamped()
    reader.fence(killed) shouldBe true
    reader.fence(tooLong) shouldBe true
    reader.stop(tooLong) shouldBe false
    stopOf(reader) shouldBe Some(killed)
    reader.close()
    commits.get shouldBe 0

  it should "leave the node to interrupt" in:
    val node   = new Scripted(batches = 3)
    val reader = new StoppableReader(node)
    reader.fence(killed) shouldBe true
    node.disarmed.get shouldBe true
    node.interrupts.get shouldBe 0
    reader.interrupt()
    node.interrupts.get shouldBe 1

  it should "refuse a stamped write whose COMMIT was taken, at the read's end or at close" in:
    val (read, readCommits) = stamped()
    stopOf(read) shouldBe None
    read.fence(killed) shouldBe false
    read.stoppedWith shouldBe None
    readCommits.get shouldBe 1

    val (closed, closeCommits) = stamped()
    closed.close()
    closed.fence(killed) shouldBe false
    closeCommits.get shouldBe 1

  "stoppedAfterEnd" should "keep the first stop let through once the answer was read" in:
    val node   = new Scripted(batches = 1)
    val reader = new StoppableReader(node)
    stopOf(reader) shouldBe None
    reader.stoppedAfterEnd shouldBe None
    reader.fence(killed) shouldBe true
    reader.fence(tooLong) shouldBe true
    reader.stoppedAfterEnd shouldBe Some(killed)
    // The end the reading thread saw stands.
    reader.stoppedWith shouldBe None
    reader.cutShort shouldBe false
    reader.loadNextBatch() shouldBe false
    reader.stop(killed) shouldBe false
    node.interrupts.get shouldBe 0

  it should "hold nothing for an answer stopped before its end" in:
    val reader = new StoppableReader(new Scripted(batches = 1))
    reader.fence(killed) shouldBe true
    stopOf(reader) shouldBe Some(killed)
    reader.fence(tooLong) shouldBe true
    reader.stoppedAfterEnd shouldBe None
    reader.stoppedWith shouldBe Some(killed)

  it should "hold nothing for a write whose COMMIT was taken" in:
    val (reader, commits) = stamped()
    stopOf(reader) shouldBe None
    reader.fence(killed) shouldBe false
    reader.stoppedAfterEnd shouldBe None
    commits.get shouldBe 1

  "closeIfIdle" should "close a stopped answer nobody reads" in:
    val node   = new Scripted(batches = 3)
    val reader = new StoppableReader(node)
    reader.stop(killed) shouldBe true
    val closes = new AtomicInteger(0)
    reader.closeIfIdle(Duration.Zero, () => { closes.incrementAndGet(); () }) shouldBe true
    closes.get shouldBe 1

  it should "never close an answer under a read in flight, nor one read within the grace" in:
    val inRead  = new CountDownLatch(1)
    val release = new CountDownLatch(1)
    val reader  = new StoppableReader(
      new Scripted(
        batches = 1,
        onRead = () => { inRead.countDown(); release.await(5, TimeUnit.SECONDS); () }
      )
    )
    val t = new Thread(() => { reader.loadNextBatch(); () })
    t.start()
    inRead.await(5, TimeUnit.SECONDS) shouldBe true
    val closes = new AtomicInteger(0)
    reader.closeIfIdle(Duration.Zero, () => { closes.incrementAndGet(); () }) shouldBe false
    release.countDown()
    t.join(5000)
    reader.closeIfIdle(1.hour, () => { closes.incrementAndGet(); () }) shouldBe false
    closes.get shouldBe 0

  it should "leave an answer its consumer closes alone" in:
    val reader = new StoppableReader(new Scripted(batches = 3))
    reader.loadNextBatch() shouldBe true
    reader.closedByConsumer()
    reader.stop(killed) shouldBe true
    val closes = new AtomicInteger(0)
    reader.closeIfIdle(Duration.Zero, () => { closes.incrementAndGet(); () }) shouldBe false
    closes.get shouldBe 0

  it should "stop the next read of a consumer that came after it" in:
    val reader = new StoppableReader(new Scripted(batches = 3))
    reader.stop(killed) shouldBe true
    val closes = new AtomicInteger(0)
    reader.closeIfIdle(Duration.Zero, () => { closes.incrementAndGet(); () }) shouldBe true
    reader.closedByConsumer()
    intercept[StatementStopped](reader.loadNextBatch()).failure shouldBe killed
    reader.closeIfIdle(Duration.Zero, () => { closes.incrementAndGet(); () }) shouldBe false
    closes.get shouldBe 1

  "StatementStopped.in" should "find the stop among an error's causes" in:
    val stop = StatementStopped(killed)
    StatementStopped.in(new RuntimeException("wrapped", stop)) shouldBe Some(stop)
    StatementStopped.in(new RuntimeException("other")) shouldBe None
