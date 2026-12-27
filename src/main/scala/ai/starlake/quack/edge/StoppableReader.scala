package ai.starlake.quack.edge

import ai.starlake.quack.edge.adapter.{CommitOnClose, InterruptsNode, QuackError}
import cats.effect.IO
import org.apache.arrow.memory.{BufferAllocator, RootAllocator}
import org.apache.arrow.vector.VectorSchemaRoot
import org.apache.arrow.vector.dictionary.Dictionary
import org.apache.arrow.vector.ipc.ArrowReader

import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import scala.concurrent.duration.*
import scala.util.control.NonFatal

/** What reading a statement's answer raises when the statement ended with a failure of the router's
  * before its answer did ([[StoppableReader]]): `failure`, what the statement answers. A kill's or
  * its time limit's ([[RouterFailure.TimedOut]]), or the node's refusal of a later statement of the
  * request (GHSA-qqfh-fcq4-6fm9), `nodeError` then being what the node answered.
  */
final class StatementStopped(val failure: RouterFailure, nodeError: Throwable = null)
    extends RuntimeException(failure.reason, nodeError, false, false)

object StatementStopped:

  /** The stop `t` is or carries as a cause. */
  def in(t: Throwable): Option[StatementStopped] =
    Iterator
      .iterate(t)(_.getCause)
      .takeWhile(_ != null)
      .take(16)
      .collectFirst { case s: StatementStopped => s }

/** The reader of a statement's answer as the router hands it out, which a kill or the statement's
  * time limit stops in place (GHSA-5px6-7m8w-p99q): [[fence]] disarms a stamped write's COMMIT,
  * [[interrupt]] has the node interrupt the statement ([[stop]] does both), and the reading thread
  * then gets [[StatementStopped]] from its next [[loadNextBatch]] (or from the one in flight, which
  * ends with the node's answer). So a stopped answer never ends as if every row had been read, and
  * a write it stopped is never acknowledged; the reader is closed by whoever reads it, never under
  * a read.
  *
  * The one exception is a stream whose end the reading thread saw before the stop, or a stamped
  * write whose COMMIT was taken first: the statement completes, and its end stands.
  *
  * Delegation mirrors [[ai.starlake.quack.edge.adapter.StampedCommitArrowReader]]: the parent
  * class's `ensureInitialized` machinery is never engaged.
  */
final class StoppableReader(underlying: ArrowReader)
    extends ArrowReader(StoppableReader.NoAllocation)
    with CommitOnClose:

  private enum State:
    case Running, Finished
    case Stopped(failure: RouterFailure)

  private val state = AtomicReference[State](State.Running)

  /** Held by every read, so [[closeIfIdle]] never closes the reader under one. */
  private val reading = new ReentrantLock()

  @volatile private var lastRead = System.nanoTime()

  /** Set under `reading` by [[closedByConsumer]]. */
  private var ownClose = false

  /** The first stop [[fence]] let through once the answer was read to its end. */
  @volatile private var lateStop: Option[RouterFailure] = None

  /** The node's answer broke on its own: no stop came first. */
  @volatile private var broke = false

  /** What an answer that breaks on its own is told to ([[onFailure]]). */
  @volatile private var failed: QuackError => Option[RouterFailure] = _ => None

  /** Makes a stop's disarm and mark one step for the end of a read. Never held over a read or a
    * COMMIT, so a stop does not wait for either.
    */
  private val ending = new Object

  def disarm(): Unit =
    tryDisarm()
    ()

  override def tryDisarm(): Boolean = underlying match
    case c: CommitOnClose => c.tryDisarm()
    case _                => true

  override def committedAtEnd: Boolean = underlying match
    case c: CommitOnClose => c.committedAtEnd
    case _                => false

  /** The failure the answer was stopped with, if it was. */
  def stoppedWith: Option[RouterFailure] = state.get() match
    case State.Stopped(f) => Some(f)
    case _                => None

  /** The failure of a kill or a time limit that [[fence]] let through after the whole answer was
    * read, which leaves that end as it is: the statement reads as killed (or timed out) in history
    * all the same, so whoever still works on the rows ends with it. Final once the answer's close
    * ended the statement's registration. None for a write whose COMMIT was taken.
    */
  def stoppedAfterEnd: Option[RouterFailure] = lateStop

  /** Whether the answer was left or stopped before its end, and the node had not failed. */
  def cutShort: Boolean = !broke && state.get() != State.Finished

  /** The local half of a stop, which never blocks: marks the answer stopped with `failure` and
    * disarms a stamped write's COMMIT. False when that COMMIT was already taken: the write may
    * land, so the statement must not be reported as stopped. An answer already read to its end
    * keeps that end, and `failure` as [[stoppedAfterEnd]].
    */
  def fence(failure: RouterFailure): Boolean = ending.synchronized {
    markStopped(failure) || {
      val admitted = tryDisarm()
      if admitted && state.get() == State.Finished && lateStop.isEmpty then lateStop = Some(failure)
      admitted
    }
  }

  /** True when this call stopped the answer: still being read, with no COMMIT taken. */
  private def markStopped(failure: RouterFailure): Boolean = ending.synchronized {
    state.get() == State.Running && tryDisarm() &&
    state.compareAndSet(State.Running, State.Stopped(failure))
  }

  /** Has the node interrupt the statement of a stopped answer (bounded, but it can wait). */
  def interrupt(): Unit = underlying match
    case i: InterruptsNode if stoppedWith.isDefined => i.interruptNode()
    case _                                          => ()

  /** Stops the answer with `failure`: a stamped write's COMMIT is disarmed, then the node is asked
    * to interrupt the statement, and every later read raises [[StatementStopped]]. False, and
    * nothing done, when the reading thread already saw the stream's end, a COMMIT was taken or
    * another stop came first.
    */
  def stop(failure: RouterFailure): Boolean =
    if markStopped(failure) then
      interrupt()
      true
    else false

  private def stopped(): Option[StatementStopped] = stoppedWith.map(StatementStopped(_))

  /** Has `told` hear of an error the node's answer ends with, unless the answer was stopped first,
    * before the reading thread gets it. The failure it returns is raised in that error's place.
    */
  def onFailure(told: QuackError => Option[RouterFailure]): Unit = failed = told

  private def brokenBy(t: Throwable): Throwable = t match
    case NonFatal(e) =>
      failed(QuackError.of(e, notSent = false)).fold(t)(f => StatementStopped(f, e))
    case _ => t

  override def loadNextBatch(): Boolean =
    reading.lock()
    try
      stopped().foreach(s => throw s)
      val more =
        try underlying.loadNextBatch()
        catch
          case t: Throwable =>
            // The node's answer to the interrupt, or a read the stop cut short: the stop's.
            val stop = stopped()
            broke = stop.isEmpty
            throw stop.getOrElse(brokenBy(t))
      if more then stopped().fold(true)(s => throw s)
      else
        ending.synchronized {
          state.compareAndSet(State.Running, State.Finished)
          stopped().fold(false)(s => throw s)
        }
    finally
      lastRead = System.nanoTime()
      reading.unlock()

  /** Closes the answer with `close` when no read of it is under way and none ended within `idle`:
    * an answer stopped while its consumer was not reading it, which nobody would otherwise close.
    * Never one whose consumer closes it itself ([[closedByConsumer]]). True when it closed it.
    */
  def closeIfIdle(idle: FiniteDuration, close: () => Unit): Boolean =
    if reading.tryLock() then
      try
        if !ownClose && System.nanoTime() - lastRead >= idle.toNanos then
          close()
          true
        else false
      finally reading.unlock()
    else false

  /** The consumer closes the answer itself, once it reads it no more: [[closeIfIdle]] leaves it
    * alone from here on, however long the consumer works on a batch between two reads. One that
    * [[closeIfIdle]] closed before stays closed, and its next read raises the stop.
    */
  def closedByConsumer(): Unit =
    reading.lock()
    try ownClose = true
    finally reading.unlock()

  override def getVectorSchemaRoot: VectorSchemaRoot = underlying.getVectorSchemaRoot

  override def getDictionaryVectors: java.util.Map[java.lang.Long, Dictionary] =
    underlying.getDictionaryVectors

  // The base class answers these only once it initialized itself, which this delegate never does.
  override def lookup(id: Long): Dictionary = underlying.lookup(id)

  override def getDictionaryIds: java.util.Set[java.lang.Long] = underlying.getDictionaryIds

  override def bytesRead(): Long = underlying.bytesRead()

  override def close(closeReadSource: Boolean): Unit = underlying.close(closeReadSource)

  override protected def readSchema(): org.apache.arrow.vector.types.pojo.Schema =
    underlying.getVectorSchemaRoot.getSchema

  override protected def closeReadSource(): Unit = ()

object StoppableReader:

  /** How long a stopped answer may go unread before the router closes it ([[closeIfIdle]]). */
  val UnreadGrace: FiniteDuration = 30.seconds

  /** Stops `reader` with `failure` ([[StoppableReader.stop]]) and, when that took, closes it with
    * `close` past [[UnreadGrace]] unless it was read since ([[StoppableReader.closeIfIdle]]): what
    * a kill, a statement's time limit and a distributed run's do to an answer already handed out.
    */
  def stopAndCloseUnread(reader: StoppableReader, failure: RouterFailure, close: () => Unit): Unit =
    if reader.stop(failure) then closeUnread(reader, close)

  /** The rest of a stop whose [[StoppableReader.fence]] already ran: has the node interrupt the
    * statement, and closes the answer as [[stopAndCloseUnread]] does. Nothing for an answer the
    * fence left alone, its end already read.
    */
  def interruptAndCloseUnread(reader: StoppableReader, close: () => Unit): Unit =
    if reader.stoppedWith.isDefined then
      reader.interrupt()
      closeUnread(reader, close)

  private def closeUnread(reader: StoppableReader, close: () => Unit): Unit =
    (IO.sleep(UnreadGrace) *> IO.blocking(reader.closeIfIdle(UnreadGrace, close)).void)
      .handleError(_ => ())
      .unsafeRunAndForget()(using cats.effect.unsafe.implicits.global)

  /** The parent class's allocator, which a delegating reader never uses: a limit of 0 bytes. */
  private val NoAllocation: BufferAllocator = new RootAllocator(0L)
