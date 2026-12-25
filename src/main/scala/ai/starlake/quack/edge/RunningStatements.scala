package ai.starlake.quack.edge

import cats.effect.IO
import cats.effect.kernel.Deferred
import cats.effect.unsafe.implicits.global
import cats.syntax.all.*
import com.google.protobuf.ByteString
import org.apache.arrow.flight.CancelStatus

import java.util.concurrent.ConcurrentHashMap
import scala.concurrent.duration.FiniteDuration
import scala.jdk.CollectionConverters.*

/** The statements that this replica's DoGet calls run now, for the cancel action
  * ([[FlightProducerImpl.cancelFlightInfo]]).
  *
  * A ticket names a statement, not one run of it (a literal statement's is its SQL), so a session
  * running the same statement twice at once has two entries a cancel cannot tell apart: it stops
  * both. An entry is found by its own session only.
  */
final class RunningStatements:

  private val runs = ConcurrentHashMap.newKeySet[RunningStatements.Run]()

  /** Adds a run of `statement` by the session `peer`, stopped through `watch` when `cancellable`.
    * Every run started must [[end]].
    */
  def start(
      peer: String,
      statement: RunningStatements.Statement,
      watch: ClientGoneWatch,
      cancellable: Boolean
  ): RunningStatements.Run =
    val run = new RunningStatements.Run(peer, statement, watch, cancellable)
    runs.add(run)
    run

  /** Removes `run`; `cancelled`: a cancel is what ended it. */
  def end(run: RunningStatements.Run, cancelled: Boolean): Unit =
    runs.remove(run)
    run.ended.complete(cancelled).void.unsafeRunAndForget()

  /** Stops the runs of `statement` by the session `peer` and waits up to `wait` for their end.
    * `CANCELLED` once they ended, `CANCELLING` when one is still ending, `NOT_CANCELLABLE` when it
    * may not be stopped. None when that session runs no such statement, or it ended by itself
    * first.
    */
  def cancel(
      peer: String,
      statement: RunningStatements.Statement,
      wait: FiniteDuration
  ): IO[Option[CancelStatus]] =
    IO.defer {
      val found =
        runs.iterator().asScala.filter(r => r.peer == peer && r.statement == statement).toList
      if found.isEmpty then IO.pure(None)
      else if found.exists(!_.cancellable) then IO.pure(Some(CancelStatus.NOT_CANCELLABLE))
      else
        found.foreach(_.watch.cancel())
        found
          .traverse(_.ended.get)
          .map(ends => Option.when(ends.contains(true))(CancelStatus.CANCELLED))
          .timeoutTo(wait, IO.pure(Some(CancelStatus.CANCELLING)))
    }

  def size: Int = runs.size

object RunningStatements:

  /** What a ticket names: a literal statement by its SQL, a prepared one by its handle. */
  enum Statement:
    case Literal(sql: ByteString)
    case Prepared(handle: ByteString)

  /** One DoGet running `statement` for the session `peer`. */
  final class Run private[RunningStatements] (
      val peer: String,
      val statement: Statement,
      private[RunningStatements] val watch: ClientGoneWatch,
      val cancellable: Boolean
  ):
    private[RunningStatements] val ended: Deferred[IO, Boolean] = Deferred.unsafe[IO, Boolean]
