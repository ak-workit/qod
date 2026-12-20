package ai.starlake.quack.edge

import cats.effect.IO
import cats.effect.unsafe.implicits.global

/** Watches the gRPC call that the creating thread runs for the going away of its client: the client
  * cancelled the stream, its connection closed or its deadline passed. Flight's
  * `setOnCancelHandler` is not used: it runs only after the handler returns. A watch that is not
  * `watching` does nothing. [[close]] ends it when the handler is done with the call.
  *
  * gRPC learns of a cancel or a closed connection on its server executor, which the edge keeps
  * apart from the threads its handlers hold ([[FlightEdgeServer.edgeExecutors]]), so a watch sees
  * its client go even while every handler thread is busy.
  */
final class ClientGoneWatch private (context: Option[io.grpc.Context]) extends AutoCloseable:

  private val listeners =
    new java.util.concurrent.ConcurrentLinkedQueue[io.grpc.Context.CancellationListener]()

  /** Runs `action` on a blocking thread once the client has gone, at once if it already has. */
  def whenGone(action: () => Unit): Unit =
    context.foreach { call =>
      val listener: io.grpc.Context.CancellationListener =
        _ => IO.blocking(action()).unsafeRunAndForget()
      listeners.add(listener)
      call.addListener(listener, (task: Runnable) => task.run())
    }

  /** Whether the client of a watched call has gone. Always false for a watch that is not watching.
    */
  def gone: Boolean = context.exists(_.isCancelled)

  /** `execution`, cancelled when the client goes away, so its node call is interrupted: `gone` is
    * then the answer. An answer completed before the cancel is returned; [[stopping]] stops it.
    */
  def cancelling[A](execution: IO[A], gone: A): IO[A] =
    if context.isEmpty then execution
    else
      execution.start.flatMap { running =>
        IO(whenGone(() => running.cancel.unsafeRunAndForget())) *>
          running.join.flatMap(_.embed(IO.pure(gone)))
      }

  /** Stops the statement behind `reader` when the client goes away while it is read: the node is
    * asked to interrupt it, and the thread reading it gets the stop ([[StoppableReader]]).
    */
  def stopping(reader: org.apache.arrow.vector.ipc.ArrowReader): Unit =
    reader match
      case stoppable: StoppableReader =>
        whenGone(() => stoppable.stop(RouterFailure.Unavailable(ClientGoneWatch.WentAway)): Unit)
      case _ => ()

  /** Ends the watch: nothing it armed runs afterwards. Closing it again does nothing. */
  override def close(): Unit =
    context.foreach(call => listeners.forEach(listener => call.removeListener(listener)))
    listeners.clear()

object ClientGoneWatch:

  val WentAway: String = "the client went away"

  /** Watches the call of the current thread when `watching`: call it on the handler thread, before
    * the handler blocks.
    */
  def ofCurrentCall(watching: Boolean): ClientGoneWatch =
    new ClientGoneWatch(Option.when(watching)(io.grpc.Context.current()))
