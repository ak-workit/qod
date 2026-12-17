package ai.starlake.quack.edge.adapter

import cats.effect.IO
import cats.effect.kernel.DeferredSource

import scala.concurrent.duration.*

/** How a node call is interrupted: by the node, never by cancelling the call. Every statement the
  * router sends hands its call an interrupt, which a kill or the statement's deadline completes
  * ([[ai.starlake.quack.edge.ActiveStatementRegistry]], GHSA-5px6-7m8w-p99q), and an engine run's
  * final stage one its run completes at a kill or at the run's deadline
  * ([[ai.starlake.quack.split.engine.EngineRunner]]); a call cancelled while its statement runs
  * interrupts it the same way ([[QuackHttpClient]]). A call given one keeps its statement unsent
  * when the interrupt completed before it left; once it left, the call has the node interrupt it (a
  * CANCEL_REQUEST on the call's own connection, which a node answers while the statement's request
  * waits, decision 10) and still ends with the node's own answer, so an answer arriving meanwhile
  * is the caller's to close and the node is never left running the statement.
  */
object NodeInterrupt:

  /** How often a call whose interrupt completed asks its node again, while the call lasts: a cancel
    * that reaches the node before the statement began finds nothing to stop.
    */
  val Every: FiniteDuration = 200.millis

  /** The bound on one cancel request. */
  val Within: FiniteDuration = 2.seconds

  /** What a call answers when its interrupt completed before the statement left: nothing sent. */
  val Unsent = "the statement was interrupted before it was sent"

  /** `call`, during which `cancel` goes to the node once `interrupt` completes, and again every
    * [[Every]] until `call` ends. `cancel` must be bounded and never fail; `call` is neither
    * cancelled nor changed: it ends with the node's answer.
    */
  def around[A](interrupt: DeferredSource[IO, Unit], cancel: IO[Unit])(call: IO[A]): IO[A] =
    (interrupt.get *> (cancel *> IO.sleep(Every)).foreverM).background.surround(call)

  /** An interrupt that completes once `a` or `b` does: a caller's interrupt and the call's own
    * cancel ([[QuackHttpClient]]), so either has the node interrupt the statement.
    */
  def either(a: DeferredSource[IO, Unit], b: DeferredSource[IO, Unit]): DeferredSource[IO, Unit] =
    new DeferredSource[IO, Unit]:
      def get: IO[Unit]            = IO.race(a.get, b.get).void
      def tryGet: IO[Option[Unit]] = a.tryGet.flatMap(_.fold(b.tryGet)(done => IO.pure(Some(done))))
