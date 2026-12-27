package ai.starlake.quack

import org.scalatest.Assertions.fail

import java.util.concurrent.{ExecutionException, FutureTask, TimeUnit, TimeoutException}
import scala.concurrent.duration.*

/** Runs a call on a thread of its own, with a small stack and a time limit, so that a call whose
  * stack or time grows with its input fails its test: an overflow on the test's own thread, or a
  * scan that does not end, would take the test JVM with it.
  */
object BoundedRun:

  /** `body`'s answer, had within `within` on a stack of 512 KB, half a JVM thread's default. */
  def apply[A](within: FiniteDuration)(body: => A): A =
    val task   = new FutureTask[A](() => body)
    val thread = new Thread(null, task, "bounded-run", 512L * 1024)
    thread.setDaemon(true)
    thread.start()
    try task.get(within.toMillis, TimeUnit.MILLISECONDS)
    catch
      case _: TimeoutException   => fail(s"no answer within $within")
      case e: ExecutionException => fail(s"the call failed: ${e.getCause}", e.getCause)
