package ai.starlake.quack.ondemand.api

import ai.starlake.quack.model.RunningNode
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.route.NodeLoad
import cats.effect.IO
import sttp.model.StatusCode

import java.util.concurrent.atomic.{AtomicBoolean, AtomicReference}
import scala.concurrent.duration.FiniteDuration

/** `servesPool` is asked by [[readyNodes]] once the database answers (see [[NodeReadiness]]). */
final class HealthHandler(
    sup: PoolSupervisor,
    dbHealthy: () => Boolean,
    servesPool: () => Boolean = () => true
):

  private def snapshot: HealthResponse =
    val pools = sup.list()
    HealthResponse("ok", pools.size, pools.map(_.size).sum)

  /** Liveness probe: always 200 while the JVM is alive. No Postgres gate. */
  def health: IO[Either[StatusCode, HealthResponse]] = IO.delay(Right(snapshot))

  /** Readiness probe: 503 until Postgres is reachable. Anyone can call it, and `dbHealthy` can wait
    * on the database, so it runs off the compute threads.
    */
  def ready: IO[Either[StatusCode, HealthResponse]] = readyIf(dbHealthy())

  /** [[ready]], and 503 also while no pool can take a query. */
  def readyNodes: IO[Either[StatusCode, HealthResponse]] = readyIf(dbHealthy() && servesPool())

  private def readyIf(ok: => Boolean): IO[Either[StatusCode, HealthResponse]] = IO.blocking {
    if ok then Right(snapshot)
    else Left(StatusCode.ServiceUnavailable)
  }

/** Whether at least one pool in use can take a query: one with a node routing can pick
  * ([[NodeLoad.routable]]), a suspended one, which a query wakes, or one woken less than `wakeHold`
  * ago, which holds its queries until its node serves. With no pool in use the answer is yes.
  */
final class NodeReadiness(
    sup: PoolSupervisor,
    loadOf: RunningNode => NodeLoad,
    wakeHold: FiniteDuration
):

  def servesPool(): Boolean =
    val inUse = sup.list().filter { p =>
      !p.disabled && p.distribution.total > 0 && !sup.tenantDisabled(p.key.tenant)
    }
    inUse.isEmpty || inUse.exists { p =>
      p.suspended || sup.wokenWithin(p.key, wakeHold) || p.nodes.exists(n => loadOf(n).routable)
    }

/** Whether the database answered lately, for the readiness probe. Anyone can call that probe, and a
  * stalled database makes a ping wait for seconds. So one ping runs at a time, about once per
  * `ttlNanos`, and every other caller gets the last answer at once: false until there is one, and
  * false once a `true` is twice `ttlNanos` old, so that a slow ping cannot keep a dead database
  * ready. `ping` must bound its own time: while it runs, no other ping starts.
  */
final class CachedDbHealth(
    ping: () => Boolean,
    ttlNanos: Long = 5000000000L,
    nanoTime: () => Long = () => System.nanoTime()
):
  private val last    = new AtomicReference[Option[(Long, Boolean)]](None)
  private val pinging = new AtomicBoolean(false)

  def healthy(): Boolean =
    val known = last.get()
    val now   = nanoTime()
    if known.exists((at, _) => now - at < ttlNanos) || !pinging.compareAndSet(false, true) then
      known.exists((at, answer) => answer && now - at < 2 * ttlNanos)
    else
      try
        val answer = ping()
        last.set(Some((now, answer)))
        answer
      finally pinging.set(false)
