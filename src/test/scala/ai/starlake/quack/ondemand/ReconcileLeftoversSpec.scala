package ai.starlake.quack.ondemand

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.model.{
  NodeSpec,
  PoolKey,
  Role,
  RoleDistribution,
  RunningNode,
  Tenant,
  TenantDbKind
}
import ai.starlake.quack.ondemand.runtime.QuackBackend
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import scala.collection.concurrent.TrieMap

/** What a repair pass does about a pool deleted while the pass waited for its lock: it does not
  * start it again.
  */
class ReconcileLeftoversSpec extends AnyFlatSpec with Matchers:

  /** Refuses the start of an id that runs already, as Kubernetes does for a pod's name. `onPass`
    * runs once, as a repair pass has read what runs and before it repairs any pool.
    */
  private final class NamedBackend extends QuackBackend:
    val running                                = TrieMap.empty[String, RunningNode]
    private val starts                         = new AtomicInteger(0)
    @volatile var onPass: IO[Unit]             = IO.unit
    @volatile var listingFails                 = false
    def allowsLocalFiles                       = true
    def start(spec: NodeSpec): IO[RunningNode] = IO {
      val n = node(spec.poolKey, spec.nodeId, spec.role)
      if running.putIfAbsent(spec.nodeId, n).isDefined then
        throw new RuntimeException(s"pods \"${spec.nodeId}\" already exists")
      n
    }
    def node(key: PoolKey, id: String, role: Role = Role.Dual): RunningNode =
      RunningNode(
        id,
        key,
        role,
        s"$id.svc",
        8080,
        s"tok-${starts.incrementAndGet()}",
        None,
        Some(id),
        Instant.EPOCH,
        maxConcurrent = 0
      )
    def stop(key: PoolKey, id: String): IO[Unit]                    = IO { running.remove(id); () }
    def isAlive(id: String): Boolean                                = running.contains(id)
    def discoverExisting(): IO[List[RunningNode]]                   = IO.pure(Nil)
    def cleanup(): IO[Unit]                                         = IO.unit
    override def liveNodeIds(key: PoolKey): IO[Option[Set[String]]] =
      IO(Option.when(!listingFails)(running.values.filter(_.poolKey == key).map(_.nodeId).toSet))
    override def liveListing(): IO[Option[QuackBackend.LiveListing]] = IO.defer {
      val seen = running.values.toList
      val once = onPass
      onPass = IO.unit
      once.as(Option.when(!listingFails)(new QuackBackend.LiveListing:
        def live(key: PoolKey): Set[String] = seen.filter(_.poolKey == key).map(_.nodeId).toSet
        def atRecorded(node: RunningNode): Boolean = true))
    }

  private final class Fx(size: Int):
    val backend = new NamedBackend
    val store   = new InMemoryControlPlaneStore()
    val locks   = new TallyPoolLocker
    val sup     = new PoolSupervisor(backend, new NodeLoadTracker, store, locks = locks)
    val key     = PoolKey("acme", "acme_db", "bi")
    sup.createTenant(Tenant("acme")).unsafeRunSync()
    sup
      .createTenantDb("acme", "db", TenantDbKind.InMemory, Map.empty, "", writerTrusted = true)
      .unsafeRunSync()
    sup.createPool(key, RoleDistribution(0, 0, size)).unsafeRunSync()
    val pid: String = sup.poolId(key).get

  "a pool deleted while a repair pass waits for it" should "not be started again" in {
    val fx = new Fx(2)
    fx.backend.onPass = fx.sup.deletePool(fx.key, force = true)
    fx.sup.reconcile().unsafeRunSync()
    fx.sup.get(fx.key) shouldBe None
    fx.backend.running.keySet shouldBe empty
  }

  it should "not be started again when another replica deleted it" in {
    val fx = new Fx(2)
    // The peer's delete: nodes stopped, rows gone. This replica's cache still lists the pool.
    fx.backend.onPass = IO {
      fx.backend.running.clear()
      fx.store.deleteNodesForPool(fx.pid)
      fx.store.deletePool(fx.pid)
    }
    fx.sup.reconcile().unsafeRunSync()
    fx.backend.running.keySet shouldBe empty
  }
