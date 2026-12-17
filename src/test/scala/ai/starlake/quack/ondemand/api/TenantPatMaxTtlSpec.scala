package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.auth.{PatPolicy, SessionScope}
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import sttp.model.StatusCode

import java.time.Instant
import java.util.concurrent.atomic.AtomicBoolean

class TenantPatMaxTtlSpec extends AnyFlatSpec with Matchers:

  private val SevenDays  = 604800L
  private val ThirtyDays = 2592000L

  /** "tok-alice" is acme's admin calling with the token pat-1; "sess-alice" the same admin with a
    * login session; "tok-other" globex's admin. Once `stopped` is set (by the tenant write, as a
    * decrease that stops pat-1 would), "tok-alice" no longer resolves: the audit row must still
    * name alice and pat-1.
    */
  private final class Fixture(stops: List[String] = List("pat-1", "pat-2"), ceiling: Long = 0L):
    val stopped = new AtomicBoolean(false)
    val store   = new InMemoryControlPlaneStore() {
      override def updateTenantPatMaxTtl(tenantId: String, sec: Option[Long]): Unit =
        super.updateTenantPatMaxTtl(tenantId, sec)
        stopped.set(true)
    }
    val sup = new PoolSupervisor(new StubQuackBackend(), new NodeLoadTracker, store)
    sup.createTenant(Tenant("acme")).unsafeRunSync()
    sup.createTenant(Tenant("globex")).unsafeRunSync()
    val asked     = scala.collection.mutable.ListBuffer.empty[(String, Option[Long])]
    val telemetry = new RecordingTelemetryStore

    private def session(user: String, tenant: String) =
      SessionTokenStore.Session(
        AuthenticatedProfile(user, "admin", Set.empty, Map.empty, "db", Some(tenant)),
        SessionScope(superuser = false, manageableTenants = Set(tenant)),
        Instant.now()
      )

    val lookup: String => Option[SessionTokenStore.Session] = {
      case "tok-alice" if !stopped.get() => Some(session("alice", "acme"))
      case "sess-alice"                  => Some(session("alice", "acme"))
      case "tok-other"                   => Some(session("olga", "globex"))
      case _                             => None
    }
    val audit = new AuditRecorder(
      telemetry,
      lookup,
      patIdOf = {
        case "tok-alice" if !stopped.get() => Some("pat-1")
        case "tok-other"                   => Some("pat-9")
        case _                             => None
      }
    )
    val handlers = new TenantHandlers(
      sup,
      patPolicy = PatPolicy(
        ceiling,
        (t, s) =>
          asked += ((t, s))
          stops
      ),
      tenantDeleteEnabled = true,
      onAuthChanged = _ => (),
      audit = audit
    )
    val scopeOf: SessionScope.Resolver =
      k => k.flatMap(lookup).map(_.scope).getOrElse(SessionScope.NoAccess)

    def set(sec: Long, dryRun: Boolean = false, as: String = "tok-alice", tenant: String = "acme") =
      handlers
        .setPatMaxTtl(SetTenantPatMaxTtlRequest(tenant, sec, dryRun), Some(as))(scopeOf)
        .unsafeRunSync()

    def stored: Option[Long] = sup.getTenant("acme").flatMap(_.patMaxTtlSec)

  "setPatMaxTtl" should "store the value, answer what it stopped and audit it" in {
    val f = Fixture()
    f.set(SevenDays) shouldBe Right(TenantPatMaxTtlResponse("acme", 2, stopsCaller = true))
    f.stored shouldBe Some(SevenDays)
    f.asked.toList shouldBe List(("acme", Some(SevenDays)))
    val e = f.telemetry.events.last
    e.action shouldBe "tenant.pat-max-ttl.set"
    e.outcome shouldBe "ok"
    e.tenant shouldBe Some("acme")
    e.detail shouldBe Map("old" -> "none", "new" -> "7d", "stops" -> "2")
  }

  it should "name the admin whose own token the decrease stopped" in {
    val f = Fixture()
    f.set(SevenDays)
    f.stopped.get() shouldBe true
    val e = f.telemetry.events.last
    e.actor shouldBe "alice"
    e.patId shouldBe Some("pat-1")
  }

  it should "clear the value with 0" in {
    val f = Fixture(stops = Nil)
    // As a session: the fixture's "tok-alice" stops resolving after any write.
    f.set(SevenDays, as = "sess-alice")
    f.set(0L, as = "sess-alice") shouldBe
      Right(TenantPatMaxTtlResponse("acme", 0, stopsCaller = false))
    f.stored shouldBe None
    f.asked.last shouldBe (("acme", None))
    f.telemetry.events.last.detail shouldBe Map("old" -> "7d", "new" -> "none", "stops" -> "0")
  }

  "a dry run" should "answer the same and write and audit nothing" in {
    val f = Fixture()
    f.set(SevenDays, dryRun = true) shouldBe
      Right(TenantPatMaxTtlResponse("acme", 2, stopsCaller = true))
    f.stored shouldBe None
    f.telemetry.events shouldBe empty
  }

  it should "say stopsCaller false for a session" in {
    val f = Fixture()
    f.set(SevenDays, dryRun = true, as = "sess-alice") shouldBe
      Right(TenantPatMaxTtlResponse("acme", 2, stopsCaller = false))
  }

  it should "say stopsCaller false when the caller's token is not among them" in {
    val f = Fixture(stops = List("pat-2"))
    f.set(SevenDays, dryRun = true) shouldBe
      Right(TenantPatMaxTtlResponse("acme", 1, stopsCaller = false))
  }

  "another tenant's admin" should "be refused, the write audited as denied" in {
    val f = Fixture()
    f.set(SevenDays, as = "tok-other").left.map(e => (e._1, e._2.error)) shouldBe
      Left((StatusCode.Forbidden, "tenant_forbidden"))
    f.stored shouldBe None
    f.telemetry.events.map(e => (e.action, e.outcome)).toList shouldBe
      List(("tenant.pat-max-ttl.set", "denied"))
    f.asked shouldBe empty
  }

  it should "be refused on a dry run too, which is not audited" in {
    val f = Fixture()
    f.set(SevenDays, dryRun = true, as = "tok-other").left.map(_._2.error) shouldBe
      Left("tenant_forbidden")
    f.telemetry.events shouldBe empty
  }

  "a value" should "be refused above the ceiling, under one hour and negative" in {
    val f = Fixture(ceiling = ThirtyDays)
    f.set(ThirtyDays + 1).left.map(_._2.error) shouldBe Left("pat_ttl_above_ceiling")
    f.set(3599L).left.map(_._2.error) shouldBe Left("invalid_pat_ttl")
    f.set(-1L).left.map(_._2.error) shouldBe Left("invalid_pat_ttl")
    f.set(ThirtyDays) shouldBe a[Right[?, ?]]
    f.stored shouldBe Some(ThirtyDays)
  }

  "an unknown tenant" should "be 404 for a superuser" in {
    val f   = Fixture()
    val out = f.handlers
      .setPatMaxTtl(SetTenantPatMaxTtlRequest("nope", SevenDays), Some("root"))(_ =>
        SessionScope.Superuser
      )
      .unsafeRunSync()
    out.left.map(_._2.error) shouldBe Left("not_found")
  }
