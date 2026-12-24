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

class TenantAccessDecisionsSpec extends AnyFlatSpec with Matchers:

  /** "tok-alice" is acme's admin, "tok-other" globex's. */
  private final class Fixture(historyStored: Boolean = true):
    val store = new InMemoryControlPlaneStore()
    val sup   = new PoolSupervisor(new StubQuackBackend(), new NodeLoadTracker, store)
    sup.createTenant(Tenant("acme")).unsafeRunSync()
    sup.createTenant(Tenant("globex")).unsafeRunSync()
    val telemetry = new RecordingTelemetryStore

    private def session(user: String, tenant: String) =
      SessionTokenStore.Session(
        AuthenticatedProfile(user, "admin", Set.empty, Map.empty, "db", Some(tenant)),
        SessionScope(superuser = false, manageableTenants = Set(tenant)),
        Instant.now()
      )

    val lookup: String => Option[SessionTokenStore.Session] = {
      case "tok-alice" => Some(session("alice", "acme"))
      case "tok-other" => Some(session("olga", "globex"))
      case _           => None
    }
    val handlers = new TenantHandlers(
      sup,
      patPolicy = PatPolicy(0L, (_, _) => Nil),
      tenantDeleteEnabled = true,
      onAuthChanged = _ => (),
      audit = new AuditRecorder(telemetry, lookup),
      historyStored = historyStored
    )

    def set(mode: String, tenant: String = "acme", as: String = "tok-alice") =
      handlers
        .setAccessDecisions(SetAccessDecisionsRequest(tenant, mode), Some(as))(k =>
          if k.contains("root") then SessionScope.Superuser
          else k.flatMap(lookup).map(_.scope).getOrElse(SessionScope.NoAccess)
        )
        .unsafeRunSync()

    def stored: Option[Boolean] =
      store.listTenants().find(_.id == "acme").flatMap(_.accessDecisions)

  "setAccessDecisions" should "let a tenant's admin set on, off and default, each audited" in {
    val f = Fixture()
    List(
      ("on", Some(true), "default"),
      ("off", Some(false), "on"),
      ("default", None, "off")
    ).foreach { (mode, expected, old) =>
      f.set(mode).map(_.accessDecisions) shouldBe Right(mode)
      f.stored shouldBe expected
      f.sup.getTenant("acme").flatMap(_.accessDecisions) shouldBe expected
      val e = f.telemetry.events.last
      (e.action, e.outcome, e.tenant) shouldBe
        (("tenant.access-decisions.set", "ok", Some("acme")))
      e.detail shouldBe Map("old" -> old, "new" -> mode)
    }
  }

  it should "refuse another tenant's admin, the write audited as denied" in {
    val f = Fixture()
    f.set("on", as = "tok-other").left.map(e => (e._1, e._2.error)) shouldBe
      Left((StatusCode.Forbidden, "tenant_forbidden"))
    f.stored shouldBe None
    f.telemetry.events.map(e => (e.action, e.outcome)).toList shouldBe
      List(("tenant.access-decisions.set", "denied"))
  }

  it should "say so when there is no store to record in" in
    List(true, false).foreach { stored =>
      val f = Fixture(historyStored = stored)
      List("on", "off", "default").foreach { mode =>
        withClue(s"stored=$stored mode=$mode") {
          f.set(mode).map(_.accessDecisionsWarning.isDefined) shouldBe
            Right(mode == "on" && !stored)
        }
      }
    }

  it should "refuse an unknown mode and write nothing" in {
    val f = Fixture()
    f.set("yes").left.map(e => (e._1, e._2.error)) shouldBe
      Left((StatusCode.BadRequest, "invalid_mode"))
    f.stored shouldBe None
    f.telemetry.events shouldBe empty
  }

  it should "answer 404 for an unknown tenant" in {
    Fixture().set("on", tenant = "nope", as = "root").left.map(e => (e._1, e._2.error)) shouldBe
      Left((StatusCode.NotFound, "not_found"))
  }
