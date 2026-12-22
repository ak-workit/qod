package ai.starlake.quack.ondemand.manifest

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.api.{ErrorResponse, ManifestHandlers, ManifestImportSummary}
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.ha.StateChangePublisher
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import sttp.model.StatusCode

import java.time.Instant
import scala.collection.mutable.ListBuffer

/** The tenant's MCP OAuth opt-out in a manifest (issue #496): `tenants[].mcpOAuth`. */
class ManifestMcpOAuthSpec extends AnyFlatSpec with Matchers:

  private def source(): InMemoryControlPlaneStore =
    val s = new InMemoryControlPlaneStore()
    s.upsertTenant(Tenant(id = "acme", displayName = "acme"))
    s.upsertTenant(Tenant(id = "globex", displayName = "globex"))
    s.updateTenantMcpOAuthDisabled("globex", disabled = true)
    s

  private def exported(s: InMemoryControlPlaneStore): ConfigManifest =
    ManifestExporter
      .build(s, Instant.parse("2026-12-21T00:00:00Z"), "test", "test")
      .fold(e => fail(e.message), identity)

  private def off(s: InMemoryControlPlaneStore, id: String) =
    s.listTenants().find(_.id == id).map(_.mcpOAuthDisabled)

  "export" should "always write mcpOAuth, false for a tenant that turned it off" in {
    exported(source()).tenants.map(t => t.name -> t.mcpOAuth).toMap shouldBe
      Map("acme" -> Some(true), "globex" -> Some(false))
  }

  "import" should "round-trip the opt-out into a fresh store" in {
    val dst = new InMemoryControlPlaneStore()
    ManifestImporter.apply(exported(source()), dst, requireEncryption = false) shouldBe Right(())
    (off(dst, "acme"), off(dst, "globex")) shouldBe ((Some(false), Some(true)))
  }

  it should "keep the stored value when a manifest has no field" in {
    val s   = source()
    val old = exported(s)
    ManifestImporter.apply(
      old.copy(tenants = old.tenants.map(_.copy(mcpOAuth = None))),
      s,
      requireEncryption = false
    ) shouldBe Right(())
    off(s, "globex") shouldBe Some(true)
  }

  it should "turn it off and back on" in {
    val s                    = source()
    val old                  = exported(s)
    def withAcme(v: Boolean) =
      old.copy(tenants =
        old.tenants.map(t => if t.name == "acme" then t.copy(mcpOAuth = Some(v)) else t)
      )
    ManifestImporter.apply(withAcme(false), s, requireEncryption = false) shouldBe Right(())
    off(s, "acme") shouldBe Some(true)
    ManifestImporter.apply(withAcme(true), s, requireEncryption = false) shouldBe Right(())
    off(s, "acme") shouldBe Some(false)
  }

  it should "decode a tenant written before the field" in {
    import ConfigManifest.given
    io.circe.parser.decode[ManifestTenant]("""{"name":"acme"}""").map(_.mcpOAuth) shouldBe Right(
      None
    )
  }

  /** Answers one grant id per tenant it turns off, as the Postgres store answers the grants it
    * revoked (a tenant already off holds no live grant).
    */
  private final class RevokingStore extends InMemoryControlPlaneStore:
    override def updateTenantMcpOAuthDisabled(tenantId: String, disabled: Boolean): List[String] =
      val wasOn = listTenants().find(_.id == tenantId).exists(!_.mcpOAuthDisabled)
      super.updateTenantMcpOAuthDisabled(tenantId, disabled)
      if disabled && wasOn then List(s"oag-$tenantId") else Nil

  private def revokingSource(): RevokingStore =
    val s = new RevokingStore()
    s.upsertTenant(Tenant(id = "acme", displayName = "acme"))
    s.upsertTenant(Tenant(id = "globex", displayName = "globex"))
    s.updateTenantMcpOAuthDisabled("globex", disabled = true)
    s

  private def handlerOf(
      store: InMemoryControlPlaneStore,
      revoked: List[String] => Unit,
      publish: StateChangePublisher = StateChangePublisher.noop
  ): ManifestHandlers =
    val sup =
      new PoolSupervisor(StubQuackBackend.noop(), new NodeLoadTracker, store, publish = publish)
    new ManifestHandlers(
      store,
      sup,
      managerVersion = "test",
      hostname = "host",
      requireEncryption = false,
      mcpOAuthRevoked = revoked
    )

  /** Exports through `h`, then imports the export with acme's OAuth turned off. */
  private def turnAcmeOff(
      h: ManifestHandlers
  ): IO[Either[(StatusCode, ErrorResponse), ManifestImportSummary]] =
    val yaml = h.exportYaml(None)(_ => SessionScope.Superuser).unsafeRunSync().toOption.get
    h.importYaml(yaml.replace("mcpOAuth: true", "mcpOAuth: false"), None)(_ =>
      SessionScope.Superuser
    )

  "the manifest handler" should "end the revoked grants before the cache reload, which may fail" in {
    val failing = new StateChangePublisher:
      def topologyChanged(): Unit = throw new RuntimeException("notify down")
      def rbacChanged(): Unit     = ()
    val handed = ListBuffer.empty[List[String]]
    val h      = handlerOf(revokingSource(), ids => handed += ids, failing)
    a[RuntimeException] should be thrownBy turnAcmeOff(h).unsafeRunSync()
    handed.toList shouldBe List(List("oag-acme"))
  }

  it should "answer a committed import when ending its revoked grants fails" in {
    val s = revokingSource()
    val h = handlerOf(s, _ => throw new RuntimeException("kill failed"))
    turnAcmeOff(h).unsafeRunSync().map(_.tenants) shouldBe Right(2)
    off(s, "acme") shouldBe Some(true)
  }
