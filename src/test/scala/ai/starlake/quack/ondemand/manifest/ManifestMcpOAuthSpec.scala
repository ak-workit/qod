package ai.starlake.quack.ondemand.manifest

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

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
