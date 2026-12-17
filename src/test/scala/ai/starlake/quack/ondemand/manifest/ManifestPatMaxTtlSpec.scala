package ai.starlake.quack.ondemand.manifest

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import at.favre.lib.crypto.bcrypt.BCrypt
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

class ManifestPatMaxTtlSpec extends AnyFlatSpec with Matchers:

  private val Week       = 604800L
  private val NinetyDays = 7776000L
  private val hash       = BCrypt.withDefaults().hashToString(4, "pw-pw-pw-pw".toCharArray)

  /** acme with a 7 d tenant value; alice (acme) with a 90 d user value; bob (acme) and root (a
    * superuser) with none.
    */
  private def source(): InMemoryControlPlaneStore =
    val s = new InMemoryControlPlaneStore()
    s.upsertTenant(Tenant(id = "acme", displayName = "acme"))
    s.updateTenantPatMaxTtl("acme", Some(Week))
    val alice = s.upsertUserWithHash(Some("acme"), "alice", hash, "user")
    s.setUserPatMaxTtl(alice, Some(NinetyDays))
    s.upsertUserWithHash(Some("acme"), "bob", hash, "user")
    s.upsertUserWithHash(None, "root", hash, "admin")
    s

  private def exported(s: InMemoryControlPlaneStore): ConfigManifest =
    ManifestExporter
      .build(s, Instant.parse("2026-12-17T00:00:00Z"), "test", "test")
      .fold(e => fail(e.message), identity)

  private def userValue(s: InMemoryControlPlaneStore, tenant: Option[String], name: String) =
    s.findUser(tenant, name).flatMap(_.patMaxTtlSec)

  private def tenantValue(s: InMemoryControlPlaneStore) =
    s.listTenants().find(_.id == "acme").flatMap(_.patMaxTtlSec)

  private def importInto(s: InMemoryControlPlaneStore, m: ConfigManifest) =
    ManifestImporter.apply(m, s, requireEncryption = false)

  "export" should "always write both fields, 0 for none" in {
    val m = exported(source())
    m.tenants.find(_.name == "acme").flatMap(_.patMaxTtlSec) shouldBe Some(Week)
    m.users.map(u => u.username -> u.patMaxTtlSec).toMap shouldBe Map(
      "alice" -> Some(NinetyDays),
      "bob"   -> Some(0L),
      "root"  -> Some(0L)
    )
  }

  "import" should "round-trip both values into a fresh store" in {
    val dst = new InMemoryControlPlaneStore()
    importInto(dst, exported(source())) shouldBe Right(())
    tenantValue(dst) shouldBe Some(Week)
    userValue(dst, Some("acme"), "alice") shouldBe Some(NinetyDays)
    userValue(dst, Some("acme"), "bob") shouldBe None
    userValue(dst, None, "root") shouldBe None
  }

  it should "keep the stored values when a manifest has no field" in {
    val s   = source()
    val old = exported(s)
    val m   = old.copy(
      tenants = old.tenants.map(_.copy(patMaxTtlSec = None)),
      users = old.users.map(_.copy(patMaxTtlSec = None))
    )
    importInto(s, m) shouldBe Right(())
    tenantValue(s) shouldBe Some(Week)
    userValue(s, Some("acme"), "alice") shouldBe Some(NinetyDays)
  }

  it should "clear them with 0" in {
    val s   = source()
    val old = exported(s)
    val m   = old.copy(
      tenants = old.tenants.map(_.copy(patMaxTtlSec = Some(0L))),
      users = old.users.map(_.copy(patMaxTtlSec = Some(0L)))
    )
    importInto(s, m) shouldBe Right(())
    tenantValue(s) shouldBe None
    userValue(s, Some("acme"), "alice") shouldBe None
  }

  it should "refuse a value under one hour or negative, naming the row, writing nothing" in {
    val s           = source()
    val old         = exported(s)
    val shortTenant = old.copy(tenants = old.tenants.map(_.copy(patMaxTtlSec = Some(3599L))))
    importInto(s, shortTenant).left.toOption.get.mkString should include("tenant 'acme'")
    val negativeUser = old.copy(
      users =
        old.users.map(u => if u.username == "bob" then u.copy(patMaxTtlSec = Some(-1L)) else u)
    )
    importInto(s, negativeUser).left.toOption.get.mkString should include("user 'bob'")
    tenantValue(s) shouldBe Some(Week)
    userValue(s, Some("acme"), "bob") shouldBe None
  }

  it should "refuse before any row of the manifest is written" in {
    // The in-memory store's atomically does not roll back, so a refusal found while writing would
    // leave the rows written before it: only a refusal of the validation pass leaves none.
    val s   = source()
    val old = exported(s)
    val m   = old.copy(
      tenants = old.tenants.map(_.copy(displayName = "Acme Corp", patMaxTtlSec = Some(0L))) :+
        ManifestTenant(name = "globex"),
      users = old.users.map { u =>
        if u.username == "alice" then u.copy(patMaxTtlSec = Some(0L), email = Some("a@x.io"))
        else if u.username == "bob" then u.copy(patMaxTtlSec = Some(1L))
        else u
      } :+ ManifestUser(tenant = Some("acme"), username = "carol", passwordHash = Some(hash))
    )
    importInto(s, m).left.toOption.get.mkString should include("user 'bob'")
    s.listTenants().map(_.id) shouldBe List("acme")
    s.listTenants().head.displayName shouldBe "acme"
    tenantValue(s) shouldBe Some(Week)
    userValue(s, Some("acme"), "alice") shouldBe Some(NinetyDays)
    s.findUser(Some("acme"), "alice").flatMap(_.email) shouldBe None
    s.findUser(Some("acme"), "carol") shouldBe None
  }

  it should "refuse a value on a superuser" in {
    val s   = source()
    val old = exported(s)
    val m   = old.copy(
      users =
        old.users.map(u => if u.username == "root" then u.copy(patMaxTtlSec = Some(Week)) else u)
    )
    importInto(s, m).left.toOption.get.mkString should include("user 'root'")
    userValue(s, None, "root") shouldBe None
  }

  it should "keep a value above the ceiling and report it" in {
    val s   = source()
    val old = exported(s)
    val m   = old.copy(tenants = old.tenants.map(_.copy(patMaxTtlSec = Some(NinetyDays))))
    ManifestImporter.apply(m, s, requireEncryption = false, patCeilingSec = 2592000L) shouldBe
      Right(())
    tenantValue(s) shouldBe Some(NinetyDays)
    val lines = ManifestImporter.patValuesAboveCeiling(m, 2592000L)
    lines.size shouldBe 2 // the tenant's 90 d and alice's 90 d
    lines.mkString should (include("tenant 'acme'") and include("user 'alice'") and include("30d"))
    ManifestImporter.patValuesAboveCeiling(m, 0L) shouldBe Nil
  }
