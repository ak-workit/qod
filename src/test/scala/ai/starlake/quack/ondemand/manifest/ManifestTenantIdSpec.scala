package ai.starlake.quack.ondemand.manifest

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

/** A manifest names a tenant by its id alone. A display name is a label, and it can equal another
  * tenant's id: here `t-globex` is labelled `initech`, the id of another tenant, and sorts before
  * it, so a lookup that read labels wrote `initech`'s entry onto `t-globex`.
  */
class ManifestTenantIdSpec extends AnyFlatSpec with Matchers:

  private def store(): InMemoryControlPlaneStore =
    val s = new InMemoryControlPlaneStore()
    s.upsertTenant(Tenant(id = "initech", displayName = "zz initech"))
    s.upsertTenant(Tenant(id = "t-globex", displayName = "initech"))
    s.upsertTenant(Tenant(id = "t-acme", displayName = "Acme"))
    s

  private def manifest(
      tenants: List[ManifestTenant] = Nil,
      roles: List[ManifestRole] = Nil,
      groups: List[ManifestGroup] = Nil,
      users: List[ManifestUser] = Nil
  ): ConfigManifest =
    ConfigManifest(
      ConfigManifest.ApiVersion,
      ConfigManifest.Kind,
      Instant.parse("2026-12-22T00:00:00Z"),
      ExportedFrom("test", "test"),
      tenants,
      roles,
      groups,
      users
    )

  private def imported(m: ConfigManifest, s: InMemoryControlPlaneStore) =
    ManifestImporter.apply(m, s, requireEncryption = false)

  private def tenant(s: InMemoryControlPlaneStore, id: String): Tenant =
    s.listTenants().find(_.id == id).getOrElse(fail(s"no tenant $id"))

  "An import" should "write a tenant's entry on the tenant of that id, not on one labelled so" in {
    val s = store()
    imported(
      manifest(
        tenants = List(ManifestTenant(name = "initech", disabled = true, mcpOAuth = Some(false))),
        roles = List(ManifestRole(tenant = "initech", name = "analyst")),
        groups = List(ManifestGroup(tenant = "initech", name = "bi")),
        users = List(
          ManifestUser(tenant = Some("initech"), username = "ina", password = Some("pw"))
        )
      ),
      s
    ) shouldBe Right(())
    (tenant(s, "initech").disabled, tenant(s, "initech").mcpOAuthDisabled) shouldBe ((true, true))
    val globex = tenant(s, "t-globex")
    (globex.displayName, globex.disabled, globex.mcpOAuthDisabled) shouldBe
      (("initech", false, false))
    s.findRole("initech", "analyst") should not be empty
    s.findRole("t-globex", "analyst") shouldBe None
    s.findGroup("t-globex", "bi") shouldBe None
    s.findUser(Some("initech"), "ina") should not be empty
    s.findUser(Some("t-globex"), "ina") shouldBe None
  }

  it should "refuse a tenant entry named by a stored display name, naming the id to write" in {
    val s    = store()
    val errs = imported(manifest(tenants = List(ManifestTenant(name = "Acme"))), s).left.toOption
    errs.toList.flatten shouldBe List(
      "tenant 'Acme' is a display name, and a manifest names a tenant by its id: write 't-acme'"
    )
    s.listTenants().map(_.id).toSet shouldBe Set("initech", "t-globex", "t-acme")
  }

  it should "refuse a role, a group, a user and a pool grant naming a display name" in {
    val hint = "is a display name, and a manifest names a tenant by its id: write 't-acme'"
    val s    = store()
    List(
      manifest(roles = List(ManifestRole(tenant = "Acme", name = "analyst"))),
      manifest(groups = List(ManifestGroup(tenant = "Acme", name = "bi"))),
      manifest(users = List(ManifestUser(tenant = Some("Acme"), username = "ann"))),
      manifest(users =
        List(
          ManifestUser(
            tenant = None,
            username = "root",
            poolGrants = List(ManifestPoolGrant(pool = None, tenant = Some("Acme")))
          )
        )
      )
    ).foreach { m =>
      withClue(s"$m: ") {
        ManifestImporter
          .validate(m, s)
          .left
          .toOption
          .toList
          .flatten
          .count(_.contains(hint)) shouldBe
          1
      }
    }
  }

  it should "keep a stored tenant's display name when its entry gives none" in {
    val s = store()
    imported(manifest(tenants = List(ManifestTenant(name = "t-acme"))), s) shouldBe Right(())
    tenant(s, "t-acme").displayName shouldBe "Acme"
    // A blank stored one is none: the tenant takes its id.
    s.upsertTenant(tenant(s, "t-acme").copy(displayName = ""))
    imported(manifest(tenants = List(ManifestTenant(name = "t-acme"))), s) shouldBe Right(())
    tenant(s, "t-acme").displayName shouldBe "t-acme"
  }

  it should "refuse a display name another tenant holds, before anything is written" in {
    val s = store()
    // `hub` gives no display name, so it takes its id, which t-acme's entry takes too.
    val m = manifest(tenants =
      List(
        ManifestTenant(name = "t-acme", displayName = "hub"),
        ManifestTenant(name = "hub")
      )
    )
    imported(m, s).left.toOption.toList.flatten shouldBe List(
      "tenant 'hub': display name 'hub' is taken by tenant 't-acme'"
    )
    imported(
      manifest(tenants = List(ManifestTenant("t-acme", displayName = "initech"))),
      s
    ).left.toOption.toList.flatten shouldBe List(
      "tenant 't-acme': display name 'initech' is taken by tenant 't-globex'"
    )
    s.listTenants().map(t => t.id -> t.displayName).toMap shouldBe
      Map("initech" -> "zz initech", "t-globex" -> "initech", "t-acme" -> "Acme")
  }

  it should "create a tenant whose id is the label of another tenant it lists" in {
    val s = store()
    s.upsertTenant(Tenant(id = "t-acme", displayName = "hub"))
    imported(
      manifest(tenants =
        List(
          ManifestTenant(name = "t-acme", displayName = "hub"),
          ManifestTenant(name = "hub", displayName = "the hub")
        )
      ),
      s
    ) shouldBe Right(())
    tenant(s, "hub").displayName shouldBe "the hub"
    tenant(s, "t-acme").displayName shouldBe "hub"
  }

  it should "read a tenant's name in any letter case, wherever the manifest names it" in {
    val s = store()
    val m = manifest(
      tenants = List(ManifestTenant(name = "Umbrella", displayName = "Umbrella Corp")),
      roles = List(ManifestRole(tenant = "umbrella", name = "analyst")),
      users = List(
        ManifestUser(
          tenant = Some("UMBRELLA"),
          username = "uma",
          password = Some("pw"),
          roles = List("analyst")
        )
      )
    )
    // Once to create it, once over the stored tenant.
    (1 to 2).foreach(_ => imported(m, s) shouldBe Right(()))
    tenant(s, "umbrella").displayName shouldBe "Umbrella Corp"
    val uma = s.findUser(Some("umbrella"), "uma").map(_.id).getOrElse(fail("no user uma"))
    s.listDirectRolesForUser(uma) shouldBe s.findRole("umbrella", "analyst").map(_.id).toList
  }

  it should "refuse two entries that name one tenant in two letter cases" in {
    val twice = manifest(tenants = List(ManifestTenant("Initech"), ManifestTenant("initech")))
    ManifestImporter
      .validate(twice, store())
      .left
      .toOption
      .toList
      .flatten
      .exists(_.contains("duplicate tenant name")) shouldBe true
  }

  it should "write no user whose tenant went away after the manifest was checked" in {
    // Deleted by another writer between the check and the import's transaction.
    val s = new InMemoryControlPlaneStore():
      override def atomically[A](f: => A): A =
        deleteTenant("initech")
        f
    s.upsertTenant(Tenant(id = "initech", displayName = "Initech"))
    val errs = imported(
      manifest(users =
        List(
          ManifestUser(
            tenant = Some("initech"),
            username = "ina",
            password = Some("pw"),
            kind = "admin"
          )
        )
      ),
      s
    ).left.toOption
    errs.toList.flatten shouldBe List(
      "users[]: 'ina': tenant 'initech' not found after tenant pass"
    )
    s.listUsers(None) shouldBe Nil
  }
