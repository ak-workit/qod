package ai.starlake.quack.ondemand.manifest

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PostgresControlPlaneStore}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import java.time.Instant
import scala.util.Try

/** What [[ManifestTenantIdSpec]] cannot show on its in-memory store: Postgres keeps display names
  * unique, and it can hold users whose tenant row is gone.
  */
class ManifestTenantIdPostgresSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodmanifestid")

  /** `test` over a fresh control plane, with a function running one statement on it directly. */
  private def withStore(test: (PostgresControlPlaneStore, String => Unit) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodmanifestid_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      def execute(sql: String): Unit =
        val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
        try
          val st = c.createStatement()
          try st.executeUpdate(sql)
          finally st.close()
        finally c.close()
      try test(store, execute)
      finally store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def imported(
      s: PostgresControlPlaneStore,
      tenants: List[ManifestTenant],
      users: List[ManifestUser] = Nil
  ) =
    ManifestImporter.apply(
      ConfigManifest(
        ConfigManifest.ApiVersion,
        ConfigManifest.Kind,
        Instant.parse("2026-12-22T00:00:00Z"),
        ExportedFrom("test", "test"),
        tenants,
        Nil,
        Nil,
        users
      ),
      s,
      requireEncryption = false
    )

  private def labels(s: PostgresControlPlaneStore): Map[String, String] =
    s.listTenants().map(t => t.id -> t.displayName).toMap

  "An import" should "write a tenant whose id labels another tenant, and move neither label" in
    withStore { (s, _) =>
      s.upsertTenant(Tenant(id = "initech", displayName = "zz initech"))
      s.upsertTenant(Tenant(id = "t-globex", displayName = "initech"))
      imported(s, List(ManifestTenant(name = "initech", disabled = true))) shouldBe Right(())
      s.listTenants().filter(_.disabled).map(_.id) shouldBe List("initech")
      labels(s) shouldBe Map("initech" -> "zz initech", "t-globex" -> "initech")
    }

  it should "refuse a display name still held when its entry is written, and write nothing" in
    withStore { (s, _) =>
      s.upsertTenant(Tenant(id = "acme", displayName = "One"))
      s.upsertTenant(Tenant(id = "globex", displayName = "Two"))
      val toTwo   = ManifestTenant(name = "acme", displayName = "Two")
      val toOne   = ManifestTenant(name = "globex", displayName = "One")
      val toThree = toOne.copy(displayName = "Three")
      // Entries are written in order, and the store refuses the first of a swap.
      List(List(toTwo, toOne), List(toTwo, toThree)).foreach { tenants =>
        imported(s, tenants).left.toOption.toList.flatten should contain(
          "tenant 'acme': display name 'Two' is taken by tenant 'globex'"
        )
        labels(s) shouldBe Map("acme" -> "One", "globex" -> "Two")
      }
      // Listed the other way round, the name is free by then.
      imported(s, List(toThree, toTwo)) shouldBe Right(())
      labels(s) shouldBe Map("acme" -> "Two", "globex" -> "Three")
    }

  it should "take no password from a user an earlier tenant of that name left behind" in
    withStore { (s, execute) =>
      // What a tenant delete before #265 left: users whose tenant row is gone.
      s.upsertTenant(Tenant(id = "ghost", displayName = "ghost"))
      s.upsertUserWithHash(Some("ghost"), "gail", "old-hash", "admin")
      execute("DELETE FROM qodstate_tenant WHERE id = 'ghost'")
      s.getPasswordHash(Some("ghost"), "gail") shouldBe Some("old-hash")

      val gail = ManifestUser(tenant = Some("ghost"), username = "gail", kind = "admin")
      imported(s, List(ManifestTenant(name = "ghost")), List(gail)).left.toOption.toList.flatten
        .filter(_.contains("gail")) shouldBe List(
        "users[]: 'gail' has no password and no prior credential in the manager"
      )
      s.listTenants() shouldBe Nil
    }

  it should "carry a stored user's password over, whatever case the manifest writes the tenant in" in
    withStore { (s, _) =>
      s.upsertTenant(Tenant(id = "acme", displayName = "Acme Corp"))
      s.upsertUserWithHash(Some("acme"), "ann", "kept-hash", "user")
      val ann = ManifestUser(tenant = Some("ACME"), username = "ann")
      imported(s, List(ManifestTenant(name = "Acme")), List(ann)) shouldBe Right(())
      s.getPasswordHash(Some("acme"), "ann") shouldBe Some("kept-hash")
      labels(s) shouldBe Map("acme" -> "Acme Corp")
    }
