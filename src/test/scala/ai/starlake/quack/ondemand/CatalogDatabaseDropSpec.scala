package ai.starlake.quack.ondemand

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.model.{PoolKey, RoleDistribution, Tenant, TenantDbKind}
import ai.starlake.quack.ondemand.runtime.testkit.{LogCapture, StubQuackBackend}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{InMemoryControlPlaneStore, PostgresDbAdmin}
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager

/** Deleting a database drops its whole Postgres database, so only one that nothing else uses.
  *
  * Skipped when no local Postgres is reachable.
  */
class CatalogDatabaseDropSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qoddrop")

  private final class World(val tenant: String):
    /** The real DuckLake init in place of one that does nothing. */
    var real  = false
    val store = new InMemoryControlPlaneStore()
    val sup   = new PoolSupervisor(
      new StubQuackBackend(),
      new NodeLoadTracker,
      store,
      defaultMetastore = Map(
        "pgHost"     -> TestPostgres.pgHost,
        "pgPort"     -> TestPostgres.pgPort.toString,
        "pgUser"     -> TestPostgres.pgUser,
        "pgPassword" -> TestPostgres.pgPass,
        "dbName"     -> "qod",
        "schemaName" -> "main",
        "dataPath"   -> "/data/ducklake"
      ),
      dbAdmin = new PostgresDbAdmin(
        TestPostgres.pgHost,
        TestPostgres.pgPort.toString,
        TestPostgres.pgUser,
        TestPostgres.pgPass
      ),
      duckLakeInitializer = (m, encrypted, createMissing) =>
        if real then DuckLakeInitializer.initBlocking(m, encrypted, createMissing)
    )
    sup.createTenant(Tenant(tenant)).unsafeRunSync()

    def create(suffix: String, metastore: Map[String, String] = Map.empty): String =
      sup
        .createTenantDb(
          tenant,
          suffix,
          TenantDbKind.DuckLake,
          metastore,
          s"/data/$tenant-$suffix",
          writerTrusted = true
        )
        .unsafeRunSync()
        .fold(e => fail(e.message), _.name)

    def delete(name: String): Unit =
      sup.deleteTenantDb(tenant, name).unsafeRunSync() shouldBe Right(())

  private def catalogIn(db: String, schema: String): Unit =
    TestPostgres.psql(db, s"CREATE SCHEMA IF NOT EXISTS $schema")
    TestPostgres.psql(db, s"CREATE TABLE $schema.ducklake_metadata (key text, value text)")

  private def exists(db: String): Boolean =
    val c = DriverManager.getConnection(
      TestPostgres.dbUrl("postgres"),
      TestPostgres.pgUser,
      TestPostgres.pgPass
    )
    try
      val ps = c.prepareStatement("SELECT 1 FROM pg_database WHERE datname = ?")
      ps.setString(1, db)
      ps.executeQuery().next()
    finally c.close()

  private def withWorld(test: World => Unit): Unit =
    TestPostgres.ensureReachable()
    val tenant = s"qoddrop${System.nanoTime()}"
    try test(new World(tenant))
    finally
      List("one", "two", "warehouse").foreach(n => TestPostgres.dropDatabase(s"${tenant}_$n"))

  "Deleting a database" should "drop a Postgres database that holds its catalog alone" in withWorld {
    w =>
      val db = w.create("one")
      catalogIn(db, "public")
      w.delete(db)
      exists(db) shouldBe false
  }

  it should "keep one that holds a catalog in another schema" in withWorld { w =>
    val db = w.create("one")
    catalogIn(db, "public")
    catalogIn(db, "lake_b")
    w.delete(db)
    exists(db) shouldBe true
  }

  it should "keep the database of a row that opened a catalog, and say so" in withWorld { w =>
    val db = w.create("one", Map("metadataSchema" -> "lake_a"))
    exists(db) shouldBe false
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$db"""")
    catalogIn(db, "lake_a")
    val (_, logs) = LogCapture.logged(classOf[PoolSupervisor].getName)(w.delete(db))
    exists(db) shouldBe true
    logs.map(_.getFormattedMessage).mkString("\n") should include("a later create")
  }

  it should "drop nothing when the row's catalog is in a database of another name" in withWorld {
    w =>
      val outside = s"${w.tenant}_warehouse"
      TestPostgres.psql("postgres", s"""CREATE DATABASE "$outside"""")
      catalogIn(outside, "lake")
      val row = w.create("one", Map("metadataSchema" -> "lake", "dbName" -> outside))
      // Someone else's database of the row's own name, with a schema of the same name.
      TestPostgres.psql("postgres", s"""CREATE DATABASE "$row"""")
      catalogIn(row, "lake")
      w.delete(row)
      exists(row) shouldBe true
      exists(outside) shouldBe true
  }

  "Creating over an outside database" should "refuse one that is missing, and create none" in
    withWorld { w =>
      w.real = true
      val outside = s"${w.tenant}_warehouse"
      val out     = w.sup
        .createTenantDb(
          w.tenant,
          "one",
          TenantDbKind.DuckLake,
          Map("metadataSchema" -> "lake_a", "dbName" -> outside),
          s"/data/${w.tenant}-one",
          writerTrusted = true
        )
        .unsafeRunSync()
      out.left.toOption.get shouldBe a[SupervisorError.CatalogDatabaseMissing]
      out.left.toOption.get.message should include(s"'$outside' does not exist")
      exists(outside) shouldBe false
      exists(s"${w.tenant}_one") shouldBe false
      w.store.snapshot().tenantDbs shouldBe empty
    }

  "A blocked database" should "name the other schemas to a superuser only, and say what to do" in
    withWorld { w =>
      val db = w.create("one")
      catalogIn(db, "lake_b")
      val key = PoolKey(w.tenant, db, "bi")
      w.sup.createPool(key, RoleDistribution(0, 0, 1)).unsafeRunSync()
      w.real = true
      w.sup.ensureDuckLakeInitialized().unsafeRunSync()
      val full = w.sup.poolBlockReason(key).getOrElse("")
      full should include("'lake_b'")
      full should include("delete this database, which keeps the Postgres database")
      val shown = w.sup.poolBlockReasonForTenant(key).getOrElse("")
      shown should include("holds no DuckLake catalog")
      shown should not include "lake_b"
      shown should include("Ask a superuser")
    }

  it should "keep one that another database row uses" in withWorld { w =>
    val db  = w.create("one")
    val two = w.create("two")
    w.sup
      .updateTenantDb(
        w.tenant,
        two,
        TenantDbPatch(metastore = Some(Map("dbName" -> db)), writerTrusted = true)
      )
      .unsafeRunSync()
      .isRight shouldBe true
    w.delete(db)
    exists(db) shouldBe true
    // Its own catalog is in the other's database, so nothing of its name goes either.
    w.delete(two)
    exists(two) shouldBe true
  }

  it should "drop a branch's own copy, whatever it holds" in withWorld { w =>
    val parent = w.sup.findTenantDb(w.tenant, w.create("one")).get
    val branch = s"${w.tenant}_two"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$branch"""")
    catalogIn(branch, "public")
    catalogIn(branch, "lake_b")
    w.sup
      .registerBranchTenantDb(
        parent.copy(
          id = s"td-${w.tenant}",
          name = branch,
          metastore = parent.metastore.updated("dbName", branch),
          dataPath = s"/data/$branch/",
          branchOf = Some(parent.id)
        )
      )
      .isRight shouldBe true
    w.delete(branch)
    exists(branch) shouldBe false
  }
