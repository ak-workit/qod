package ai.starlake.quack.ondemand.runtime

import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import scala.util.Try

/** What the node script's own catalog statements do on a real Postgres. A node attaches even when
  * the manager's init failed, so it must not create an empty catalog beside an existing one.
  *
  * Skipped when no local Postgres is reachable.
  */
class SpawnScriptCatalogCreateSpec extends AnyFlatSpec with Matchers with SpawnScriptTempDir:

  TestPostgres.dropStrayTestDatabases("qodnodecreate")

  private def withDatabase(test: String => Unit): Unit =
    TestPostgres.ensureReachable()
    val db = s"qodnodecreate_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$db"""")
    try test(db)
    finally TestPostgres.dropDatabase(db)

  /** Runs the script's lines from the DuckLake extension to the DETACH, each statement on its own
    * and errors passed over, as qod-node runs them. Whether the lake ended up attached.
    */
  private def attach(db: String, extra: (String, String)*): Boolean =
    val base = Seq(
      "QOD_SPAWN_DRY_RUN" -> "1",
      "schemaName"        -> "main",
      "catalogAlias"      -> "lake",
      "dbName"            -> db,
      "kind"              -> "ducklake",
      "dataPath"          -> tempDir.resolve("lake").toString,
      "pgHost"            -> TestPostgres.pgHost,
      "pgPort"            -> TestPostgres.pgPort.toString,
      "pgUser"            -> TestPostgres.pgUser,
      "pgPassword"        -> TestPostgres.pgPass
    )
    val script = runSpawn(Seq("bash", "scripts/spawn-quack-node.sh", "21999"), base ++ extra)
    val from   = script.indexOf("INSTALL ducklake;")
    val until  = script.indexOf("DETACH qod_init_pg;")
    Class.forName("org.duckdb.DuckDBDriver")
    val c = DriverManager.getConnection("jdbc:duckdb:")
    try
      script
        .substring(from, until)
        .split(";\n")
        .foreach(sql => Try(c.createStatement().execute(sql)))
      val rs = c
        .createStatement()
        .executeQuery("SELECT 1 FROM duckdb_databases() WHERE database_name = 'lake'")
      rs.next()
    finally c.close()

  private def catalogs(db: String): List[String] =
    column(
      db,
      "SELECT table_schema FROM information_schema.tables " +
        "WHERE table_name = 'ducklake_metadata' ORDER BY table_schema"
    )

  private def schemas(db: String): List[String] =
    column(
      db,
      "SELECT nspname FROM pg_catalog.pg_namespace " +
        "WHERE nspname !~ '^pg_' AND nspname <> 'information_schema' ORDER BY nspname"
    )

  private def column(db: String, sql: String): List[String] =
    val c = DriverManager.getConnection(
      TestPostgres.dbUrl(db),
      TestPostgres.pgUser,
      TestPostgres.pgPass
    )
    try
      val rs = c.createStatement().executeQuery(sql)
      Iterator.continually(rs).takeWhile(_.next()).map(_.getString(1)).toList
    finally c.close()

  /** A catalog in `schema`, made by a plain DuckLake client. */
  private def makeLake(db: String, schema: String): Unit =
    Class.forName("org.duckdb.DuckDBDriver")
    val c = DriverManager.getConnection("jdbc:duckdb:")
    try
      List(
        "INSTALL ducklake; LOAD ducklake; INSTALL postgres; LOAD postgres;",
        s"ATTACH 'ducklake:postgres:host=${TestPostgres.pgHost} port=${TestPostgres.pgPort} " +
          s"dbname=$db user=${TestPostgres.pgUser} password=${TestPostgres.pgPass}' AS lake " +
          s"(DATA_PATH '${tempDir.resolve("lake")}', METADATA_SCHEMA '$schema')"
      ).foreach(c.createStatement().execute)
    finally c.close()

  "A node" should "create the catalog in public of a database that holds none" in withDatabase {
    db =>
      attach(db) shouldBe true
      attach(db) shouldBe true
      catalogs(db) shouldBe List("public")
  }

  it should "open a named catalog that is there, and create nothing for any other name" in
    withDatabase { db =>
      makeLake(db, "lake_a")
      List("lake_aa", "LAKE_A", "public").foreach { name =>
        withClue(name)(attach(db, "metadataSchema" -> name) shouldBe false)
      }
      schemas(db) shouldBe List("lake_a", "public")
      catalogs(db) shouldBe List("lake_a")
      attach(db, "metadataSchema" -> "lake_a") shouldBe true
    }

  it should "create nothing under a name in an empty database" in withDatabase { db =>
    attach(db, "metadataSchema" -> "lake_metadata") shouldBe false
    schemas(db) shouldBe List("public")
    catalogs(db) shouldBe empty
  }

  it should "create nothing without the key beside a named catalog" in withDatabase { db =>
    makeLake(db, "lake_a")
    attach(db) shouldBe false
    catalogs(db) shouldBe List("lake_a")
  }
