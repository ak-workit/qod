package ai.starlake.quack.ondemand

import ai.starlake.quack.ondemand.branch.{BranchCloner, PostgresMergeFence}
import ai.starlake.quack.ondemand.catalog.DuckLakeCatalogReader
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Path}
import java.sql.{Connection, DriverManager}
import scala.collection.mutable.ListBuffer

/** The metastore key `metadataSchema`: the Postgres schema holding a DuckLake catalog's
  * `ducklake_*` tables. Each case shares one Postgres database between a catalog in `public` and
  * one in a named schema, so a read or an attach that misses the key lands on the wrong catalog
  * instead of on nothing.
  *
  * Skipped when no local Postgres is reachable.
  */
class DuckLakeMetadataSchemaSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodmetaschema")

  private final class Lake(val db: String, val root: Path):
    def meta(schema: Option[String], folder: String): Map[String, String] =
      Map(
        "pgHost"     -> TestPostgres.pgHost,
        "pgPort"     -> TestPostgres.pgPort.toString,
        "pgUser"     -> TestPostgres.pgUser,
        "pgPassword" -> TestPostgres.pgPass,
        "dbName"     -> db,
        "schemaName" -> "main",
        "dataPath"   -> root.resolve(folder).toString
      ) ++ schema.map("metadataSchema" -> _)

    def pg[A](body: Connection => A, database: String = db): A =
      val c = DriverManager.getConnection(
        TestPostgres.dbUrl(database),
        TestPostgres.pgUser,
        TestPostgres.pgPass
      )
      try body(c)
      finally c.close()

    /** The schemas of `database` that hold a DuckLake catalog. */
    def catalogs(database: String = db): Set[String] =
      pg(
        strings(
          _,
          "SELECT table_schema FROM information_schema.tables WHERE table_name = 'ducklake_metadata'"
        ).toSet,
        database
      )

    def init(schema: Option[String], folder: String, encrypted: Boolean = false): Unit =
      DuckLakeInitializer.initBlocking(
        meta(schema, folder),
        encrypted = encrypted,
        createMissingDatabase = false
      )

    /** Runs `sql` on a session with the catalog attached as `lake`, as any DuckLake client does. */
    def duck(schema: Option[String], folder: String, sql: String*): Unit =
      val m = meta(schema, folder)
      Class.forName("org.duckdb.DuckDBDriver")
      val c = DriverManager.getConnection("jdbc:duckdb:")
      try
        val st     = c.createStatement()
        val option = schema.fold("")(s => s", METADATA_SCHEMA '$s'")
        (List(
          "INSTALL ducklake; LOAD ducklake; INSTALL postgres; LOAD postgres;",
          s"ATTACH 'ducklake:postgres:host=${m("pgHost")} port=${m("pgPort")} dbname=$db " +
            s"user=${m("pgUser")} password=${m("pgPassword")}' AS lake " +
            s"(DATA_PATH '${m("dataPath")}'$option)"
        ) ++ sql).foreach(st.execute)
      finally c.close()

    def schemas(): Set[String] = pg(
      strings(
        _,
        "SELECT nspname FROM pg_catalog.pg_namespace " +
          "WHERE nspname !~ '^pg_' AND nspname NOT IN ('information_schema', 'qod_meta')"
      ).toSet
    )

    /** What a commit naming table 1 is told by the triggers of `schema`; the row never lands. */
    def commit(schema: String, message: String): Option[String] = pg { c =>
      c.setAutoCommit(false)
      val ps = c.prepareStatement(
        s"INSERT INTO $schema.ducklake_snapshot_changes (snapshot_id, changes_made, commit_message) " +
          "VALUES (999999, 'inlined_insert:1', ?)"
      )
      ps.setString(1, message)
      try
        ps.executeUpdate()
        None
      catch case e: java.sql.SQLException => Some(e.getMessage)
      finally c.rollback()
    }

  private def strings(c: Connection, sql: String): List[String] =
    val st = c.createStatement()
    try
      val rs  = st.executeQuery(sql)
      val out = ListBuffer.empty[String]
      while rs.next() do out += rs.getString(1)
      out.toList
    finally st.close()

  private def withLake(test: Lake => Unit): Unit =
    TestPostgres.ensureReachable()
    val db   = s"qodmetaschema_test_${System.nanoTime()}"
    val root = Files.createTempDirectory("qodmetaschema-")
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$db"""")
    try test(new Lake(db, root))
    finally
      TestPostgres.dropDatabase(db)
      Files
        .walk(root)
        .sorted(java.util.Comparator.reverseOrder())
        .forEach(p => Files.deleteIfExists(p))

  private def tablesOf(meta: Map[String, String]): List[String] =
    val reader = DuckLakeCatalogReader(meta)
    try reader.listTables("main").map(_.name)
    finally reader.close()

  "The DuckLake initializer" should "open the catalog of the named schema, and create nothing" in
    withLake { l =>
      l.duck(Some("lake_a"), "a", "CREATE TABLE lake.main.orders (id INTEGER)")
      l.init(Some("lake_a"), "a")
      // Again, as every boot does.
      l.init(Some("lake_a"), "a")
      l.catalogs() shouldBe Set("lake_a")
      l.schemas() shouldBe Set("public", "lake_a")
    }

  it should "refuse a name that opens no catalog, say which schema holds one, and create nothing" in
    withLake { l =>
      l.duck(Some("lake_a"), "a", "CREATE TABLE lake.main.orders (id INTEGER)")
      // A typo, another case, public named, and the key left out.
      List(Some("lake_aa"), Some("LAKE_A"), Some("public"), None).foreach { name =>
        withClue(s"$name") {
          val refused = the[DuckLakeInitializer.PreInitMismatchException] thrownBy
            l.init(name, "a")
          refused.getMessage should include("'lake_a'")
          l.schemas() shouldBe Set("public", "lake_a")
          l.catalogs() shouldBe Set("lake_a")
        }
      }
    }

  it should "create no catalog under a named schema in an empty database" in withLake { l =>
    a[DuckLakeInitializer.PreInitMismatchException] should be thrownBy
      l.init(Some("lake_metadata"), "a")
    l.schemas() shouldBe Set("public")
    l.catalogs() shouldBe empty
  }

  it should "keep creating in public when no schema is named" in withLake { l =>
    l.init(None, "a")
    l.catalogs() shouldBe Set("public")
  }

  it should "judge the named catalog, whatever another one in the database recorded" in withLake {
    l =>
      // Another data path and the other encryption flag: each guard would refuse on public's rows.
      l.init(None, "a", encrypted = true)
      l.duck(Some("lake_metadata"), "b", "CREATE TABLE lake.main.orders (id INTEGER)")
      l.init(Some("lake_metadata"), "b")
      l.catalogs() shouldBe Set("public", "lake_metadata")
      val path = the[DuckLakeInitializer.DataPathMismatchException] thrownBy
        l.init(Some("lake_metadata"), "a")
      path.getMessage should include("'lake_metadata'")
      val flag = the[DuckLakeInitializer.EncryptionMismatchException] thrownBy
        l.init(Some("lake_metadata"), "b", encrypted = true)
      flag.getMessage should include("'lake_metadata'")
      // Another client's catalog is already current: only the one the init made is stamped.
      l.pg(
        strings(_, "SELECT metadata_schema FROM qod_meta.ducklake_migration").toSet
      ) shouldBe Set("public")
  }

  it should "block a catalog whose data path another catalog of its database records" in withLake {
    l =>
      l.duck(Some("lake_metadata"), "a", "CREATE TABLE lake.main.orders (id INTEGER)")
      l.init(Some("lake_metadata"), "a")
      // What a node of an earlier release does: it ignores the key, attaches public and DuckLake
      // creates an empty catalog there holding the lake's data path.
      l.duck(None, "a")
      l.catalogs() shouldBe Set("public", "lake_metadata")
      val shared = the[DuckLakeInitializer.SharedDataPathException] thrownBy
        l.init(Some("lake_metadata"), "a")
      shared.others shouldBe List("public")
      shared.getMessage should include("'public'")
      shared.fix should include("drop its ducklake_* tables")
      shared.forTenant should not include "public"
      shared.forTenant should not include l.root.toString
      // Maintenance reads the same thing on whichever replica runs it.
      val reader = DuckLakeCatalogReader(l.meta(Some("lake_metadata"), "a"))
      try reader.catalogsSharingDataPath() shouldBe List("public")
      finally reader.close()
      // Removed, the block lifts; a catalog of the database over another data path is no reason
      // to refuse (two lakes, one Postgres database).
      l.pg(_.createStatement().execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
      l.duck(None, "b")
      l.init(Some("lake_metadata"), "a")
      val again = DuckLakeCatalogReader(l.meta(Some("lake_metadata"), "a"))
      try again.catalogsSharingDataPath() shouldBe Nil
      finally again.close()
  }

  it should "attach a catalog another client made, in the exact case of its schema" in withLake {
    l =>
      l.duck(Some("Lake_Meta"), "a", "CREATE TABLE lake.main.orders (id INTEGER)")
      l.init(Some("Lake_Meta"), "a")
      l.catalogs() shouldBe Set("Lake_Meta")
      tablesOf(l.meta(Some("Lake_Meta"), "a")) shouldBe List("orders")
  }

  "The catalog reader" should "browse the named catalog, not the one in public" in withLake { l =>
    l.duck(None, "a", "CREATE TABLE lake.main.decoy (id INTEGER)")
    l.duck(Some("lake_metadata"), "b", "CREATE TABLE lake.main.orders (id INTEGER)")
    tablesOf(l.meta(Some("lake_metadata"), "b")) shouldBe List("orders")
    tablesOf(l.meta(None, "a")) shouldBe List("decoy")
  }

  it should "fail rather than fall back to public when the named schema holds no catalog" in
    withLake { l =>
      l.duck(None, "a", "CREATE TABLE lake.main.decoy (id INTEGER)")
      a[java.sql.SQLException] should be thrownBy tablesOf(l.meta(Some("missing"), "a"))
    }

  "The branch cloner" should "copy the named catalog into the same schema of the branch" in
    withLake { l =>
      l.duck(None, "a", "CREATE TABLE lake.main.decoy (id INTEGER)")
      l.duck(Some("lake_metadata"), "b", "CREATE TABLE lake.main.orders (id INTEGER)")
      val branch = s"${l.db}_br"
      TestPostgres.psql("postgres", s"""CREATE DATABASE "$branch"""")
      try
        val meta = l.meta(Some("lake_metadata"), "b")
        BranchCloner(meta).clone(l.db, branch, l.root.resolve("br").toString + "/").isRight shouldBe
          true
        l.catalogs(branch) shouldBe Set("lake_metadata")
        tablesOf(meta + ("dbName" -> branch)) shouldBe List("orders")
      finally TestPostgres.dropDatabase(branch)
    }

  it should "refuse when the named schema holds no catalog, though public does" in withLake { l =>
    l.duck(None, "a", "CREATE TABLE lake.main.decoy (id INTEGER)")
    val out = BranchCloner(l.meta(Some("missing"), "a")).clone(l.db, "unused", "/unused/")
    out.left.toOption.get should include("no DuckLake metadata")
  }

  "A database without the key" should "not be branched or fenced on another schema's catalog" in
    withLake { l =>
      l.duck(Some("lake_metadata"), "b", "CREATE TABLE lake.main.orders (id INTEGER)")
      val meta = l.meta(None, "b")
      PostgresMergeFence.arm(meta, "merge-a", 1L, Set(1L), None).isLeft shouldBe true
      val out = BranchCloner(meta).clone(l.db, "unused", "/unused/")
      out.left.toOption.get should include("no DuckLake metadata")
    }

  "The commit fence" should "keep two catalogs of one database apart" in withLake { l =>
    l.duck(None, "a", "CREATE TABLE lake.main.decoy (id INTEGER)")
    l.duck(Some("lake_metadata"), "b", "CREATE TABLE lake.main.orders (id INTEGER)")
    val named  = l.meta(Some("lake_metadata"), "b")
    val public = l.meta(None, "a")

    // Both catalogs have a table 1. A hold on one leaves the other's writers alone.
    PostgresMergeFence.arm(named, "merge-a", 1L, Set(1L), Some(120)) shouldBe Right(())
    PostgresMergeFence.arm(public, "merge-b", 1L, Set(7L), None) shouldBe Right(())
    l.commit("lake_metadata", "other").get should include("qod merge hold")
    l.commit("public", "other") shouldBe None
  }

  it should "refuse a merge whose own catalog moved, whichever catalog was armed last" in withLake {
    l =>
      l.duck(None, "a", "CREATE TABLE lake.main.decoy (id INTEGER)")
      l.duck(Some("lake_metadata"), "b", "CREATE TABLE lake.main.orders (id INTEGER)")
      val named = l.meta(Some("lake_metadata"), "b")
      PostgresMergeFence.arm(named, "merge-a", 1L, Set(1L), None) shouldBe Right(())
      PostgresMergeFence.arm(l.meta(None, "a"), "merge-b", 1L, Set(1L), None) shouldBe Right(())
      l.duck(Some("lake_metadata"), "b", "INSERT INTO lake.main.orders VALUES (1)")
      l.commit("lake_metadata", "merge-a").get should include("a merged table moved")
      l.commit("public", "merge-b") shouldBe None
      PostgresMergeFence.disarm(named, "merge-a")
      l.commit("lake_metadata", "merge-a") shouldBe None
  }
