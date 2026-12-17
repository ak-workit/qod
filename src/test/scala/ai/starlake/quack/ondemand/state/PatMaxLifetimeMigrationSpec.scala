package ai.starlake.quack.ondemand.state

import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.{Connection, DriverManager}
import scala.jdk.CollectionConverters.*

/** Liquibase 0069: `chain_created_at` is backfilled from each chain's root and set by a trigger on
  * every insert, whatever the insert supplies; the new columns move no policy version.
  */
class PatMaxLifetimeMigrationSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodpatmig")

  private val Changelog = "db/changelog/db.changelog-master.yaml"

  private def withDb(test: (String, Connection) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodpatmig_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      val c   = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try test(url, c)
      finally c.close()
    finally TestPostgres.dropDatabase(dbName)

  /** Applies every changeset before `changeSetId`, as a database last migrated by 0.17. */
  private def runChangelogBefore(url: String, changeSetId: String): Unit =
    val jdbc = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      val db = liquibase.database.DatabaseFactory.getInstance
        .findCorrectDatabaseImplementation(new liquibase.database.jvm.JdbcConnection(jdbc))
      val lb =
        new liquibase.Liquibase(Changelog, new liquibase.resource.ClassLoaderResourceAccessor, db)
      try
        val ids    = lb.getDatabaseChangeLog.getChangeSets.asScala.map(_.getId).toList
        val before = ids.indexOf(changeSetId)
        assert(before > 0, s"changeset $changeSetId is not in $Changelog")
        lb.update(before, new liquibase.Contexts, new liquibase.LabelExpression)
      finally lb.close()
    finally jdbc.close()

  private def exec(c: Connection)(sql: String): Unit =
    val st = c.createStatement()
    try st.execute(sql)
    finally st.close()

  private def one(c: Connection)(sql: String): String =
    val st = c.createStatement()
    try
      val rs = st.executeQuery(sql)
      try
        rs.next() shouldBe true
        rs.getString(1)
      finally rs.close()
    finally st.close()

  private val SeedUser =
    "INSERT INTO qodstate_tenant (id, display_name) VALUES ('acme', 'acme');" +
      "INSERT INTO qodstate_user (id, tenant, username, password_hash) " +
      "VALUES ('u1', 'acme', 'alice', 'x')"

  /** Inserts a token as an earlier release does (no `chain_created_at`); `depth` is its distance
    * from its root (0 for a root).
    */
  private def insertPat(
      c: Connection
  )(id: String, parent: Option[String], depth: Int, created: String): Unit =
    exec(c)(
      "INSERT INTO qodstate_pat (id, user_id, name, token_hash, created_at, parent_id, depth) " +
        s"VALUES ('$id', 'u1', '$id', 'h-$id', TIMESTAMPTZ '$created', " +
        parent.fold("NULL")(p => s"'$p'") + s", $depth)"
    )

  private def anchoredAt(c: Connection)(id: String, root: String): String =
    one(c)(
      s"SELECT chain_created_at IS NOT NULL AND chain_created_at = TIMESTAMPTZ '$root' " +
        s"FROM qodstate_pat WHERE id = '$id'"
    )

  "0069" should "backfill every row of a chain with its root's creation" in withDb { (url, c) =>
    runChangelogBefore(url, "0069-pat-max-lifetime-columns")
    exec(c)(SeedUser)
    insertPat(c)("root", None, 0, "2026-01-01T00:00:00Z")
    insertPat(c)("child", Some("root"), 1, "2026-01-07T00:00:00Z")
    insertPat(c)("grandchild", Some("child"), 2, "2026-01-09T00:00:00Z")
    new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
    for id <- List("root", "child", "grandchild") do
      anchoredAt(c)(id, "2026-01-01T00:00:00Z") shouldBe "t"
  }

  it should "backfill rows an earlier release inserted once the columns existed" in withDb {
    (url, c) =>
      // A rolling upgrade: the columns changeset has committed, the chain changeset has not run,
      // and an earlier release's replica inserts a chain with the column left NULL.
      runChangelogBefore(url, "0069-pat-max-lifetime-chain")
      exec(c)(SeedUser)
      insertPat(c)("root", None, 0, "2026-01-01T00:00:00Z")
      insertPat(c)("child", Some("root"), 1, "2026-01-07T00:00:00Z")
      insertPat(c)("grandchild", Some("child"), 2, "2026-01-09T00:00:00Z")
      one(c)("SELECT count(*) FROM qodstate_pat WHERE chain_created_at IS NULL") shouldBe "3"
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      one(c)("SELECT count(*) FROM qodstate_pat WHERE chain_created_at IS NULL") shouldBe "0"
      for id <- List("root", "child", "grandchild") do
        anchoredAt(c)(id, "2026-01-01T00:00:00Z") shouldBe "t"
  }

  it should "anchor a child under unset ancestors to its root, never to its parent" in withDb {
    (url, c) =>
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      exec(c)(SeedUser)
      insertPat(c)("root", None, 0, "2026-03-01T00:00:00Z")
      insertPat(c)("child", Some("root"), 1, "2026-03-05T00:00:00Z")
      // Ancestors holding no chain creation, as rows not yet backfilled would.
      exec(c)("UPDATE qodstate_pat SET chain_created_at = NULL WHERE id IN ('root', 'child')")
      insertPat(c)("grandchild", Some("child"), 2, "2026-03-09T00:00:00Z")
      anchoredAt(c)("grandchild", "2026-03-01T00:00:00Z") shouldBe "t"
      // An ancestor holding one stops the walk: the child takes that value.
      exec(c)(
        "UPDATE qodstate_pat SET chain_created_at = TIMESTAMPTZ '2026-02-01T00:00:00Z' " +
          "WHERE id = 'child'"
      )
      insertPat(c)("grandchild2", Some("child"), 2, "2026-03-10T00:00:00Z")
      anchoredAt(c)("grandchild2", "2026-02-01T00:00:00Z") shouldBe "t"
  }

  it should "set the column on every insert, whatever the insert supplies" in withDb { (url, c) =>
    new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
    exec(c)(SeedUser)
    // A root: its own creation, even when the insert names another value.
    exec(c)(
      "INSERT INTO qodstate_pat (id, user_id, name, token_hash, created_at, chain_created_at) " +
        "VALUES ('root', 'u1', 'root', 'h-root', TIMESTAMPTZ '2026-02-01T00:00:00Z', " +
        "TIMESTAMPTZ '1999-01-01T00:00:00Z')"
    )
    // A child omitting the column, as an earlier release's insert does.
    insertPat(c)("child", Some("root"), 1, "2026-02-05T00:00:00Z")
    // A child supplying a wrong value.
    exec(c)(
      "INSERT INTO qodstate_pat (id, user_id, name, token_hash, created_at, parent_id, depth, " +
        "chain_created_at) VALUES ('child2', 'u1', 'child2', 'h-child2', " +
        "TIMESTAMPTZ '2026-02-06T00:00:00Z', 'child', 2, TIMESTAMPTZ '2030-01-01T00:00:00Z')"
    )
    for id <- List("root", "child", "child2") do
      anchoredAt(c)(id, "2026-02-01T00:00:00Z") shouldBe "t"
  }

  it should "move no policy version when a tenant or user value is written" in withDb { (url, c) =>
    new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
    exec(c)(SeedUser)
    val before = one(c)("SELECT policy_version FROM qodstate_tenant WHERE id = 'acme'")
    exec(c)("UPDATE qodstate_tenant SET pat_max_ttl_sec = 604800 WHERE id = 'acme'")
    exec(c)("UPDATE qodstate_user SET pat_max_ttl_sec = 7776000 WHERE id = 'u1'")
    one(c)("SELECT policy_version FROM qodstate_tenant WHERE id = 'acme'") shouldBe before
  }

  it should "create the scheduled-run table and the warning column" in withDb { (url, c) =>
    new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
    exec(c)("INSERT INTO qodstate_scheduled_run (name, last_run_at) VALUES ('x', NOW())")
    one(c)(
      "SELECT count(*) FROM information_schema.columns WHERE table_name = 'qodstate_pat' " +
        "AND column_name = 'expiry_warned_for'"
    ) shouldBe "1"
  }
