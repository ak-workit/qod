package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PostgresControlPlaneStore}

import java.sql.{DriverManager, SQLException}
import scala.util.Try

/** [[PostgresExportStore]] held to [[ExportStoreContract]], each case on a fresh database. */
class PostgresExportStoreSpec extends ExportStoreContract:
  TestPostgres.dropStrayTestDatabases("qodexp")

  def withStore(test: ExportStore => Unit): Unit = withDatabase((s, _) => test(s))

  /** `test` on a store over a fresh database, named by its second argument. */
  private def withDatabase(test: (ExportStore, String) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodexp_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val cp = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        cp.upsertTenant(Tenant("acme"))
        cp.upsertTenant(Tenant("globex"))
        cp.upsertUserWithHash(Some("acme"), "alice", "x", "user")
        cp.upsertUserWithHash(Some("acme"), "bob", "x", "user")
        cp.upsertUserWithHash(Some("globex"), "carol", "x", "user")
      finally cp.close()
      // The contract names its users by fixed ids; nothing references a user row yet.
      TestPostgres.psql(dbName, "UPDATE qodstate_user SET id = 'u-' || username")
      val store = new PostgresExportStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try test(store, dbName)
      finally store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  /** What a refused destination write threw. A refusal that quoted the secret fails on a Boolean,
    * so no assertion prints the message before it is known to hold none.
    */
  private def refusedWithoutRow(write: => Any, secret: String, sqlState: String): Unit =
    val thrown = Try(write).failed.toOption
    val quoted = thrown.exists(t => Option(t.getMessage).exists(_.contains(secret)))
    withClue("the refusal's message quotes the destination's secret: ")(quoted shouldBe false)
    thrown.map(_.getClass.getName) shouldBe Some(classOf[ExportStore.WriteFailed].getName)
    thrown.exists(_.getCause != null) shouldBe false
    thrown.map(_.getMessage) shouldBe Some(s"PSQLException (SQLState $sqlState)")

  private def secretOfTest(): String = "s3cr3t-" + java.util.UUID.randomUUID().toString

  "PostgresExportStore" should "bound each connect and each answer of the control plane" in {
    TestPostgres.ensureReachable()
    // Hikari opens the pool's first connection at once, so it needs a database that answers.
    val url      = TestPostgres.dbUrl("postgres")
    val store    = new PostgresExportStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
    val connects =
      try store.connectsTo
      finally store.close()
    val timeouts = connects.stripPrefix(url).stripPrefix("?").split('&').toSet
    withClue("the pool's URL lacks its connect or its socket timeout: ")(
      Set("connectTimeout=10", "socketTimeout=30").subsetOf(timeouts) shouldBe true
    )
  }

  "PostgresExportStore.insertDestination" should "refuse a row without quoting it" in withStore {
    s =>
      val secret = secretOfTest()
      val bad    = dest("finance").copy(id = "not-a-destination-id", secretAccessKey = secret)
      // The id CHECK of 0074.
      refusedWithoutRow(s.insertDestination(bad), secret, "23514")
      s.listDestinations("acme") shouldBe Nil
  }

  "PostgresExportStore.updateDestination" should "refuse a row without quoting it" in withStore {
    s =>
      val d = dest("finance")
      s.insertDestination(d) shouldBe ExportStore.Insert.Inserted
      val secret = secretOfTest()
      // The NOT NULL of `location`.
      refusedWithoutRow(
        s.updateDestination(d.copy(location = null, secretAccessKey = secret), d.updatedAt),
        secret,
        "23502"
      )
      s.destination("acme", "finance").map(_.secretAccessKey) shouldBe Some("s3cr3t")
  }

  it should "find the row it read, whose time holds microseconds" in withDatabase { (s, db) =>
    val d = dest("finance")
    s.insertDestination(d)
    // As the column's own default writes it. The store reads milliseconds.
    TestPostgres.psql(
      db,
      "UPDATE qodstate_export_destination SET updated_at = '2026-12-26 10:00:00.123456+00'"
    )
    val read = s.destinationById(d.id).get
    val next = read.copy(linkSeconds = 60, updatedAt = read.updatedAt + 1)
    s.updateDestination(next, read.updatedAt) shouldBe ExportStore.Update.Updated(next)
    s.updateDestination(next.copy(updatedAt = next.updatedAt + 1), read.updatedAt) shouldBe
      ExportStore.Update.Changed
  }

  "The destinations' table" should "hold no name that is not lowercase" in withDatabase { (s, db) =>
    s.insertDestination(dest("finance")) shouldBe ExportStore.Insert.Inserted
    val c = DriverManager.getConnection(
      TestPostgres.dbUrl(db),
      TestPostgres.pgUser,
      TestPostgres.pgPass
    )
    val refused =
      try
        Try(
          c.createStatement()
            .executeUpdate("UPDATE qodstate_export_destination SET name = 'Finance'")
        )
      finally c.close()
    refused.failed.toOption.collect { case e: SQLException => e.getSQLState } shouldBe Some("23514")
  }

  "A user's removal" should "take their running export's row, which its run then finds gone" in
    withDatabase { (s, db) =>
      val j = job(d = None)
      s.insertJob(j) shouldBe true
      TestPostgres.psql(db, s"DELETE FROM qodstate_user WHERE id = '${j.userId}'")
      s.job(j.id) shouldBe None
      s.heartbeat(j.id) shouldBe ExportStore.Beat.Gone
      s.finishJob(j.id, ExportOutcome.published(1, 1)) shouldBe false
    }

  "PostgresExportStore.listDestinations" should "sort by code point under any collation" in
    withDatabase { (s, db) =>
      // A test database has the server's own collation, C on some machines, en_US on others, so
      // the column gets one of its own: ICU's root collation, whatever the server, orders these
      // three otherwise than their code points do: a_1, a-2, a1.
      TestPostgres.psql(
        db,
        "ALTER TABLE qodstate_export_destination ALTER COLUMN name TYPE text COLLATE \"und-x-icu\""
      )
      List("a_1", "a1", "a-2").foreach(n => s.insertDestination(dest(n)))
      s.listDestinations("acme").map(_.name) shouldBe List("a-2", "a1", "a_1")
    }
