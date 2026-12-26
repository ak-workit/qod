package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PostgresControlPlaneStore}

import scala.util.Try

/** [[PostgresExportStore]] held to [[ExportStoreContract]], each case on a fresh database. */
class PostgresExportStoreSpec extends ExportStoreContract:
  TestPostgres.dropStrayTestDatabases("qodexp")

  def withStore(test: ExportStore => Unit): Unit =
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
      try test(store)
      finally store.close()
    finally Try(TestPostgres.dropDatabase(dbName))
