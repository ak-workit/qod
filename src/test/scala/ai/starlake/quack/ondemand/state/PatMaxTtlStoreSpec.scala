package ai.starlake.quack.ondemand.state

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** The tenant and user token lifetime values (Liquibase 0069) through
  * [[PostgresControlPlaneStore]].
  */
class PatMaxTtlStoreSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodpatttl")

  private def withStore(test: PostgresControlPlaneStore => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodpatttl_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try test(store)
      finally store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def seed(s: PostgresControlPlaneStore): String =
    s.upsertTenant(Tenant(id = "acme", displayName = "acme"))
    s.upsertUserWithHash(Some("acme"), "alice", "x", "user")

  private def tenantValue(s: PostgresControlPlaneStore): Option[Long] =
    s.listTenants().find(_.id == "acme").flatMap(_.patMaxTtlSec)

  "the tenant value" should "round-trip and survive a full-row tenant write" in withStore { s =>
    seed(s)
    s.updateTenantPatMaxTtl("acme", Some(604800L))
    tenantValue(s) shouldBe Some(604800L)
    val t = s.listTenants().find(_.id == "acme").get
    s.upsertTenant(t.copy(displayName = "Acme", patMaxTtlSec = None))
    tenantValue(s) shouldBe Some(604800L)
    s.updateTenantPatMaxTtl("acme", None)
    tenantValue(s) shouldBe None
  }

  it should "store a zero as NULL, never 0, which would stop every token of the tenant" in
    withStore { s =>
      seed(s)
      s.updateTenantPatMaxTtl("acme", Some(604800L))
      s.updateTenantPatMaxTtl("acme", Some(0L))
      tenantValue(s) shouldBe None
    }

  it should "leave an unknown tenant id alone" in withStore { s =>
    seed(s)
    s.updateTenantPatMaxTtl("nope", Some(604800L))
    s.listTenants().flatMap(_.patMaxTtlSec) shouldBe Nil
  }

  "the user value" should "round-trip and survive an upsert of the user" in withStore { s =>
    val id = seed(s)
    s.setUserPatMaxTtl(id, Some(7776000L))
    s.getUserById(id).flatMap(_.patMaxTtlSec) shouldBe Some(7776000L)
    s.upsertUserWithHash(Some("acme"), "alice", "y", "user")
    s.getUserById(id).flatMap(_.patMaxTtlSec) shouldBe Some(7776000L)
    s.findUser(Some("acme"), "alice").flatMap(_.patMaxTtlSec) shouldBe Some(7776000L)
    s.listUsers(Some("acme")).flatMap(_.patMaxTtlSec) shouldBe List(7776000L)
    s.setUserPatMaxTtl(id, None)
    s.getUserById(id).flatMap(_.patMaxTtlSec) shouldBe None
  }

  it should "store a zero as NULL" in withStore { s =>
    val id = seed(s)
    s.setUserPatMaxTtl(id, Some(7776000L))
    s.setUserPatMaxTtl(id, Some(0L))
    s.getUserById(id).flatMap(_.patMaxTtlSec) shouldBe None
  }

  it should "never be set on a tenant-less row" in withStore { s =>
    seed(s)
    val su = s.upsertUserWithHash(None, "root", "x", "admin")
    s.setUserPatMaxTtl(su, Some(7776000L))
    s.getUserById(su).flatMap(_.patMaxTtlSec) shouldBe None
  }
