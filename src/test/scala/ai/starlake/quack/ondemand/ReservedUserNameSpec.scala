package ai.starlake.quack.ondemand

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.edge.auth.CredentialNames
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.rbac.UserMemberships
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PostgresControlPlaneStore, UserStore}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** No new user is named after a prefix QoD mints credentials under (issue #496, PR 2 review). */
class ReservedUserNameSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodreservedname")

  private def withSup(test: (PoolSupervisor, PostgresControlPlaneStore, UserStore) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodreservedname_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store     = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val userStore = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val sup       = new PoolSupervisor(new StubQuackBackend(), new NodeLoadTracker, store)
      try
        sup.createTenant(Tenant("acme")).unsafeRunSync()
        test(sup, store, userStore)
      finally
        userStore.close()
        store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  "createUser" should "refuse a new user named after a credential prefix, writing nothing" in
    withSup { (sup, store, users) =>
      List("qod_pat_x", "qod_oat_x", "qod_ort_x", "qod_oac_x", " qod_pat_y").foreach { name =>
        withClue(name) {
          sup
            .createUser(
              Some("acme"),
              name,
              "pw",
              "user",
              users,
              UserMemberships.Requested(None, None)
            )
            .unsafeRunSync() shouldBe Left(
            SupervisorError.InvalidArgument(CredentialNames.ReservedNameRefusal)
          )
          store.findUser(Some("acme"), name) shouldBe None
        }
      }
    }

  it should "leave an existing row so named as it is" in withSup { (sup, store, users) =>
    store.upsertUserWithHash(Some("acme"), "qod_pat_legacy", "x", "user")
    sup
      .createUser(
        Some("acme"),
        "qod_pat_legacy",
        "pw2",
        "user",
        users,
        UserMemberships.Requested(None, None)
      )
      .unsafeRunSync()
      .isRight shouldBe true
  }

  it should "take a name that only looks alike" in withSup { (sup, _, users) =>
    sup
      .createUser(
        Some("acme"),
        "qod_patrick",
        "pw",
        "user",
        users,
        UserMemberships.Requested(None, None)
      )
      .unsafeRunSync()
      .isRight shouldBe true
  }
