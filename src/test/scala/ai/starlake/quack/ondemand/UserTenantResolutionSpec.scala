package ai.starlake.quack.ondemand

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.api.{
  AddTenantLocationRequest,
  PoolPermissionHandlers,
  TenantLocationHandlers,
  TenantLocationListRequest,
  UserCreateRequest,
  UserHandlers
}
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.rbac.UserMemberships
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PostgresControlPlaneStore, UserStore}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** A tenant is named by its id alone, and the user list and user create both check scope on that id
  * and act on it. A display name is a label that names nothing: it can equal another tenant's id,
  * and here tenant `beta` is labelled `alpha`, the id of another tenant.
  */
class UserTenantResolutionSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodutr")

  private final case class World(
      sup: PoolSupervisor,
      store: PostgresControlPlaneStore,
      users: UserStore,
      handlers: UserHandlers
  ):
    /** The usernames stored in `tenant`, read from the store, never through the supervisor. */
    def stored(tenant: String): Set[String] = store.listUsers(Some(tenant)).map(_.username).toSet

  /** Each credential is an admin of the one tenant it names; `root` is a superuser. */
  private val scopeOf: SessionScope.Resolver = {
    case Some("root") => SessionScope.Superuser
    case Some(tenant) => SessionScope(superuser = false, manageableTenants = Set(tenant))
    case None         => SessionScope.NoAccess
  }

  private def withWorld(test: World => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodutr_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val sup   = new PoolSupervisor(new StubQuackBackend(), new NodeLoadTracker, store)
      sup.restore()
      List("alpha" -> "zeta", "beta" -> "alpha")
        .foreach((id, label) =>
          sup.createTenant(Tenant(id = id, displayName = label)).unsafeRunSync().isRight shouldBe
            true
        )
      // Seeded through the store, so the setup does not depend on what is under test.
      List("alpha" -> "ann", "beta" -> "ben").foreach((tenant, name) =>
        store.upsertUserWithHash(Some(tenant), name, "h", "user")
      )
      try test(World(sup, store, users, new UserHandlers(sup, users, patCeilingSec = 0L)))
      finally
        users.close()
        store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def listed(w: World, tenant: Option[String], as: String): Set[String] =
    w.handlers.listUsers(tenant, Some(as))(scopeOf).unsafeRunSync() match
      case Right(r)  => r.users.map(_.username).toSet
      case Left(err) => fail(s"user list refused: $err")

  private def create(w: World, tenant: String, name: String, as: String) =
    w.handlers
      .createUser(
        UserCreateRequest(tenant = Some(tenant), username = name, password = "pw"),
        Some(as)
      )(
        scopeOf
      )
      .unsafeRunSync()

  "PoolSupervisor.listUsers" should "take a tenant id and nothing else" in withWorld { w =>
    w.sup.listUsers(Some("alpha")).map(_.username) shouldBe List("ann")
    w.sup.listUsers(Some("beta")).map(_.username) shouldBe List("ben")
    // `zeta` is only alpha's label.
    w.sup.listUsers(Some("zeta")) shouldBe Nil
  }

  "PoolSupervisor.createUser" should "refuse a tenant named by its label alone" in withWorld { w =>
    val out = w.sup
      .createUser(Some("zeta"), "zed", "pw", "user", w.users, UserMemberships.Requested(None, None))
      .unsafeRunSync()
    out.left.toOption.get shouldBe a[SupervisorError.NotFound]
    w.stored("alpha") shouldBe Set("ann")
  }

  "The user list" should "show an admin the users of the tenant named by its id" in withWorld { w =>
    listed(w, Some("alpha"), as = "alpha") shouldBe Set("ann")
    listed(w, Some("beta"), as = "beta") shouldBe Set("ben")
  }

  it should "find no tenant by its label, whoever asks" in
    withWorld { w =>
      listed(w, Some("zeta"), as = "alpha") shouldBe Set.empty
      listed(w, Some("zeta"), as = "root") shouldBe Set.empty
      // `alpha` is a tenant's id, so it names that tenant and never beta, which beta's admin does
      // not manage.
      listed(w, Some("alpha"), as = "beta") shouldBe Set.empty
    }

  it should "give a superuser any tenant by its id, in any letter case" in withWorld { w =>
    listed(w, Some("alpha"), as = "root") shouldBe Set("ann")
    listed(w, Some("ALPHA"), as = "root") shouldBe Set("ann")
    listed(w, Some("nosuch"), as = "root") shouldBe Set.empty
  }

  it should "name each user's tenant by its id, in the row and in its pool grants" in withWorld {
    w =>
      // The label of beta is alpha's id: shown as the tenant, it named the wrong one.
      def rows(tenant: Option[String], as: String) =
        w.handlers.listUsers(tenant, Some(as))(scopeOf).unsafeRunSync() match
          case Right(r)  => r.users
          case Left(err) => fail(s"user list refused: $err")
      rows(Some("beta"), "root").map(_.tenant) shouldBe List(Some("beta"))
      rows(None, "beta").map(u => (u.username, u.tenant)) shouldBe List(("ben", Some("beta")))
      create(w, "beta", "bea", as = "beta").toOption.get.poolGrants shouldBe List("beta/*")
  }

  "Creating a user" should "check scope on the tenant it creates the user in" in withWorld { w =>
    // beta is labelled `alpha`, but `alpha` is alpha's id: beta's admin may not create there.
    val refused = create(w, "alpha", "mallory", as = "beta")
    refused.left.toOption.map(_._2.error) shouldBe Some("tenant_forbidden")
    w.stored("alpha") shouldBe Set("ann")
    w.stored("beta") shouldBe Set("ben")
  }

  it should "create the user in the tenant its admin named" in withWorld { w =>
    create(w, "alpha", "amy", as = "alpha").isRight shouldBe true
    w.stored("alpha") shouldBe Set("ann", "amy")
    w.stored("beta") shouldBe Set("ben")
  }

  it should "find no tenant by its label" in withWorld { w =>
    create(w, "zeta", "zoe", as = "alpha").isLeft shouldBe true
    // The answer a name no tenant holds gets, but for that name.
    def refusal(name: String) = create(w, name, "zoe", as = "root").left.toOption
      .map((status, err) => (status, err.error, err.message.replace(name, "<name>")))
    refusal("zeta") should not be empty
    refusal("zeta") shouldBe refusal("nosuch")
    w.stored("alpha") shouldBe Set("ann")
    w.stored("beta") shouldBe Set("ben")
  }

  "The pool grant list" should "answer nothing for a tenant it cannot find, never every tenant" in
    withWorld { w =>
      def tenants(tenant: Option[String], as: String): Set[String] =
        new PoolPermissionHandlers(w.sup, w.handlers)
          .list(tenant, None, None, Some(as))(scopeOf)
          .unsafeRunSync() match
          case Right(r)  => r.permissions.map(_.tenantId).toSet
          case Left(err) => fail(s"pool grant list refused: $err")
      tenants(None, as = "root") shouldBe Set("alpha", "beta")
      tenants(Some("ALPHA"), as = "root") shouldBe Set("alpha")
      // `zeta` is only alpha's label.
      tenants(Some("zeta"), as = "root") shouldBe Set.empty
      tenants(Some("nosuch"), as = "root") shouldBe Set.empty
      tenants(None, as = "alpha") shouldBe Set("alpha")
      tenants(Some("zeta"), as = "alpha") shouldBe Set.empty
    }

  "A tenant admin" should "name their tenant in any letter case, and no other tenant" in
    withWorld { w =>
      val handlers                        = new TenantLocationHandlers(w.sup, Some("/files"))
      def add(tenant: String, as: String) =
        handlers
          .add(AddTenantLocationRequest(tenant, "/files/alpha/in"), Some(as))(scopeOf)
          .unsafeRunSync()
      add("ALPHA", as = "beta").left.toOption.map(_._2.error) shouldBe Some("tenant_forbidden")
      add("ALPHA", as = "alpha").isRight shouldBe true
      w.store.listTenantLocations("alpha").map(_.location) shouldBe List("/files/alpha/in/")
      handlers
        .list(TenantLocationListRequest("Alpha"), Some("alpha"))(scopeOf)
        .unsafeRunSync()
        .toOption
        .map(_.locations.size) shouldBe Some(1)
    }
