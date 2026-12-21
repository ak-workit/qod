package ai.starlake.quack.ondemand.manifest

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.api.ManifestHandlers
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  OAuthGrantStore,
  PatStore,
  PostgresControlPlaneStore
}
import ai.starlake.quack.ondemand.state.OAuthGrantStore.NewGrant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import scala.util.Try

class ManifestMcpOAuthPostgresSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodmanifestoauth")

  private def withStores(test: (PostgresControlPlaneStore, OAuthGrantStore) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodmanifestoauth_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store  = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val grants =
        new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try test(store, grants)
      finally
        grants.close()
        store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def newGrant(grants: OAuthGrantStore, user: String) =
    grants.createGrant(
      NewGrant(
        user,
        "acme",
        "https://claude.ai/c",
        "claude.ai",
        None,
        "https://claude.ai/cb",
        "https://qod.example.com/mcp/t/acme",
        "RO"
      )
    )

  private def exported(store: PostgresControlPlaneStore): ConfigManifest =
    ManifestExporter
      .build(store, Instant.parse("2026-12-21T00:00:00Z"), "test", "test")
      .fold(e => fail(e.message), identity)

  "a manifest turning a tenant's OAuth off" should "revoke its grants and hand their ids on" in
    withStores { (store, grants) =>
      store.upsertTenant(Tenant(id = "acme", displayName = "acme"))
      val alice = store.upsertUserWithHash(Some("acme"), "alice", "x", "user")
      val g     = newGrant(grants, alice)
      val m     = exported(store)
      m.tenants.map(_.mcpOAuth) shouldBe List(Some(true))
      val turnedOff = m.copy(tenants = m.tenants.map(_.copy(mcpOAuth = Some(false))))

      ManifestImporter.importManifest(turnedOff, store, requireEncryption = false) shouldBe
        Right(ManifestImporter.Applied(List(g.id)))
      grants.grant(g.id).flatMap(_.revokedReason) shouldBe Some("opt_out")

      // Through the handler: the ids reach the callback once the import committed. OAuth is
      // turned back on first, as a tenant that opted out takes no new grant.
      store.updateTenantMcpOAuthDisabled("acme", disabled = false)
      val g2     = newGrant(grants, alice)
      val handed = scala.collection.mutable.ListBuffer.empty[List[String]]
      // Read inside the callback through the grant store's own pool, which sees committed rows
      // only: the callback runs once the import committed.
      val seenInCallback = scala.collection.mutable.ListBuffer.empty[Option[String]]
      val sup            = new PoolSupervisor(StubQuackBackend.noop(), new NodeLoadTracker, store)
      sup.restore()
      val handlers = new ManifestHandlers(
        store,
        sup,
        managerVersion = "test",
        hostname = "host",
        requireEncryption = false,
        mcpOAuthRevoked = ids => {
          handed += ids
          seenInCallback ++= ids.map(id => grants.grant(id).flatMap(_.revokedReason))
        }
      )
      val yaml = handlers.exportYaml(None)(_ => SessionScope.Superuser).unsafeRunSync().toOption.get
      yaml should include("mcpOAuth: true")
      handlers
        .importYaml(yaml.replace("mcpOAuth: true", "mcpOAuth: false"), None)(_ =>
          SessionScope.Superuser
        )
        .unsafeRunSync()
        .isRight shouldBe true
      handed.toList shouldBe List(List(g2.id))
      seenInCallback.toList shouldBe List(Some("opt_out"))
      grants.grant(g2.id).flatMap(_.revokedReason) shouldBe Some("opt_out")
    }

  it should "revoke nothing when the import is refused" in withStores { (store, grants) =>
    store.upsertTenant(Tenant(id = "acme", displayName = "acme"))
    val alice = store.upsertUserWithHash(Some("acme"), "alice", "x", "user")
    val g     = newGrant(grants, alice)
    val m     = exported(store)
    // A new user with no password is found only while applying, after the tenant step.
    val refused = m.copy(
      tenants = m.tenants.map(_.copy(mcpOAuth = Some(false))),
      users = m.users :+ ManifestUser(tenant = Some("acme"), username = "newbie")
    )
    val errs = ManifestImporter.importManifest(refused, store, requireEncryption = false)
    errs.left.toOption.exists(_.exists(_.contains("'newbie' has no password"))) shouldBe true
    grants.grant(g.id).flatMap(_.revokedAt) shouldBe None
    store.listTenants().find(_.id == "acme").map(_.mcpOAuthDisabled) shouldBe Some(false)
  }
