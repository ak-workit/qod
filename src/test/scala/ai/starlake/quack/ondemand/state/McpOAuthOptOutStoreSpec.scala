package ai.starlake.quack.ondemand.state

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.OAuthGrantStore.NewGrant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import scala.util.Try

/** The opt-out written through the control-plane store, as a manifest import writes it (PR 4): the
  * column, and every grant of the tenant revoked in the caller's transaction.
  */
class McpOAuthOptOutStoreSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodoptoutstore")

  private def withStores(test: (PostgresControlPlaneStore, OAuthGrantStore, String) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodoptoutstore_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val cp    = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val oauth =
        new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try
        cp.upsertTenant(Tenant(id = "acme", displayName = "acme"))
        cp.upsertTenant(Tenant(id = "globex", displayName = "globex"))
        cp.upsertUserWithHash(Some("acme"), "alice", "x", "user")
        cp.upsertUserWithHash(Some("globex"), "bob", "x", "user")
        test(cp, oauth, url)
      finally
        oauth.close()
        cp.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def userId(url: String, name: String): String =
    val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      val rs =
        c.createStatement().executeQuery(s"SELECT id FROM qodstate_user WHERE username = '$name'")
      rs.next()
      rs.getString(1)
    finally c.close()

  private def grant(oauth: OAuthGrantStore, user: String, tenant: String) =
    oauth.createGrant(
      NewGrant(
        user,
        tenant,
        "https://claude.ai/c",
        "claude.ai",
        None,
        "https://claude.ai/cb",
        s"https://qod.example.com/mcp/t/$tenant",
        "RO"
      )
    )

  "the opt-out written by the control-plane store" should "revoke every grant of its tenant only" in
    withStores { (cp, oauth, url) =>
      val (a1, a2) =
        (grant(oauth, userId(url, "alice"), "acme"), grant(oauth, userId(url, "alice"), "acme"))
      val b = grant(oauth, userId(url, "bob"), "globex")
      cp.updateTenantMcpOAuthDisabled("acme", disabled = true).toSet shouldBe Set(a1.id, a2.id)
      cp.listTenants().find(_.id == "acme").map(_.mcpOAuthDisabled) shouldBe Some(true)
      oauth.grant(a1.id).flatMap(_.revokedReason) shouldBe Some("opt_out")
      oauth.grant(b.id).map(_.live) shouldBe Some(true)
    }

  it should "restore nothing when turned back on" in withStores { (cp, oauth, url) =>
    val g = grant(oauth, userId(url, "alice"), "acme")
    cp.updateTenantMcpOAuthDisabled("acme", disabled = true)
    cp.updateTenantMcpOAuthDisabled("acme", disabled = false) shouldBe Nil
    cp.listTenants().find(_.id == "acme").map(_.mcpOAuthDisabled) shouldBe Some(false)
    oauth.grant(g.id).map(_.live) shouldBe Some(false)
  }

  it should "roll back with the caller's transaction" in withStores { (cp, oauth, url) =>
    val g = grant(oauth, userId(url, "alice"), "acme")
    Try(cp.atomically {
      cp.updateTenantMcpOAuthDisabled("acme", disabled = true)
      throw new RuntimeException("boom")
    })
    cp.listTenants().find(_.id == "acme").map(_.mcpOAuthDisabled) shouldBe Some(false)
    oauth.grant(g.id).map(_.live) shouldBe Some(true)
  }

  it should "survive a full-row tenant write" in withStores { (cp, _, _) =>
    cp.updateTenantMcpOAuthDisabled("acme", disabled = true)
    cp.upsertTenant(Tenant(id = "acme", displayName = "Acme Corp"))
    cp.listTenants().find(_.id == "acme").map(_.mcpOAuthDisabled) shouldBe Some(true)
  }

  it should "answer nothing for an unknown tenant" in withStores { (cp, _, _) =>
    cp.updateTenantMcpOAuthDisabled("nobody", disabled = true) shouldBe Nil
  }
