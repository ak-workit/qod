package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.OAuthGrantStore.NewGrant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  OAuthGrantStore,
  PatStore,
  PostgresControlPlaneStore
}
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import scala.collection.mutable.ListBuffer
import scala.util.Try

/** The tenant opt-out (issue #496): every grant of the tenant revoked, its statements ended. */
class McpOAuthOptOutSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodoauthoptout")

  "turning the opt-out on" should "revoke the tenant's grants, end them and audit each" in {
    TestPostgres.ensureReachable()
    val dbName = s"qodoauthoptout_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val cp = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        cp.upsertTenant(Tenant(id = "acme", displayName = "acme"))
        cp.upsertTenant(Tenant(id = "globex", displayName = "globex"))
        cp.upsertUserWithHash(Some("acme"), "alice", "x", "user")
        cp.upsertUserWithHash(Some("globex"), "bob", "x", "user")
      finally cp.close()
      def userId(name: String): String =
        val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
        try
          val rs = c
            .createStatement()
            .executeQuery(s"SELECT id FROM qodstate_user WHERE username = '$name'")
          rs.next()
          rs.getString(1)
        finally c.close()
      val oauth =
        new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try
        def grant(user: String, tenant: String) = oauth.createGrant(
          NewGrant(
            userId(user),
            tenant,
            "https://claude.ai/m",
            "claude.ai",
            None,
            "https://claude.ai/cb",
            s"https://qod.example.com/mcp/t/$tenant",
            "RO"
          )
        )
        val (g1, g2) = (grant("alice", "acme"), grant("alice", "acme"))
        val other    = grant("bob", "globex")
        val kills    = ListBuffer.empty[Set[String]]
        val recorded = new RecordingTelemetryStore
        val revs     =
          new McpOAuthRevocations(ids => kills += ids, new AuditRecorder(recorded, _ => None))
        revs.setTenantOptOut(oauth, "acme", disabled = true).map(_.map(_.id).toSet) shouldBe
          Some(Set(g1.id, g2.id))
        kills.toList shouldBe List(Set(g1.id, g2.id))
        recorded.events.map(_.target).toSet shouldBe Set(Some(g1.id), Some(g2.id))
        recorded.events
          .map(e => (e.action, e.actor, e.tenant, e.detail.get("by"), e.detail.get("reason")))
          .distinct shouldBe
          List(("auth.oauth.revoke", "alice", Some("acme"), Some("opt-out"), Some("opt_out")))
        // Another tenant's grant is left as it is.
        oauth.grant(other.id).map(_.live) shouldBe Some(true)
        revs.setTenantOptOut(oauth, "acme", disabled = true) shouldBe Some(Nil)
        kills.size shouldBe 1
        recorded.events.size shouldBe 2
        // Turning it off revokes nothing and ends nothing.
        revs.setTenantOptOut(oauth, "acme", disabled = false) shouldBe Some(Nil)
        kills.size shouldBe 1
        recorded.events.size shouldBe 2
        revs.setTenantOptOut(oauth, "nosuch", disabled = true) shouldBe None
        kills.size shouldBe 1
        recorded.events.size shouldBe 2
      finally oauth.close()
    finally Try(TestPostgres.dropDatabase(dbName))
  }
