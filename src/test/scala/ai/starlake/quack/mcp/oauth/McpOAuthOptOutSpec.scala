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
import java.time.Instant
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

  "grants revoked by id" should "end their statements before they are read back" in {
    val kills    = ListBuffer.empty[Set[String]]
    val recorded = new RecordingTelemetryStore
    val revs = new McpOAuthRevocations(ids => kills += ids, new AuditRecorder(recorded, _ => None))
    val ids  = List("oag-" + "a" * 32, "oag-" + "b" * 32)
    // The read fails after the commit: the statements were ended already, nothing is audited, and
    // the failure reaches the caller, which logs it.
    val failed =
      Try(revs.revokedIds(ids, _ => throw new RuntimeException("read failed"), "opt-out"))
    failed.failed.map(_.getMessage).toOption shouldBe Some("read failed")
    kills.toList shouldBe List(ids.toSet)
    recorded.events shouldBe empty
    // The read answers: each grant is audited as the opt-out's, and its statements end once.
    def grant(id: String) = OAuthGrantStore.Grant(
      id,
      "u-1",
      "alice",
      "acme",
      "https://claude.ai/m",
      "claude.ai",
      None,
      "https://claude.ai/cb",
      "https://qod.example.com/mcp/t/acme",
      "RO",
      Instant.EPOCH,
      None,
      None,
      Some(Instant.EPOCH),
      Some("opt_out"),
      live = false
    )
    revs.revokedIds(ids, read => read.map(grant), "opt-out")
    kills.toList shouldBe List(ids.toSet, ids.toSet)
    recorded.events.map(_.target).toSet shouldBe ids.map(Some(_)).toSet
    recorded.events.map(e => (e.action, e.detail.get("by"))).distinct shouldBe
      List(("auth.oauth.revoke", Some("opt-out")))
    // No id, no kill and no read.
    revs.revokedIds(Nil, _ => fail("read"), "opt-out")
    kills.size shouldBe 2
  }
