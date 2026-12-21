package ai.starlake.quack.ondemand.state

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.{Connection, DriverManager}
import scala.util.Try

/** Changeset 0071 (issue #496): the grant, token and code tables of OAuth on MCP, their checks and
  * cascades, and the tenant opt-out column, which moves no policy version.
  */
class McpOAuthMigrationSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodoauthmig")

  private val GrantId = "oag-0123456789abcdef0123456789abcdef"

  private def withDb(test: Connection => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodoauthmig_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        store.upsertTenant(Tenant(id = "acme", displayName = "acme"))
        store.upsertUserWithHash(Some("acme"), "alice", "x", "user")
      finally store.close()
      val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try test(c)
      finally c.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def exec(c: Connection, sql: String): Int =
    val st = c.createStatement()
    try st.executeUpdate(sql)
    finally st.close()

  private def one(c: Connection, sql: String): String =
    val st = c.createStatement()
    try
      val rs = st.executeQuery(sql)
      rs.next()
      rs.getString(1)
    finally st.close()

  private def userId(c: Connection): String =
    one(c, "SELECT id FROM qodstate_user WHERE username = 'alice'")

  private def insertGrant(c: Connection, id: String = GrantId, ceiling: String = "RO"): Int =
    exec(
      c,
      s"""INSERT INTO qodstate_oauth_grant
         |  (id, user_id, tenant, client_id, client_host, redirect_uri, resource, verb_ceiling)
         |VALUES ('$id', '${userId(c)}', 'acme', 'https://claude.ai/m', 'claude.ai',
         |  'https://claude.ai/cb', 'https://qod.example.com/mcp/t/acme', '$ceiling')""".stripMargin
    )

  "the opt-out column" should "default to false and move no policy version" in withDb { c =>
    one(c, "SELECT mcp_oauth_disabled FROM qodstate_tenant WHERE id = 'acme'") shouldBe "f"
    val before = one(c, "SELECT policy_version FROM qodstate_tenant WHERE id = 'acme'")
    exec(c, "UPDATE qodstate_tenant SET mcp_oauth_disabled = true WHERE id = 'acme'")
    one(c, "SELECT policy_version FROM qodstate_tenant WHERE id = 'acme'") shouldBe before
  }

  "a grant" should "take only its id shape, an access level and a known revocation reason" in
    withDb { c =>
      Try(insertGrant(c, id = "pat-0123456789abcdef0123456789abcdef")).isFailure shouldBe true
      Try(insertGrant(c, ceiling = "DDL")).isFailure shouldBe true
      insertGrant(c) shouldBe 1
      Try(
        exec(c, s"UPDATE qodstate_oauth_grant SET revoked_at = NOW() WHERE id = '$GrantId'")
      ).isFailure shouldBe true
      Try(
        exec(
          c,
          "UPDATE qodstate_oauth_grant SET revoked_at = NOW(), revoked_reason = 'whim' " +
            s"WHERE id = '$GrantId'"
        )
      ).isFailure shouldBe true
      exec(
        c,
        "UPDATE qodstate_oauth_grant SET revoked_at = NOW(), revoked_reason = 'reuse' " +
          s"WHERE id = '$GrantId'"
      ) shouldBe 1
    }

  "a token" should "be an access or a refresh token, only a refresh token ever used" in withDb {
    c =>
      insertGrant(c)
      def token(hash: String, kind: String, used: String) =
        exec(
          c,
          "INSERT INTO qodstate_oauth_token (token_hash, grant_id, kind, expires_at, used_at) " +
            s"VALUES ('$hash', '$GrantId', '$kind', NOW() + INTERVAL '1 hour', $used)"
        )
      Try(token("h1", "id", "NULL")).isFailure shouldBe true
      Try(token("h2", "access", "NOW()")).isFailure shouldBe true
      token("h3", "refresh", "NOW()") shouldBe 1
      token("h4", "access", "NULL") shouldBe 1
  }

  "deleting a user" should "delete their grants, and with them their tokens and codes" in
    withDb { c =>
      insertGrant(c)
      exec(
        c,
        "INSERT INTO qodstate_oauth_token (token_hash, grant_id, kind, expires_at) " +
          s"VALUES ('h1', '$GrantId', 'access', NOW() + INTERVAL '1 hour')"
      )
      exec(
        c,
        "INSERT INTO qodstate_oauth_code (code_hash, grant_id, code_challenge, redirect_uri, " +
          s"client_id, resource, expires_at) VALUES ('c1', '$GrantId', 'x', " +
          "'https://claude.ai/cb', 'https://claude.ai/m', 'https://qod.example.com/mcp/t/acme', " +
          "NOW() + INTERVAL '60 seconds')"
      )
      exec(c, s"DELETE FROM qodstate_user WHERE id = '${userId(c)}'")
      one(c, "SELECT count(*) FROM qodstate_oauth_grant") shouldBe "0"
      one(c, "SELECT count(*) FROM qodstate_oauth_token") shouldBe "0"
      one(c, "SELECT count(*) FROM qodstate_oauth_code") shouldBe "0"
    }
