package ai.starlake.quack.security

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  OAuthGrantStore,
  PatStore,
  PostgresControlPlaneStore
}
import ai.starlake.quack.ondemand.state.OAuthGrantStore.NewGrant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** The grant routes and the opt-out through the real guard (issue #496): who reaches which route,
  * tenant scope on the admin routes, the 404s, and the issuer on the client config.
  */
class OAuthGrantRoutesSpec extends AnyFlatSpec with Matchers with SecurityHttpHelpers:

  TestPostgres.dropStrayTestDatabases("qodgrantrest")

  private val Issuer = "https://qod.example.com"

  private def withServer(
      body: (
          ManagerServerHarness.Harness,
          OAuthGrantStore,
          SecurityFixtures.Fixture,
          String
      ) => Unit
  ): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodgrantrest_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val fix = SecurityFixtures.freshStore()
      SecurityFixtures.addTenantB(fix)
      val carol = fix.store.upsertUserWithHash(
        Some(SecurityFixtures.GlobexTenantId),
        "carol",
        "not-a-hash",
        "user"
      )
      val cp = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        cp.upsertTenant(Tenant(SecurityFixtures.TenantId, SecurityFixtures.TenantName))
        cp.upsertTenant(Tenant(SecurityFixtures.GlobexTenantId, SecurityFixtures.GlobexTenantName))
        List(fix.aliceUserId, fix.bobUserId, carol).foreach(id =>
          fix.store.getUserById(id).foreach(cp.upsertUserIdentity)
        )
      finally cp.close()
      val grants =
        new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      val h = ManagerServerHarness.boot(
        fix.store,
        oauthGrantStore = Some(grants),
        mcpEnabled = true,
        mcpOAuth = Some(ai.starlake.quack.mcp.oauth.McpOAuthSettings(Issuer, Nil))
      )
      try body(h, grants, fix, carol)
      finally
        h.shutdown()
        grants.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def grantOf(grants: OAuthGrantStore, user: String, tenant: String) =
    grants.createGrant(
      NewGrant(
        user,
        tenant,
        "https://claude.ai/oauth/mcp-oauth-client-metadata",
        "claude.ai",
        Some("Claude"),
        "https://claude.ai/api/mcp/auth_callback",
        s"$Issuer/mcp/t/$tenant",
        "RO"
      )
    )

  private def call(
      h: ManagerServerHarness.Harness,
      path: String,
      body: String,
      token: Option[String]
  ) =
    post(h.httpClient, s"${h.baseUrl}$path", body, apiKey = token)

  "a tenant user" should "list and revoke their own grants, and reach no admin route" in
    withServer { (h, grants, fix, _) =>
      val g   = grantOf(grants, fix.bobUserId, SecurityFixtures.TenantId)
      val bob = Some(
        h.mintToken(
          SecurityFixtures.BobUsername,
          SecurityFixtures.BobPassword,
          Some(SecurityFixtures.TenantId)
        )
      )
      val listed = call(h, "/api/profile/apps/list", "{}", bob)
      listed.statusCode() shouldBe 200
      listed.body() should include(g.id)
      listed.body() should include("\"clientHost\":\"claude.ai\"")
      List(
        "/api/user/apps/list"     -> s"""{"userId":"${fix.bobUserId}"}""",
        "/api/user/apps/revoke"   -> s"""{"id":"${g.id}"}""",
        "/api/tenant/setMcpOAuth" -> """{"tenant":"acme","enabled":false}"""
      ).foreach { (path, body) =>
        val r = call(h, path, body, bob)
        withClue(path)(
          (r.statusCode(), errorCode(r.body())) shouldBe ((403, Some("admin_required")))
        )
      }
      call(h, "/api/profile/apps/revoke", s"""{"id":"${g.id}"}""", bob).statusCode() shouldBe 200
      grants.grant(g.id).flatMap(_.revokedReason) shouldBe Some("user")
    }

  "a tenant admin" should "manage their tenant's users' grants and no other tenant's" in
    withServer { (h, grants, fix, carol) =>
      val bobs   = grantOf(grants, fix.bobUserId, SecurityFixtures.TenantId)
      val carols = grantOf(grants, carol, SecurityFixtures.GlobexTenantId)
      val alice  = Some(
        h.mintToken(
          SecurityFixtures.AliceUsername,
          SecurityFixtures.AlicePassword,
          Some(SecurityFixtures.TenantId)
        )
      )
      call(h, "/api/user/apps/list", s"""{"userId":"${fix.bobUserId}"}""", alice).body() should
        include(bobs.id)
      val other = call(h, "/api/user/apps/list", s"""{"userId":"$carol"}""", alice)
      (other.statusCode(), errorCode(other.body())) shouldBe ((403, Some("tenant_forbidden")))
      val revokeOther = call(h, "/api/user/apps/revoke", s"""{"id":"${carols.id}"}""", alice)
      (revokeOther.statusCode(), errorCode(revokeOther.body())) shouldBe ((
        403,
        Some("tenant_forbidden")
      ))
      grants.grant(carols.id).map(_.live) shouldBe Some(true)
      call(h, "/api/user/apps/list", """{"userId":"u-nobody"}""", alice).statusCode() shouldBe 404
      call(h, "/api/user/apps/revoke", s"""{"id":"oag-${"0" * 32}"}""", alice)
        .statusCode() shouldBe 404
      call(h, "/api/user/apps/revoke", s"""{"id":"${bobs.id}"}""", alice).statusCode() shouldBe 200
      val optOut =
        call(h, "/api/tenant/setMcpOAuth", """{"tenant":"t-globex01","enabled":false}""", alice)
      (optOut.statusCode(), errorCode(optOut.body())) shouldBe ((403, Some("tenant_forbidden")))
    }

  it should "turn the tenant's OAuth off, revoking its grants" in withServer {
    (h, grants, fix, _) =>
      val g     = grantOf(grants, fix.bobUserId, SecurityFixtures.TenantId)
      val alice = Some(
        h.mintToken(
          SecurityFixtures.AliceUsername,
          SecurityFixtures.AlicePassword,
          Some(SecurityFixtures.TenantId)
        )
      )
      val r = call(h, "/api/tenant/setMcpOAuth", """{"tenant":"acme","enabled":false}""", alice)
      r.statusCode() shouldBe 200
      r.body() should include("\"revoked\":1")
      grants.grant(g.id).flatMap(_.revokedReason) shouldBe Some("opt_out")
      h.supervisor.getTenantById(SecurityFixtures.TenantId).map(_.mcpOAuthDisabled) shouldBe Some(
        true
      )
  }

  "a superuser" should "list any user's grants" in withServer { (h, grants, _, carol) =>
    val g = grantOf(grants, carol, SecurityFixtures.GlobexTenantId)
    call(h, "/api/user/apps/list", s"""{"userId":"$carol"}""", Some(h.superuserSession()))
      .body() should
      include(g.id)
  }

  "staff and no credential" should "reach none of the routes" in withServer { (h, _, fix, _) =>
    val staff = Some(h.staffSession("sam", Set.empty))
    List(
      "/api/profile/apps/list"   -> "{}",
      "/api/profile/apps/revoke" -> s"""{"id":"oag-${"0" * 32}"}""",
      "/api/user/apps/list"      -> s"""{"userId":"${fix.bobUserId}"}""",
      "/api/user/apps/revoke"    -> s"""{"id":"oag-${"0" * 32}"}""",
      "/api/tenant/setMcpOAuth"  -> """{"tenant":"acme","enabled":false}"""
    ).foreach { (path, body) =>
      withClue(path) {
        val r = call(h, path, body, staff)
        (r.statusCode(), errorCode(r.body())) shouldBe ((403, Some("admin_required")))
        call(h, path, body, None).statusCode() shouldBe 401
      }
    }
  }

  "the client config" should "name the issuer while OAuth is on" in withServer { (h, _, _, _) =>
    get(h.httpClient, s"${h.baseUrl}/api/config/client").body() should
      include(s"\"mcpOAuthIssuer\":\"$Issuer\"")
  }
