package ai.starlake.quack.security

import ai.starlake.quack.mcp.oauth.McpOAuthSettings
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.auth.{PatAuthenticator, TokenRestriction}
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  OAuthGrantStore,
  PatStore,
  PostgresControlPlaneStore,
  UserGrant,
  UserStore
}
import ai.starlake.quack.ondemand.state.OAuthGrantStore.NewGrant
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import io.circe.parser.parse
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** The grant routes and the opt-out through the real guard (issue #496): who reaches which route,
  * tenant scope on the admin routes, the 404s, personal access tokens and their read-only ceiling,
  * the routes served with OAuth off, and the issuer on the client config.
  */
class OAuthGrantRoutesSpec extends AnyFlatSpec with Matchers with SecurityHttpHelpers:

  TestPostgres.dropStrayTestDatabases("qodgrantrest")

  private val Issuer = "https://qod.example.com"

  /** One booted server over a fresh database: the grant store, and personal access tokens whose
    * owners are the fixture's own rows (same ids), so the guard admits them as Main's does.
    */
  private final case class World(
      h: ManagerServerHarness.Harness,
      grants: OAuthGrantStore,
      fix: SecurityFixtures.Fixture,
      carol: String,
      pats: PatStore
  ):
    /** A token of `userId` with `restriction`, minted straight into the store. */
    def pat(userId: String, restriction: TokenRestriction): Option[String] =
      Some(pats.mint(userId, s"routes-${System.nanoTime()}", restriction, None, 0)._2)

  private def withServer(
      body: (
          ManagerServerHarness.Harness,
          OAuthGrantStore,
          SecurityFixtures.Fixture,
          String
      ) => Unit
  ): Unit =
    withWorld()(w => body(w.h, w.grants, w.fix, w.carol))

  private def withWorld(
      oauth: Option[McpOAuthSettings] = Some(McpOAuthSettings(Issuer, Nil))
  )(body: World => Unit): Unit =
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
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val pats  = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try
        val patAuth = new PatAuthenticator(
          pats,
          users.userById,
          u => List(UserGrant(u.tenant, u.kind)),
          tenantDisabled = _ => false
        )
        val h = ManagerServerHarness.boot(
          fix.store,
          oauthGrantStore = Some(grants),
          patStore = Some(pats),
          patAuth = Some(patAuth),
          mcpEnabled = true,
          mcpOAuth = oauth
        )
        try body(World(h, grants, fix, carol, pats))
        finally h.shutdown()
      finally
        pats.close()
        users.close()
        grants.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def ceiling(verb: String) =
    TokenRestriction.Unrestricted.copy(verbCeiling = Some(verb))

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

  "a personal access token" should
    "list and revoke its owner's grants, and with a read-only ceiling only list them" in
    withWorld() { w =>
      val first  = grantOf(w.grants, w.fix.bobUserId, SecurityFixtures.TenantId)
      val second = grantOf(w.grants, w.fix.bobUserId, SecurityFixtures.TenantId)
      val rw     = w.pat(w.fix.bobUserId, ceiling("RW"))
      val ro     = w.pat(w.fix.bobUserId, ceiling("RO"))
      val listed = call(w.h, "/api/profile/apps/list", "{}", rw)
      withClue(listed.body())(listed.statusCode() shouldBe 200)
      listed.body() should (include(first.id) and include(second.id))
      call(w.h, "/api/profile/apps/revoke", s"""{"id":"${first.id}"}""", rw)
        .statusCode() shouldBe 200
      w.grants.grant(first.id).flatMap(_.revokedReason) shouldBe Some("user")
      val roListed = call(w.h, "/api/profile/apps/list", "{}", ro)
      withClue(roListed.body())(roListed.statusCode() shouldBe 200)
      roListed.body() should include(second.id)
      val roRevoke = call(w.h, "/api/profile/apps/revoke", s"""{"id":"${second.id}"}""", ro)
      (roRevoke.statusCode(), errorCode(roRevoke.body())) shouldBe
        ((403, Some("token_read_only")))
      w.grants.grant(second.id).map(_.live) shouldBe Some(true)
    }

  it should "let a tenant admin's read-only token list a user's grants, and refuse its revoke" in
    withWorld() { w =>
      val g      = grantOf(w.grants, w.fix.bobUserId, SecurityFixtures.TenantId)
      val ro     = w.pat(w.fix.aliceUserId, ceiling("RO"))
      val listed = call(w.h, "/api/user/apps/list", s"""{"userId":"${w.fix.bobUserId}"}""", ro)
      withClue(listed.body())(listed.statusCode() shouldBe 200)
      listed.body() should include(g.id)
      val revoke = call(w.h, "/api/user/apps/revoke", s"""{"id":"${g.id}"}""", ro)
      (revoke.statusCode(), errorCode(revoke.body())) shouldBe ((403, Some("token_read_only")))
      w.grants.grant(g.id).map(_.live) shouldBe Some(true)
    }

  "with OAuth off, the grant routes" should
    "still be served and the client config name no issuer" in withWorld(oauth = None) { w =>
      val g   = grantOf(w.grants, w.fix.bobUserId, SecurityFixtures.TenantId)
      val bob = Some(
        w.h.mintToken(
          SecurityFixtures.BobUsername,
          SecurityFixtures.BobPassword,
          Some(SecurityFixtures.TenantId)
        )
      )
      val listed = call(w.h, "/api/profile/apps/list", "{}", bob)
      withClue(listed.body())(listed.statusCode() shouldBe 200)
      listed.body() should include(g.id)
      val alice = Some(
        w.h.mintToken(
          SecurityFixtures.AliceUsername,
          SecurityFixtures.AlicePassword,
          Some(SecurityFixtures.TenantId)
        )
      )
      val optOut =
        call(w.h, "/api/tenant/setMcpOAuth", """{"tenant":"acme","enabled":false}""", alice)
      withClue(optOut.body())(optOut.statusCode() shouldBe 200)
      w.grants.grant(g.id).flatMap(_.revokedReason) shouldBe Some("opt_out")
      val config = get(w.h.httpClient, s"${w.h.baseUrl}/api/config/client")
      config.statusCode() shouldBe 200
      parse(config.body()).toOption
        .map(_.hcursor.get[Option[String]]("mcpOAuthIssuer")) shouldBe Some(Right(None))
      config.body() should not include "\"mcpOAuthIssuer\":\""
    }
