package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.mcp.oauth.McpOAuthRevocations
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.api.Dtos.given
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  OAuthGrantStore,
  PatStore,
  PostgresControlPlaneStore
}
import ai.starlake.quack.ondemand.state.OAuthGrantStore.NewGrant
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import cats.effect.unsafe.implicits.global
import io.circe.syntax.*
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import sttp.model.StatusCode

import java.time.Instant
import scala.util.Try

/** The grant routes and the opt-out (issue #496, spec "Managing grants"): who sees and revokes
  * which grants, what a revoke ends and writes, the opt-out's revocations and rows.
  */
class OAuthGrantHandlersSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodgrantroutes")

  private final class Fixture(url: String):
    val store  = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
    val grants =
      new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
    val auditRows = new RecordingTelemetryStore
    val kills     = scala.collection.mutable.ListBuffer.empty[Set[String]]
    val sup       = new PoolSupervisor(StubQuackBackend.noop(), new NodeLoadTracker, store)
    sup.restore()
    sup.createTenant(Tenant("acme")).unsafeRunSync()
    sup.createTenant(Tenant("globex")).unsafeRunSync()
    val alice = store.upsertUserWithHash(Some("acme"), "alice", "x", "user")
    val off   = store.upsertUserWithHash(Some("acme"), "off", "x", "user", enabled = false)
    val gina  = store.upsertUserWithHash(Some("globex"), "gina", "x", "user")
    store.upsertUserWithHash(None, "root", "x", "admin")

    private def session(user: String, tenant: Option[String], scope: SessionScope) =
      SessionTokenStore.Session(
        AuthenticatedProfile(user, "user", Set.empty, Map.empty, "db", tenant),
        scope,
        Instant.now()
      )

    private val sessions = Map(
      "alice-tok" -> session("alice", Some("acme"), SessionScope(false, Set.empty)),
      "off-tok"   -> session("off", Some("acme"), SessionScope(false, Set.empty)),
      "gina-tok"  -> session("gina", Some("globex"), SessionScope(false, Set.empty)),
      "adam-tok"  -> session("adam", Some("acme"), SessionScope(false, Set("acme"))),
      "root-tok"  -> session("root", None, SessionScope.Superuser)
    )

    val scopeOf: SessionScope.Resolver = t =>
      t.flatMap(sessions.get).fold(SessionScope.NoAccess)(_.scope)

    val audit       = new AuditRecorder(auditRows, sessions.get)
    val revocations = new McpOAuthRevocations(ids => kills += ids, audit)
    val h           = new OAuthGrantHandlers(
      grants,
      sup,
      RestCaller(sessionOf = sessions.get, patOf = _ => None),
      revocations,
      audit
    )

    def grantOf(user: String, tenant: String = "acme"): OAuthGrantStore.Grant =
      grants.createGrant(
        NewGrant(
          user,
          tenant,
          "https://claude.ai/oauth/mcp-oauth-client-metadata",
          "claude.ai",
          Some("Claude"),
          "https://claude.ai/api/mcp/auth_callback",
          s"https://qod.example.com/mcp/t/$tenant",
          "RO"
        )
      )

    def close(): Unit =
      grants.close()
      store.close()

  private def withFixture(test: Fixture => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodgrantroutes_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val f = new Fixture(url)
      try test(f)
      finally f.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def code[A](r: Either[(StatusCode, ErrorResponse), A]) =
    r.left.map((s, e) => (s, e.error))

  private def rows(f: Fixture, action: String) =
    f.auditRows.events.filter(_.action == action).toList

  "listMine" should "answer the caller's own grants, never another user's, and no token" in
    withFixture { f =>
      val g = f.grantOf(f.alice)
      f.grantOf(f.gina, "globex")
      val listed = f.h.listMine(Some("alice-tok")).unsafeRunSync().toOption.get
      listed.grants.map(e => (e.id, e.clientHost, e.clientName, e.access, e.live)) shouldBe
        List((g.id, "claude.ai", Some("Claude"), "RO", true))
      listed.asJson.noSpaces should not include "qod_o"
    }

  it should "refuse no credential and a disabled user" in withFixture { f =>
    code(f.h.listMine(None).unsafeRunSync()) shouldBe
      Left((StatusCode.Unauthorized, "no_session_identity"))
    code(f.h.listMine(Some("off-tok")).unsafeRunSync()) shouldBe
      Left((StatusCode.Forbidden, "account_disabled"))
  }

  "revokeMine" should "revoke the caller's own grant, end it and write one row naming the caller" in
    withFixture { f =>
      val g = f.grantOf(f.alice)
      val e = f.h.revokeMine(OAuthGrantRevokeRequest(g.id), Some("alice-tok")).unsafeRunSync()
      e.toOption.map(x => (x.id, x.live, x.revokedReason)) shouldBe Some(
        (g.id, false, Some("user"))
      )
      f.kills.toList shouldBe List(Set(g.id))
      rows(f, "auth.oauth.revoke").map(r =>
        (r.outcome, r.actor, r.target, r.detail.get("by"))
      ) shouldBe
        List(("ok", "alice", Some(g.id), Some("user")))
    }

  it should "answer one 404 for another's grant, an unknown, a malformed and a revoked id" in
    withFixture { f =>
      val ginas = f.grantOf(f.gina, "globex")
      val mine  = f.grantOf(f.alice)
      f.h.revokeMine(OAuthGrantRevokeRequest(mine.id), Some("alice-tok")).unsafeRunSync()
      f.kills.clear()
      f.auditRows.events.clear()
      List(ginas.id, "oag-" + "0" * 32, "qod_ort_secret", mine.id).foreach { id =>
        withClue(id) {
          code(
            f.h.revokeMine(OAuthGrantRevokeRequest(id), Some("alice-tok")).unsafeRunSync()
          ) shouldBe
            Left((StatusCode.NotFound, "not_found"))
        }
      }
      f.kills shouldBe empty
      f.grants.grant(ginas.id).map(_.live) shouldBe Some(true)
      val denied = rows(f, "auth.oauth.revoke")
      denied.map(_.outcome).distinct shouldBe List("denied")
      denied.map(_.target) shouldBe
        List(Some(ginas.id), Some("oag-" + "0" * 32), None, Some(mine.id))
      denied.foreach(_.toString should not include "secret")
    }

  "listForUser" should "show a tenant admin their tenant's users only, a superuser anyone's" in
    withFixture { f =>
      val g = f.grantOf(f.alice)
      val b = f.grantOf(f.gina, "globex")
      f.h
        .listForUser(UserAppsListRequest(f.alice), Some("adam-tok"))(f.scopeOf)
        .unsafeRunSync()
        .toOption
        .map(_.grants.map(_.id)) shouldBe Some(List(g.id))
      code(
        f.h.listForUser(UserAppsListRequest(f.gina), Some("adam-tok"))(f.scopeOf).unsafeRunSync()
      ) shouldBe
        Left((StatusCode.Forbidden, "tenant_forbidden"))
      code(
        f.h
          .listForUser(UserAppsListRequest("u-missing"), Some("adam-tok"))(f.scopeOf)
          .unsafeRunSync()
      ) shouldBe
        Left((StatusCode.NotFound, "not_found"))
      f.h
        .listForUser(UserAppsListRequest(f.gina), Some("root-tok"))(f.scopeOf)
        .unsafeRunSync()
        .toOption
        .map(_.grants.map(_.id)) shouldBe Some(List(b.id))
    }

  "revokeForUser" should "let a tenant admin revoke their tenant's grants, as admin" in
    withFixture { f =>
      val g = f.grantOf(f.alice)
      f.h
        .revokeForUser(OAuthGrantRevokeRequest(g.id), Some("adam-tok"))(f.scopeOf)
        .unsafeRunSync()
        .toOption
        .flatMap(_.revokedReason) shouldBe Some("admin")
      f.kills.toList shouldBe List(Set(g.id))
      rows(f, "auth.oauth.revoke").map(r =>
        (r.actor, r.detail.get("by"), r.detail.get("user"))
      ) shouldBe
        List(("adam", Some("admin"), Some("alice")))
    }

  it should "refuse another tenant's grant with 403 and an unknown one with 404, revoking nothing" in
    withFixture { f =>
      val b = f.grantOf(f.gina, "globex")
      code(
        f.h
          .revokeForUser(OAuthGrantRevokeRequest(b.id), Some("adam-tok"))(f.scopeOf)
          .unsafeRunSync()
      ) shouldBe
        Left((StatusCode.Forbidden, "tenant_forbidden"))
      code(
        f.h
          .revokeForUser(OAuthGrantRevokeRequest("oag-" + "1" * 32), Some("adam-tok"))(f.scopeOf)
          .unsafeRunSync()
      ) shouldBe Left((StatusCode.NotFound, "not_found"))
      f.grants.grant(b.id).map(_.live) shouldBe Some(true)
      f.kills shouldBe empty
    }

  "setMcpOAuth" should "revoke and end every grant of the tenant when turned off, and restore none" in
    withFixture { f =>
      val (a1, a2) = (f.grantOf(f.alice), f.grantOf(f.alice))
      val b        = f.grantOf(f.gina, "globex")
      f.h
        .setMcpOAuth(SetTenantMcpOAuthRequest("acme", enabled = false), Some("adam-tok"))(f.scopeOf)
        .unsafeRunSync() shouldBe Right(
        TenantMcpOAuthResponse("acme", enabled = false, revoked = 2)
      )
      f.kills.toList shouldBe List(Set(a1.id, a2.id))
      List(a1, a2).map(g => f.grants.grant(g.id).flatMap(_.revokedReason)) shouldBe
        List(Some("opt_out"), Some("opt_out"))
      f.grants.grant(b.id).map(_.live) shouldBe Some(true)
      f.sup.getTenantById("acme").map(_.mcpOAuthDisabled) shouldBe Some(true)
      rows(f, "tenant.mcp-oauth.set").map(r => (r.actor, r.tenant, r.detail)) shouldBe List(
        ("adam", Some("acme"), Map("old" -> "on", "new" -> "off", "revoked" -> "2"))
      )
      rows(f, "auth.oauth.revoke").map(_.detail.get("by")) shouldBe
        List(Some("opt-out"), Some("opt-out"))

      f.h
        .setMcpOAuth(SetTenantMcpOAuthRequest("acme", enabled = true), Some("adam-tok"))(f.scopeOf)
        .unsafeRunSync() shouldBe Right(TenantMcpOAuthResponse("acme", enabled = true, revoked = 0))
      f.grants.grant(a1.id).map(_.live) shouldBe Some(false)
      f.sup.getTenantById("acme").map(_.mcpOAuthDisabled) shouldBe Some(false)
      rows(f, "tenant.mcp-oauth.set").last.detail shouldBe
        Map("old" -> "off", "new" -> "on", "revoked" -> "0")
    }

  it should "refuse another tenant with 403 and an unknown one with 404" in withFixture { f =>
    code(
      f.h
        .setMcpOAuth(SetTenantMcpOAuthRequest("globex", enabled = false), Some("adam-tok"))(
          f.scopeOf
        )
        .unsafeRunSync()
    ) shouldBe Left((StatusCode.Forbidden, "tenant_forbidden"))
    rows(f, "tenant.mcp-oauth.set").map(_.outcome) shouldBe List("denied")
    f.sup.getTenantById("globex").map(_.mcpOAuthDisabled) shouldBe Some(false)
    code(
      f.h
        .setMcpOAuth(SetTenantMcpOAuthRequest("nobody", enabled = false), Some("root-tok"))(
          f.scopeOf
        )
        .unsafeRunSync()
    ) shouldBe Left((StatusCode.NotFound, "not_found"))
  }

  it should "write no caller text as the tenant of a refused opt-out" in withFixture { f =>
    code(
      f.h
        .setMcpOAuth(SetTenantMcpOAuthRequest("qod_pat_pasted", enabled = false), Some("adam-tok"))(
          f.scopeOf
        )
        .unsafeRunSync()
    ) shouldBe Left((StatusCode.Forbidden, "tenant_forbidden"))
    rows(f, "tenant.mcp-oauth.set").map(r => (r.outcome, r.tenant)) shouldBe List(("denied", None))
  }
