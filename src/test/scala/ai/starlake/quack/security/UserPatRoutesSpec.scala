package ai.starlake.quack.security

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.auth.{PatAuthenticator, TokenRestriction}
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  PatRecord,
  PatStore,
  PostgresControlPlaneStore,
  UserGrant,
  UserStore
}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** An admin's list and revoke of a user's personal access tokens through the real guard: who
  * reaches them, tenant scope, the 404s, and personal access tokens as the caller.
  */
class UserPatRoutesSpec extends AnyFlatSpec with Matchers with SecurityHttpHelpers:

  TestPostgres.dropStrayTestDatabases("qoduserpat")

  /** One booted server over a fresh database, the token owners being the fixture's own rows. */
  private final case class World(
      h: ManagerServerHarness.Harness,
      fix: SecurityFixtures.Fixture,
      carol: String,
      root: String,
      pats: PatStore
  ):
    def mint(
        userId: String,
        restriction: TokenRestriction = TokenRestriction.Unrestricted,
        parent: Option[PatRecord] = None
    ): (PatRecord, Option[String]) =
      val (rec, raw) = pats.mint(
        userId,
        s"routes-${System.nanoTime()}",
        restriction,
        parent.map(_.id),
        parent.fold(0)(_.depth + 1)
      )
      (rec, Some(raw))

    def live(userId: String, rec: PatRecord): Boolean =
      pats.findById(userId, rec.id).exists(_.revokedAt.isEmpty)

    def session(username: String, password: String): Option[String] =
      Some(h.mintToken(username, password, Some(SecurityFixtures.TenantId)))

    def alice: Option[String] =
      session(SecurityFixtures.AliceUsername, SecurityFixtures.AlicePassword)

    def list(userId: String, token: Option[String]) =
      post(h.httpClient, s"${h.baseUrl}/api/user/pat/list", s"""{"userId":"$userId"}""", token)

    def revoke(userId: String, id: String, token: Option[String]) =
      post(
        h.httpClient,
        s"${h.baseUrl}/api/user/pat/revoke",
        s"""{"userId":"$userId","id":"$id"}""",
        token
      )

  private def withWorld(body: World => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qoduserpat_test_${java.util.UUID.randomUUID().toString.take(8)}"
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
      val root = fix.store.findUser(None, SecurityFixtures.RootUsername).get.id
      val cp   = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        cp.upsertTenant(Tenant(SecurityFixtures.TenantId, SecurityFixtures.TenantName))
        cp.upsertTenant(Tenant(SecurityFixtures.GlobexTenantId, SecurityFixtures.GlobexTenantName))
        List(fix.aliceUserId, fix.bobUserId, carol, root).foreach(id =>
          fix.store.getUserById(id).foreach(cp.upsertUserIdentity)
        )
      finally cp.close()
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val pats  = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try
        val patAuth = new PatAuthenticator(
          pats,
          users.userById,
          u => List(UserGrant(u.tenant, u.kind)),
          tenantDisabled = _ => false
        )
        val h = ManagerServerHarness.boot(fix.store, patStore = Some(pats), patAuth = Some(patAuth))
        try body(World(h, fix, carol, root, pats))
        finally h.shutdown()
      finally
        pats.close()
        users.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  "a tenant admin" should "list and revoke their tenant's users' tokens, never a token value" in
    withWorld { w =>
      val bob          = w.fix.bobUserId
      val (rec, raw)   = w.mint(bob)
      val (child, _)   = w.mint(bob, parent = Some(rec))
      val (another, _) = w.mint(bob)
      val alice        = w.alice
      val listed       = w.list(bob, alice)
      withClue(listed.body())(listed.statusCode() shouldBe 200)
      listed.body() should (include(rec.id) and include(child.id) and include(another.id))
      listed.body() should not include PatStore.TokenPrefix
      listed.body() should not include raw.get
      w.revoke(bob, rec.id, alice).statusCode() shouldBe 200
      w.live(bob, rec) shouldBe false
      w.live(bob, child) shouldBe false
      w.live(bob, another) shouldBe true
    }

  it should "reach no other tenant's user and no superuser" in withWorld { w =>
    val alice = w.alice
    List(w.carol, w.root).foreach { userId =>
      val (rec, _) = w.mint(userId)
      List(w.list(userId, alice), w.revoke(userId, rec.id, alice)).foreach { r =>
        (r.statusCode(), errorCode(r.body())) shouldBe ((403, Some("tenant_forbidden")))
        r.body() should not include rec.id
      }
      w.live(userId, rec) shouldBe true
    }
  }

  it should "get one 404 for an unknown, another user's or a revoked id, and for an unknown user" in
    withWorld { w =>
      val bob       = w.fix.bobUserId
      val (mine, _) = w.mint(bob)
      val (hers, _) = w.mint(w.carol)
      val alice     = w.alice
      w.revoke(bob, mine.id, alice).statusCode() shouldBe 200
      val refused = List(mine.id, hers.id, s"pat-${"0" * 32}").map(w.revoke(bob, _, alice))
      refused.map(_.statusCode()).distinct shouldBe List(404)
      refused.map(_.body()).distinct should have size 1
      w.live(w.carol, hers) shouldBe true
      List(w.list("u-nobody", alice), w.revoke("u-nobody", mine.id, alice)).foreach { r =>
        (r.statusCode(), errorCode(r.body())) shouldBe ((404, Some("not_found")))
      }
    }

  it should "still list and revoke a disabled user's tokens" in withWorld { w =>
    val bob      = w.fix.bobUserId
    val (rec, _) = w.mint(bob)
    val row      = w.fix.store.getUserById(bob).get
    w.fix.store.upsertUserWithHash(
      row.tenant,
      row.username,
      "not-a-hash",
      row.kind,
      enabled = false
    )
    w.fix.store.getUserById(bob).map(_.enabled) shouldBe Some(false)
    val alice = w.alice
    w.list(bob, alice).body() should include(rec.id)
    w.revoke(bob, rec.id, alice).statusCode() shouldBe 200
    w.live(bob, rec) shouldBe false
  }

  "a superuser" should "list and revoke any user's tokens" in withWorld { w =>
    val (rec, _) = w.mint(w.carol)
    val root     = Some(w.h.superuserSession())
    w.list(w.carol, root).body() should include(rec.id)
    w.revoke(w.carol, rec.id, root).statusCode() shouldBe 200
    w.live(w.carol, rec) shouldBe false
  }

  "a non-admin, a token without admin standing, staff and no credential" should
    "reach neither route" in withWorld { w =>
      val bob      = w.fix.bobUserId
      val (rec, _) = w.mint(bob)
      val callers  = List(
        "bob"       -> w.session(SecurityFixtures.BobUsername, SecurityFixtures.BobPassword),
        "bob's PAT" -> w.mint(bob)._2,
        "dropAdmin" ->
          w.mint(w.fix.aliceUserId, TokenRestriction.Unrestricted.copy(dropAdmin = true))._2,
        "staff" -> Some(w.h.staffSession("sam", Set.empty))
      )
      callers.foreach { (who, token) =>
        List(w.list(bob, token), w.revoke(bob, rec.id, token)).foreach { r =>
          withClue(who)(
            (r.statusCode(), errorCode(r.body())) shouldBe ((403, Some("admin_required")))
          )
        }
      }
      w.list(bob, None).statusCode() shouldBe 401
      w.revoke(bob, rec.id, None).statusCode() shouldBe 401
      w.live(bob, rec) shouldBe true
    }

  "a tenant admin's token" should "manage their tenant's users' tokens and no one else's" in
    withWorld { w =>
      val bob      = w.fix.bobUserId
      val (rec, _) = w.mint(bob)
      val (his, _) = w.mint(w.carol)
      val pat      = w.mint(w.fix.aliceUserId)._2
      w.list(bob, pat).body() should include(rec.id)
      w.list(w.carol, pat).statusCode() shouldBe 403
      w.revoke(w.carol, his.id, pat).statusCode() shouldBe 403
      w.revoke(bob, rec.id, pat).statusCode() shouldBe 200
      w.live(bob, rec) shouldBe false
      w.live(w.carol, his) shouldBe true
    }

  it should "with a read-only ceiling list only" in withWorld { w =>
    val bob      = w.fix.bobUserId
    val (rec, _) = w.mint(bob)
    val ro       =
      w.mint(w.fix.aliceUserId, TokenRestriction.Unrestricted.copy(verbCeiling = Some("RO")))._2
    w.list(bob, ro).statusCode() shouldBe 200
    val r = w.revoke(bob, rec.id, ro)
    (r.statusCode(), errorCode(r.body())) shouldBe ((403, Some("token_read_only")))
    w.live(bob, rec) shouldBe true
  }

  it should "reach only its own subtree among its owner's tokens" in withWorld { w =>
    val alice        = w.fix.aliceUserId
    val (parent, _)  = w.mint(alice)
    val (own, pat)   = w.mint(alice, parent = Some(parent))
    val (child, _)   = w.mint(alice, parent = Some(own))
    val (sibling, _) = w.mint(alice)
    val listed       = w.list(alice, pat)
    withClue(listed.body())(listed.statusCode() shouldBe 200)
    listed.body() should include(s""""id":"${child.id}"""")
    List(parent, own, sibling).foreach { other =>
      listed.body() should not include s""""id":"${other.id}""""
      w.revoke(alice, other.id, pat).statusCode() shouldBe 404
      w.live(alice, other) shouldBe true
    }
    w.revoke(alice, child.id, pat).statusCode() shouldBe 200
    w.live(alice, child) shouldBe false
  }
