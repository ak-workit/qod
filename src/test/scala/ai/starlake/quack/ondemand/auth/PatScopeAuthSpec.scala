package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PatStore, UserGrant, UserStore}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** [[PatAuthenticator.resolve]] must carry the minted row's [[TokenRestriction]] onto the
  * [[PatPrincipal]] it returns, and `dropAdmin` must demote the principal exactly the way an
  * `enabled = true, role != admin` row already is demoted (see `PatAuthenticatorSpec`): to the same
  * profile-only `SessionScope` a non-admin login session gets, not to a new notion of "restricted
  * admin".
  */
class PatScopeAuthSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodpsa")

  private def withFreshDb(test: (String, UserStore, PatStore) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodpsa_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val pats  = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try test(dbName, users, pats)
      finally
        pats.close()
        users.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def authOf(users: UserStore, pats: PatStore): PatAuthenticator =
    new PatAuthenticator(
      pats,
      id => users.userById(id),
      u => List(UserGrant(u.tenant, u.kind)),
      tenantDisabled = _ => false
    )

  "resolve" should "carry the row's restriction onto the principal" in
    withFreshDb { (_, users, pats) =>
      users.upsertUser(None, "alice", "pw", "admin")
      val uid      = users.userIdOf(None, "alice").get
      val r        = TokenRestriction.Unrestricted.copy(databases = Some(Set("acme_db")))
      val (_, raw) = pats.mint(uid, "agent", r, None, 0)
      authOf(users, pats).resolve(raw).map(_.restriction.databases) shouldBe Some(
        Some(Set("acme_db"))
      )
    }

  // dropAdmin reuses the existing profile-only demotion rather than adding a new
  // notion of "restricted admin": an admin's agent token becomes a data-only one.
  it should "demote an admin token to profile-only under dropAdmin" in
    withFreshDb { (_, users, pats) =>
      users.upsertUser(None, "alice", "pw", "admin")
      val uid      = users.userIdOf(None, "alice").get // seeded tenant-less admin
      val (_, raw) = pats.mint(
        uid,
        "agent",
        TokenRestriction.Unrestricted.copy(dropAdmin = true),
        None,
        0
      )
      val p = authOf(users, pats).resolve(raw).get
      p.isAdmin shouldBe false
      p.scope.superuser shouldBe false
      p.scope.manageableTenants shouldBe Set.empty
    }

  /** A tenant admin's token minted with `r`, and the authenticator that resolves it. */
  private def adminToken(users: UserStore, pats: PatStore, r: TokenRestriction): String =
    users.upsertUser(Some("t-acme"), "alice", "pw", "admin")
    val uid = users.userIdOf(Some("t-acme"), "alice").get
    pats.mint(uid, "agent", r, None, 0)._2

  private val Admin   = SessionScope(superuser = false, manageableTenants = Set("t-acme"))
  private val NoAdmin = SessionScope(superuser = false, manageableTenants = Set.empty)

  // GHSA-vg6c-5r7v-wqr8: no admin route and no admin MCP tool holds a token to these axes, so a
  // token carrying one keeps none of its owner's admin standing, on any surface.
  private val dataAxes: List[(String, TokenRestriction)] = List(
    "roles"      -> TokenRestriction.Unrestricted.copy(roles = Some(Set("analyst"))),
    "databases"  -> TokenRestriction.Unrestricted.copy(databases = Some(Set("acme_db"))),
    "pools"      -> TokenRestriction.Unrestricted.copy(pools = Some(Set("bi"))),
    "branchOnly" -> TokenRestriction.Unrestricted.copy(branchOnly = true),
    "an empty databases axis" -> TokenRestriction.Unrestricted.copy(databases = Some(Set.empty)),
    "a read-write ceiling"    -> TokenRestriction.Unrestricted.copy(verbCeiling = Some("RW")),
    "a DDL ceiling"           -> TokenRestriction.Unrestricted.copy(verbCeiling = Some("DDL")),
    "a lowercase ceiling"     -> TokenRestriction.Unrestricted.copy(verbCeiling = Some("rw"))
  )

  dataAxes.foreach { (axis, r) =>
    it should s"demote an admin token restricted on $axis, on the API and on MCP" in
      withFreshDb { (_, users, pats) =>
        val raw  = adminToken(users, pats, r)
        val auth = authOf(users, pats)
        val p    = auth.resolve(raw).get
        p.isAdmin shouldBe false
        p.scope shouldBe NoAdmin
        auth.resolveOnApi(raw).map(_.scope) shouldBe Some(NoAdmin)
        auth.scopeOf(raw) shouldBe Some(NoAdmin)
        auth.isAdmin(raw) shouldBe false
        auth.sessionOf(raw).map(_.profile.role) shouldBe Some("user")
        // The restriction itself rides along untouched: the data plane still enforces it.
        p.restriction shouldBe r
      }
  }

  // MCP checks the tools axis on every call, so a narrow admin MCP token stays an admin there;
  // the API's routes are no MCP tool, so on /api it keeps none of its owner's admin standing.
  it should "keep an admin token restricted on tools an admin on MCP and demote it on the API" in
    withFreshDb { (_, users, pats) =>
      val r    = TokenRestriction.Unrestricted.copy(tools = Some(Set("run_sql")))
      val raw  = adminToken(users, pats, r)
      val auth = authOf(users, pats)
      auth.resolve(raw).map(p => (p.isAdmin, p.scope)) shouldBe Some((true, Admin))
      auth.resolveOnApi(raw).map(p => (p.isAdmin, p.scope)) shouldBe Some((false, NoAdmin))
      auth.scopeOf(raw) shouldBe Some(NoAdmin)
      auth.isAdmin(raw) shouldBe false
      auth.sessionOf(raw).map(s => (s.profile.role, s.scope)) shouldBe Some(("user", NoAdmin))
    }

  // These bound statements only (or, for RO, every route already: ReadOnlyCeilingRoutes), so they
  // leave the owner's admin standing in place.
  private val keptAxes: List[(String, TokenRestriction)] = List(
    "no restriction"      -> TokenRestriction.Unrestricted,
    "a read-only ceiling" -> TokenRestriction.Unrestricted.copy(verbCeiling = Some("RO")),
    "an ALL ceiling"      -> TokenRestriction.Unrestricted.copy(verbCeiling = Some("ALL")),
    "a row cap"           -> TokenRestriction.Unrestricted.copy(maxRows = Some(10)),
    "a statement limit"   -> TokenRestriction.Unrestricted.copy(stmtTimeoutMs = Some(1000)),
    "an expiry"           -> TokenRestriction.Unrestricted.copy(
      expiresAt = Some(java.time.Instant.now().plusSeconds(3600))
    )
  )

  keptAxes.foreach { (what, r) =>
    it should s"keep an admin token with $what an admin on the API and on MCP" in
      withFreshDb { (_, users, pats) =>
        val raw  = adminToken(users, pats, r)
        val auth = authOf(users, pats)
        auth.resolve(raw).map(_.scope) shouldBe Some(Admin)
        auth.resolveOnApi(raw).map(_.scope) shouldBe Some(Admin)
        auth.sessionOf(raw).map(_.profile.role) shouldBe Some("admin")
      }
  }

  "a staff token restricted on a data axis or on tools" should "hold no platform permission" in
    withFreshDb { (_, users, pats) =>
      users.upsertUser(None, "sam", "pw", "staff")
      val uid  = users.userIdOf(None, "sam").get
      val auth = new PatAuthenticator(
        pats,
        id => users.userById(id),
        u => List(UserGrant(u.tenant, u.kind)),
        tenantDisabled = _ => false,
        staffPrincipal = _ =>
          users.userById(uid).map(ai.starlake.quack.ondemand.rbac.StaffPrincipal(_, Set("m.read")))
      )
      val (_, plain) = pats.mint(uid, "plain", TokenRestriction.Unrestricted, None, 0)
      val (_, dbs)   = pats.mint(
        uid,
        "dbs",
        TokenRestriction.Unrestricted.copy(databases = Some(Set("acme_db"))),
        None,
        0
      )
      val (_, tools) = pats.mint(
        uid,
        "tools",
        TokenRestriction.Unrestricted.copy(tools = Some(Set("run_sql"))),
        None,
        0
      )
      auth.scopeOf(plain).map(_.platformPermissions) shouldBe Some(Set("m.read"))
      auth.scopeOf(dbs).map(_.platformPermissions) shouldBe Some(Set.empty)
      auth.scopeOf(tools).map(_.platformPermissions) shouldBe Some(Set.empty)
    }
