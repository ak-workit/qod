package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.rbac.StaffPrincipal
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{
  AccountRow,
  LiquibaseRunner,
  PatStore,
  RbacUser,
  UserGrant,
  UserStore
}
import ai.starlake.quack.spi.PlatformCaller
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

class CredentialScopesSpec extends AnyFlatSpec with Matchers:

  import TestAccounts.*

  private val sam                   = RbacUser("u-sam", None, "sam", "staff")
  private def profile(role: String) =
    AuthenticatedProfile(
      username = "sam",
      role = role,
      groups = Set.empty,
      claims = Map.empty,
      authMethod = "db",
      tenant = None
    )

  /** Every account unchanged, unless a test is about one that changes. */
  private def credentialScopes(
      sessions: SessionTokenStore,
      pats: Option[PatAuthenticator],
      staffPrincipal: String => Option[StaffPrincipal],
      standing: AccountStanding = TestAccounts.everyone()
  ): CredentialScopes = new CredentialScopes(sessions, pats, staffPrincipal, standing)

  "SessionScope.has" should "be true for a superuser and for a held permission only" in {
    SessionScope.Superuser.has("m.x") shouldBe true
    SessionScope(false, Set.empty, Set("m.x")).has("m.x") shouldBe true
    SessionScope(false, Set.empty, Set("m.x")).has("m.y") shouldBe false
    SessionScope.NoAccess.has("m.x") shouldBe false
  }

  "CredentialScopes" should "fill a staff session's permissions live" in {
    val sessions = new SessionTokenStore()
    var perms    = Set("m.read")
    val creds    = credentialScopes(
      sessions,
      None,
      n => if n == "sam" then Some(StaffPrincipal(sam, perms)) else None
    )
    val token = sessions.mintFor(profile("staff"), SessionScope.NoAccess)
    creds.scopeOf(Some(token)).platformPermissions shouldBe Set("m.read")
    perms = Set("m.read", "m.write")
    creds.scopeOf(Some(token)).platformPermissions shouldBe Set("m.read", "m.write")
    creds.sessionOf(token).map(_.profile.role) shouldBe Some("staff")
  }

  it should "end a staff session whose row is gone, disabled or no longer staff" in {
    val sessions = new SessionTokenStore()
    val creds    = credentialScopes(sessions, None, _ => None)
    val token    = sessions.mintFor(profile("staff"), SessionScope.NoAccess)
    creds.sessionOf(token) shouldBe None
    creds.scopeOf(Some(token)) shouldBe SessionScope.NoAccess
  }

  it should "end a staff session that names a tenant, whatever the lookup says" in {
    val sessions = new SessionTokenStore()
    val creds    = credentialScopes(sessions, None, _ => Some(StaffPrincipal(sam, Set("m.x"))))
    val token    =
      sessions.mintFor(profile("staff").copy(tenant = Some("acme")), SessionScope.NoAccess)
    creds.sessionOf(token) shouldBe None
  }

  it should "leave any other session whose account is unchanged as it is" in {
    val sessions = new SessionTokenStore()
    val creds    = credentialScopes(sessions, None, _ => fail("not a staff session"))
    val token    = sessions.mintFor(profile("admin"), SessionScope.Superuser)
    creds.scopeOf(Some(token)) shouldBe SessionScope.Superuser
    creds.scopeOf(None) shouldBe SessionScope.NoAccess
    creds.scopeOf(Some("not-a-token")) shouldBe SessionScope.NoAccess
  }

  it should "build a staff session's scope from the row alone, whatever its JWT says" in {
    val sessions = new SessionTokenStore()
    val creds    = credentialScopes(sessions, None, _ => Some(StaffPrincipal(sam, Set("m.x"))))
    Seq(SessionScope.Superuser, SessionScope(superuser = true, manageableTenants = Set("acme")))
      .foreach { minted =>
        val token = sessions.mintFor(profile("staff"), minted)
        val scope = creds.scopeOf(Some(token))
        scope.superuser shouldBe false
        scope.manageableTenants shouldBe empty
        scope.platformPermissions shouldBe Set("m.x")
        creds.live(sessions.get(token).get).map(_.scope) shouldBe Some(scope)
      }
  }

  // GHSA-4wr4-7rgg-v3fj: a session is good only while the account rows it was opened with are
  // unchanged.

  /** The accounts of a test, by tenant and name, which it may change. */
  private final class Accounts(rows: ((Option[String], String), AccountRow)*):
    var all: Map[(Option[String], String), AccountRow] = rows.toMap
    var down: Boolean                                  = false
    val standing                                       = new AccountStanding(
      (t, n) =>
        if down then throw new java.sql.SQLException("control plane down") else all.get((t, n)),
      () => 0L
    )

  private val root = AccountRow("u-root", "admin", enabled = true, passwordHash = "h1")

  private def rootSession(sessions: SessionTokenStore, accounts: Accounts): String =
    val superuser = profile("admin").copy(username = "root")
    val binding   = accounts.standing.bind("root", superuser, SessionScope.Superuser, None).get
    sessions.mintWithScope(superuser, SessionScope.Superuser, binding)

  "a session whose account changed" should "resolve to nothing, everywhere" in {
    val sessions = new SessionTokenStore()
    val accounts = new Accounts((None, "root") -> root)
    val creds    = credentialScopes(sessions, None, _ => None, accounts.standing)
    val token    = rootSession(sessions, accounts)
    creds.sessionOf(token).map(_.scope) shouldBe Some(SessionScope.Superuser)
    creds.platformCallerOf(Some(token)).map(_.superuser) shouldBe Some(true)

    accounts.all = Map((None, "root") -> root.copy(enabled = false))
    accounts.standing.invalidateAll()
    creds.sessionOf(token) shouldBe None
    creds.mcpSessionOf(token) shouldBe None
    creds.scopeOf(Some(token)) shouldBe SessionScope.NoAccess
    creds.mcpScopeOf(Some(token)) shouldBe SessionScope.NoAccess
    creds.platformCallerOf(Some(token)) shouldBe None
    creds.live(sessions.get(token).get) shouldBe None
  }

  it should "read as a revoked one, never as a token of somebody else's" in {
    val sessions = new SessionTokenStore()
    val accounts = new Accounts((None, "root") -> root)
    val creds    = credentialScopes(sessions, None, _ => None, accounts.standing)
    val token    = rootSession(sessions, accounts)
    creds.lookupResult(token) shouldBe a[SessionTokenStore.LookupResult.Ok]

    accounts.all = Map.empty
    accounts.standing.invalidateAll()
    creds.lookupResult(token) shouldBe SessionTokenStore.LookupResult.Revoked
    creds.lookupResult("not-a-token") shouldBe SessionTokenStore.LookupResult.Invalid
    creds.lookupResult("") shouldBe SessionTokenStore.LookupResult.NoSession
  }

  it should "include a staff session, whose password was reset" in {
    val sessions = new SessionTokenStore()
    val row      = AccountRow("u-sam", "staff", enabled = true, passwordHash = "h1")
    val accounts = new Accounts((None, "sam") -> row)
    val creds    = credentialScopes(
      sessions,
      None,
      _ => Some(StaffPrincipal(sam, Set("m.x"))),
      accounts.standing
    )
    val staff   = profile("staff")
    val binding = accounts.standing.bind("sam", staff, SessionScope.NoAccess, None).get
    val token   = sessions.mintWithScope(staff, SessionScope.NoAccess, binding)
    creds.scopeOf(Some(token)).platformPermissions shouldBe Set("m.x")

    accounts.all = Map((None, "sam") -> row.copy(passwordHash = "h2"))
    accounts.standing.invalidateAll()
    creds.sessionOf(token) shouldBe None
    creds.platformCallerOf(Some(token)) shouldBe None
  }

  "a session that cannot be checked" should "be neither admitted nor ended" in {
    val sessions = new SessionTokenStore()
    val accounts = new Accounts((None, "root") -> root)
    val creds    = credentialScopes(sessions, None, _ => None, accounts.standing)
    val token    = rootSession(sessions, accounts)
    accounts.down = true
    a[java.sql.SQLException] should be thrownBy creds.sessionOf(token)
    a[java.sql.SQLException] should be thrownBy creds.scopeOf(Some(token))
    a[java.sql.SQLException] should be thrownBy creds.lookupResult(token)
    a[java.sql.SQLException] should be thrownBy creds.platformCallerOf(Some(token))
  }

  "CredentialScopes.platformCallerOf" should "hold every permission for a superuser session" in {
    val sessions = new SessionTokenStore()
    val creds    = credentialScopes(sessions, None, _ => fail("not a staff session"))
    val token    = sessions.mintFor(profile("admin"), SessionScope.Superuser)
    val caller   = creds.platformCallerOf(Some(token)).getOrElse(fail("no platform caller"))
    caller shouldBe PlatformCaller(None, "sam", superuser = true, Set.empty)
    caller.has("any.permission") shouldBe true
    caller.auditDetail("m.x") shouldBe Map("permission" -> "m.x", "actorKind" -> "superuser")
  }

  it should "give a staff session its row's live permissions and id" in {
    val sessions = new SessionTokenStore()
    var perms    = Set("m.read")
    val creds    = credentialScopes(
      sessions,
      None,
      n => if n == "sam" then Some(StaffPrincipal(sam, perms)) else None
    )
    val token = sessions.mintFor(profile("staff"), SessionScope.NoAccess)
    creds.platformCallerOf(Some(token)) shouldBe Some(
      PlatformCaller(Some("u-sam"), "sam", superuser = false, Set("m.read"))
    )
    perms = Set("m.write")
    val caller = creds.platformCallerOf(Some(token)).get
    caller.has("m.write") shouldBe true
    caller.has("m.read") shouldBe false
    caller.auditDetail("m.write") shouldBe Map("permission" -> "m.write", "actorKind" -> "staff")
  }

  it should "look a staff session's row up once" in {
    val sessions = new SessionTokenStore()
    var lookups  = 0
    val creds    = credentialScopes(
      sessions,
      None,
      n =>
        lookups += 1
        if n == "sam" then Some(StaffPrincipal(sam, Set("m.read"))) else None
    )
    val token = sessions.mintFor(profile("staff"), SessionScope.NoAccess)
    creds.platformCallerOf(Some(token)) shouldBe Some(
      PlatformCaller(Some("u-sam"), "sam", superuser = false, Set("m.read"))
    )
    lookups shouldBe 1
  }

  it should "be None for a staff session whose row stopped qualifying" in {
    val sessions = new SessionTokenStore()
    val creds    = credentialScopes(sessions, None, _ => None)
    val token    = sessions.mintFor(profile("staff"), SessionScope.NoAccess)
    creds.platformCallerOf(Some(token)) shouldBe None
  }

  it should "be None for a tenant admin, a tenant user, no credential and garbage" in {
    val sessions = new SessionTokenStore()
    val creds    = credentialScopes(sessions, None, _ => fail("not a staff session"))
    val admin    = sessions.mintFor(
      profile("admin").copy(tenant = Some("acme")),
      SessionScope(superuser = false, manageableTenants = Set("acme"))
    )
    val user = sessions.mintFor(
      profile("user").copy(tenant = Some("acme")),
      SessionScope(superuser = false, manageableTenants = Set.empty)
    )
    creds.platformCallerOf(Some(admin)) shouldBe None
    creds.platformCallerOf(Some(user)) shouldBe None
    creds.platformCallerOf(None) shouldBe None
    creds.platformCallerOf(Some("not-a-token")) shouldBe None
  }

  it should "be None for a superuser's dropAdmin PAT, and every permission for its plain PAT" in {
    TestPostgres.dropStrayTestDatabases("qodcsc")
    TestPostgres.ensureReachable()
    val dbName = s"qodcsc_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val pats  = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try
        users.upsertUser(None, "root", "pw", "admin")
        val uid            = users.userIdOf(None, "root").get
        val (_, plain)     = pats.mint(uid, "plain", TokenRestriction.Unrestricted, None, 0)
        val (_, dropAdmin) =
          pats.mint(uid, "agent", TokenRestriction.Unrestricted.copy(dropAdmin = true), None, 0)
        val auth = new PatAuthenticator(
          pats,
          id => users.userById(id),
          u => List(UserGrant(u.tenant, u.kind)),
          tenantDisabled = _ => false
        )
        val creds = credentialScopes(new SessionTokenStore(), Some(auth), _ => None)
        creds.sessionOf(dropAdmin).map(_.scope.superuser) shouldBe Some(false)
        creds.platformCallerOf(Some(dropAdmin)) shouldBe None
        creds.platformCallerOf(Some(plain)) shouldBe Some(
          PlatformCaller(None, "root", superuser = true, Set.empty)
        )
        // GHSA-vg6c-5r7v-wqr8: a token restricted on tools is no superuser on the API, modules
        // and console pages included, and stays one in MCP's view, which checks the axis per tool.
        val (_, tools) = pats.mint(
          uid,
          "tools",
          TokenRestriction.Unrestricted.copy(tools = Some(Set("run_sql"))),
          None,
          0
        )
        creds.sessionOf(tools).map(s => (s.profile.role, s.scope.superuser)) shouldBe
          Some(("user", false))
        creds.scopeOf(Some(tools)).superuser shouldBe false
        creds.platformCallerOf(Some(tools)) shouldBe None
        creds.mcpSessionOf(tools).map(s => (s.profile.role, s.scope.superuser)) shouldBe
          Some(("admin", true))
        creds.mcpScopeOf(Some(tools)).superuser shouldBe true
        // A data axis drops the standing in both views.
        val (_, dbs) = pats.mint(
          uid,
          "dbs",
          TokenRestriction.Unrestricted.copy(databases = Some(Set("acme_db"))),
          None,
          0
        )
        creds.sessionOf(dbs).map(_.scope.superuser) shouldBe Some(false)
        creds.mcpSessionOf(dbs).map(_.scope.superuser) shouldBe Some(false)
        creds.platformCallerOf(Some(dbs)) shouldBe None
      finally
        pats.close()
        users.close()
    finally Try(TestPostgres.dropDatabase(dbName))
  }
