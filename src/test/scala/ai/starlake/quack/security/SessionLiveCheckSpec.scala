package ai.starlake.quack.security

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.state.{AccountRow, InMemoryControlPlaneStore}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.http.HttpResponse

/** A console session ends when its account is locked, demoted, promoted, deleted, created again or
  * given another password (GHSA-4wr4-7rgg-v3fj), over the real HTTP server. Before the fix a token
  * kept the rights it was minted with for its whole life (8 hours), and renewed itself.
  */
class SessionLiveCheckSpec extends AnyFlatSpec with Matchers with SecurityHttpHelpers:
  import SecurityFixtures.*

  private type Answer = HttpResponse[String]

  private final case class World(h: ManagerServerHarness.Harness, fix: Fixture):
    val root: String = h.superuserSession()

    def send(path: String, body: String, as: String): Answer =
      post(h.httpClient, s"${h.baseUrl}/api/$path", body, apiKey = Some(as))
    def users(as: String): Answer =
      get(h.httpClient, s"${h.baseUrl}/api/user/list?tenant=$TenantId", apiKey = Some(as))
    def whoami(as: String): Answer =
      get(h.httpClient, s"${h.baseUrl}/api/auth/whoami", apiKey = Some(as))
    def renew(as: String): Answer =
      postWithCookie(h.httpClient, s"${h.baseUrl}/api/auth/refresh", "{}", as)
    def update(id: String, fields: String, as: String = root): Answer =
      send("user/update", s"""{"id":"$id",$fields}""", as)

    /** The password of a row, as `qod admin reset-password` writes it: no request of this server,
      * no policy generation moved.
      */
    def writeHash(tenant: Option[String], name: String, password: String, kind: String): Unit =
      fix.store.upsertUserWithHash(tenant, name, bcryptHash(password), kind)
      ()

    /** `session` is refused everywhere, as one signed out is. */
    def ended(session: String): Unit =
      val answers = List(
        "list"   -> users(session),
        "whoami" -> whoami(session),
        "renew"  -> renew(session),
        "token"  -> send("auth/pat/create", """{"name":"kept"}""", session),
        "create" -> send(
          "user/create",
          s"""{"tenant":"$TenantId","username":"backdoor","password":"Backdoor-pw-1","kind":"admin"}""",
          session
        )
      )
      answers.foreach((what, r) => withClue(s"$what: ${r.body()}")(r.statusCode() shouldBe 401))
      fix.store.findUser(Some(TenantId), "backdoor") shouldBe None

  private def withWorld(
      store: InMemoryControlPlaneStore = new InMemoryControlPlaneStore()
  )(test: World => Unit): Unit =
    val fix = freshStore(store)
    val h   = ManagerServerHarness.boot(fix.store)
    try test(World(h, fix))
    finally h.shutdown()

  private def alice(w: World): String = w.h.mintToken(AliceUsername, AlicePassword, Some(TenantId))

  private def endsAliceAfter(change: World => Answer): Unit = withWorld() { w =>
    val session = alice(w)
    w.users(session).statusCode() shouldBe 200
    w.renew(session).statusCode() shouldBe 200
    val done = change(w)
    withClue(done.body())(done.statusCode() shouldBe 200)
    w.ended(session)
    w.users(w.root).statusCode() shouldBe 200
  }

  "a tenant admin's session" should "end when the admin is locked" in
    endsAliceAfter(w => w.update(w.fix.aliceUserId, """"enabled":false"""))

  it should "end when the admin is demoted" in
    endsAliceAfter(w => w.update(w.fix.aliceUserId, """"kind":"user""""))

  it should "end when the admin is deleted" in
    endsAliceAfter(w => w.send("user/delete", s"""{"id":"${w.fix.aliceUserId}"}""", w.root))

  it should "stay ended when an admin of the same name is created again" in withWorld() { w =>
    val session = alice(w)
    w.send("user/delete", s"""{"id":"${w.fix.aliceUserId}"}""", w.root).statusCode() shouldBe 200
    // The same password and hash, so that only the row's id tells the two apart.
    val hash = bcryptHash(AlicePassword)
    w.fix.store.upsertUserWithHash(Some(TenantId), AliceUsername, hash, "admin")
    w.ended(session)
    w.users(alice(w)).statusCode() shouldBe 200
  }

  it should "end when the password changes, and a sign-in with the new one works at once" in
    withWorld() { w =>
      val session = alice(w)
      w.users(session).statusCode() shouldBe 200
      w.writeHash(Some(TenantId), AliceUsername, "Changed-pw-1", "admin")
      // Written past the server: the sign-in reads the row, whatever is still in memory.
      val fresh = w.h.mintToken(AliceUsername, "Changed-pw-1", Some(TenantId))
      w.users(fresh).statusCode() shouldBe 200
      w.ended(session)
      w.users(fresh).statusCode() shouldBe 200
    }

  it should "come back when the admin is unlocked before it expires" in withWorld() { w =>
    val session = alice(w)
    w.update(w.fix.aliceUserId, """"enabled":false""").statusCode() shouldBe 200
    w.ended(session)
    w.update(w.fix.aliceUserId, """"enabled":true""").statusCode() shouldBe 200
    w.users(session).statusCode() shouldBe 200
  }

  it should "survive what changes neither the account nor its password" in withWorld() { w =>
    val session = alice(w)
    val changes = List(
      w.update(w.fix.aliceUserId, """"email":"alice@acme.example""""),
      w.update(w.fix.aliceUserId, """"kind":"admin""""),
      w.send("role/create", s"""{"tenant":"$TenantId","name":"analyst"}""", w.root),
      w.update(w.fix.bobUserId, """"enabled":false""")
    )
    changes.foreach(r => withClue(r.body())(r.statusCode() shouldBe 200))
    w.users(session).statusCode() shouldBe 200
    w.renew(session).statusCode() shouldBe 200
  }

  "a regular user's session" should "end when the user is locked or promoted" in
    Seq(""""enabled":false""", """"kind":"admin"""").foreach { change =>
      withWorld() { w =>
        val session = w.h.mintToken(BobUsername, BobPassword, Some(TenantId))
        w.whoami(session).statusCode() shouldBe 200
        w.update(w.fix.bobUserId, change).statusCode() shouldBe 200
        w.ended(session)
      }
    }

  "a superuser's session" should "neither create an admin nor unlock itself once locked" in
    withWorld() { w =>
      w.writeHash(None, "root2", "Root2-pw-12", "admin")
      val root2 = w.h.mintToken("root2", "Root2-pw-12")
      w.update(w.fix.rootUserId, """"enabled":false""", as = root2).statusCode() shouldBe 200

      val body = """{"username":"root3","password":"Root3-pw-12","kind":"admin"}"""
      w.send("user/create", body, w.root).statusCode() shouldBe 401
      w.send("tenant/create", """{"id":"evil"}""", w.root).statusCode() shouldBe 401
      w.update(w.fix.rootUserId, """"enabled":true""").statusCode() shouldBe 401
      w.ended(w.root)
      w.fix.store.findUser(None, "root3") shouldBe None
      w.fix.store.findUser(None, RootUsername).map(_.enabled) shouldBe Some(false)
    }

  "a staff session" should "end when the password is reset" in withWorld() { w =>
    val session = w.h.staffSession("sam", Set.empty)
    w.whoami(session).statusCode() shouldBe 200
    w.writeHash(None, "sam", "Sam-pw-123", "staff")
    w.h.standing.invalidateAll()
    w.ended(session)
  }

  "an SSO admin of two tenants" should "lose the session when demoted in one of them" in
    withWorld() { w =>
      addGlobexTenant(w.fix.store)
      w.writeHash(Some(TenantId), "ida", "x", "admin")
      w.writeHash(Some(GlobexTenantId), "ida", "x", "admin")
      w.h.supervisor.restore()
      val session = w.h.openSession(
        AuthenticatedProfile("ida", "admin", Set.empty, Map.empty, "oidc", None),
        SessionScope(superuser = false, manageableTenants = Set(TenantId, GlobexTenantId))
      )
      w.users(session).statusCode() shouldBe 200
      val inGlobex = w.fix.store.findUser(Some(GlobexTenantId), "ida").get.id
      w.update(inGlobex, """"kind":"user"""").statusCode() shouldBe 200
      w.ended(session)
    }

  "a session" should "be refused when its token's digest is not its account's" in
    withWorld() { w =>
      val other = w.h.tokens.mintWithScope(
        AuthenticatedProfile(RootUsername, "admin", Set.empty, Map.empty, "database", None),
        SessionScope.Superuser,
        SessionTokenStore.SessionBinding(RootUsername, "")
      )
      w.ended(other)
    }

  "a logout" should "still end a session" in withWorld() { w =>
    val session = alice(w)
    w.send("auth/logout", "{}", session)
    w.ended(session)
  }

  it should "end a session whose account is locked, for good" in withWorld() { w =>
    val session = alice(w)
    w.update(w.fix.aliceUserId, """"enabled":false""").statusCode() shouldBe 200
    val out = w.send("auth/logout", "{}", session)
    withClue(out.body())(out.statusCode() shouldBe 200)
    out.headers().firstValue("Set-Cookie").orElse("") should startWith("qod_session=;")
    w.update(w.fix.aliceUserId, """"enabled":true""").statusCode() shouldBe 200
    w.ended(session)
  }

  it should "admit nothing but this manager's own tokens" in withWorld() { w =>
    w.send("auth/logout", "{}", "not-a-token").statusCode() shouldBe 401
    // The path alone is let through: nothing under it, and no other route.
    val session = alice(w)
    w.update(w.fix.aliceUserId, """"enabled":false""").statusCode() shouldBe 200
    w.send("auth/logout/x", "{}", session).statusCode() shouldBe 401
    w.send("auth/logout/../../user/list", "{}", session).statusCode() should not be 200
  }

  "a control plane that cannot be read" should "answer 503, not end the session" in {
    var down  = false
    val store = new InMemoryControlPlaneStore():
      override def accountRow(tenant: Option[String], username: String): Option[AccountRow] =
        if down then throw new java.sql.SQLException("jdbc:postgresql://secret-host down")
        else super.accountRow(tenant, username)
    withWorld(store) { w =>
      val session = alice(w)
      val alice2  = alice(w)
      w.users(session).statusCode() shouldBe 200
      down = true
      w.h.standing.invalidateAll()
      List(w.users(session), w.whoami(session), w.renew(session)).foreach { r =>
        withClue(r.body()) {
          r.statusCode() shouldBe 503
          errorCode(r.body()) shouldBe Some("auth_unavailable")
          r.body() should not include "secret-host"
        }
      }
      // Signing out needs no account: the token alone is denylisted.
      w.send("auth/logout", "{}", alice2).statusCode() shouldBe 200
      down = false
      w.users(session).statusCode() shouldBe 200
      w.ended(alice2)
    }
  }
