package ai.starlake.quack.ondemand.state

import ai.starlake.quack.mcp.oauth.{IssuedTokens, OAuthTokens}
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.OAuthGrantStore.{
  Approved,
  CodeRedemption,
  Grant,
  NewGrant,
  Redeemed
}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import scala.concurrent.duration.*
import scala.concurrent.{Await, ExecutionContext, Future}
import scala.util.Try

/** `OAuthGrantStore` (issue #496) against a fresh database: codes, refresh rotation, access tokens,
  * caps, idle lapse, reuse, revocation, the opt-out and the sweep. Time is moved by backdating
  * rows, as every rule reads the database's clock.
  */
class OAuthGrantStoreSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodoauth")

  private final case class Fx(oauth: OAuthGrantStore, url: String, alice: String, bob: String)

  // RFC 7636 Appendix B.
  private val Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  private val Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  private val Client    = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  private val Redirect  = "https://claude.ai/api/mcp/auth_callback"
  private val Resource  = "https://qod.example.com/mcp/t/acme"

  private def withStore(test: Fx => Unit): Unit = withStoreCapped(PatStore.NoCeiling)(test)

  private def withStoreCapped(maxTtlSec: Long)(test: Fx => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodoauth_test_${java.util.UUID.randomUUID().toString.take(8)}"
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
      val oauth = new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, maxTtlSec)
      try test(Fx(oauth, url, userId(url, "alice"), userId(url, "bob")))
      finally oauth.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def exec(url: String, sql: String): Int =
    val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      val st = c.createStatement()
      try st.executeUpdate(sql)
      finally st.close()
    finally c.close()

  private def one(url: String, sql: String): String =
    val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      val rs = c.createStatement().executeQuery(sql)
      rs.next()
      rs.getString(1)
    finally c.close()

  /** How many sessions of the test database wait on a lock now. */
  private def lockWaits(url: String): Int =
    one(
      url,
      "SELECT count(*) FROM pg_stat_activity " +
        "WHERE datname = current_database() AND wait_event_type = 'Lock'"
    ).toInt

  private def userId(url: String, name: String): String =
    one(url, s"SELECT id FROM qodstate_user WHERE username = '$name'")

  private def grantFor(
      fx: Fx,
      userId: Option[String] = None,
      tenant: String = "acme",
      resource: String = Resource,
      ceiling: String = "RO"
  ): Grant =
    fx.oauth.createGrant(
      NewGrant(
        userId.getOrElse(fx.alice),
        tenant,
        Client,
        "claude.ai",
        Some("Claude"),
        Redirect,
        resource,
        ceiling
      )
    )

  private def codeFor(fx: Fx, g: Grant): String = fx.oauth.issueCode(g.id, Challenge)

  private def redeem(
      fx: Fx,
      code: String,
      verifier: String = Verifier,
      redirect: Option[String] = Some(Redirect),
      client: String = Client,
      resource: Option[String] = Some(Resource)
  ): Redeemed =
    fx.oauth.redeemCode(CodeRedemption(code, verifier, redirect, client, resource))

  private def issued(r: Redeemed): IssuedTokens = r match
    case Redeemed.Issued(t, _) => t
    case other                 => fail(s"expected tokens, got $other")

  /** Whether refresh token `token` has been spent. */
  private def spent(fx: Fx, token: String): Boolean =
    one(
      fx.url,
      "SELECT used_at IS NOT NULL FROM qodstate_oauth_token " +
        s"WHERE token_hash = '${OAuthTokens.hash(token)}'"
    ) == "t"

  private def tokenRows(fx: Fx, values: String*): Int =
    one(
      fx.url,
      "SELECT count(*) FROM qodstate_oauth_token WHERE token_hash IN (" +
        values.map(v => s"'${OAuthTokens.hash(v)}'").mkString(", ") + ")"
    ).toInt

  "a code" should "redeem once into an access and a refresh token, stored only as hashes" in
    withStore { fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      t.access should startWith(OAuthTokens.AccessPrefix)
      t.refresh should startWith(OAuthTokens.RefreshPrefix)
      t.expiresInSec shouldBe 3600L
      tokenRows(fx, t.access, t.refresh) shouldBe 2
      one(
        fx.url,
        s"SELECT count(*) FROM qodstate_oauth_token WHERE token_hash IN ('${t.access}', '${t.refresh}')"
      ) shouldBe "0"
      fx.oauth.grant(g.id).flatMap(_.lastUsedAt) should not be empty
    }

  it should "refuse a wrong verifier, redirect URI, client or resource, and take none" in
    withStore { fx =>
      val g = grantFor(fx)
      redeem(fx, codeFor(fx, g), verifier = "x" * 43) shouldBe Redeemed.Refused
      redeem(fx, codeFor(fx, g), redirect = Some(Redirect + "x")) shouldBe Redeemed.Refused
      redeem(fx, codeFor(fx, g), client = Client + "x") shouldBe Redeemed.Refused
      redeem(fx, codeFor(fx, g), resource = Some(Resource + "x")) shouldBe Redeemed.Refused
      fx.oauth.grant(g.id).map(_.live) shouldBe Some(true)
      one(fx.url, s"SELECT count(*) FROM qodstate_oauth_token WHERE grant_id = '${g.id}'") shouldBe
        "0"
      issued(redeem(fx, codeFor(fx, g), resource = None))
    }

  it should "redeem with no redirect URI, as OAuth 2.1 sends none (10.2)" in withStore { fx =>
    val g = grantFor(fx)
    issued(redeem(fx, codeFor(fx, g), redirect = None))
    fx.oauth.grant(g.id).flatMap(_.lastUsedAt) should not be empty
  }

  it should "revoke the grant it started when presented again, even after a refusal" in
    withStore { fx =>
      val g    = grantFor(fx)
      val code = codeFor(fx, g)
      issued(redeem(fx, code))
      redeem(fx, code) match
        case Redeemed.Reused(r) => r.id shouldBe g.id
        case other              => fail(s"expected a reuse, got $other")
      val after = fx.oauth.grant(g.id).get
      after.revokedReason shouldBe Some("reuse")
      after.live shouldBe false

      val g2    = grantFor(fx)
      val code2 = codeFor(fx, g2)
      redeem(fx, code2, verifier = "y" * 43) shouldBe Redeemed.Refused
      redeem(fx, code2) shouldBe a[Redeemed.Reused]
      fx.oauth.grant(g2.id).map(_.live) shouldBe Some(false)
    }

  it should "refuse an expired code without revoking its grant" in withStore { fx =>
    val g    = grantFor(fx)
    val code = codeFor(fx, g)
    exec(fx.url, "UPDATE qodstate_oauth_code SET expires_at = NOW() - INTERVAL '1 second'")
    redeem(fx, code) shouldBe Redeemed.Refused
    fx.oauth.grant(g.id).map(_.live) shouldBe Some(true)
  }

  it should "refuse a code whose owner is disabled or whose tenant is disabled or opted out" in
    withStore { fx =>
      val g = grantFor(fx)
      exec(fx.url, s"UPDATE qodstate_user SET enabled = false WHERE id = '${fx.alice}'")
      redeem(fx, codeFor(fx, g)) shouldBe Redeemed.Refused
      exec(fx.url, s"UPDATE qodstate_user SET enabled = true WHERE id = '${fx.alice}'")
      exec(fx.url, "UPDATE qodstate_tenant SET disabled = true WHERE id = 'acme'")
      redeem(fx, codeFor(fx, g)) shouldBe Redeemed.Refused
      exec(fx.url, "UPDATE qodstate_tenant SET disabled = false WHERE id = 'acme'")
      exec(fx.url, "UPDATE qodstate_tenant SET mcp_oauth_disabled = true WHERE id = 'acme'")
      redeem(fx, codeFor(fx, g)) shouldBe Redeemed.Refused
    }

  it should "refuse a value that is no code" in withStore { fx =>
    redeem(fx, "qod_ort_nope") shouldBe Redeemed.Refused
    redeem(fx, OAuthTokens.mint(OAuthTokens.CodePrefix)) shouldBe Redeemed.Refused
  }

  it should "name neither its code nor its verifier when a redemption is printed" in {
    val code = OAuthTokens.mint(OAuthTokens.CodePrefix)
    CodeRedemption(code, Verifier, Some(Redirect), Client, Some(Resource)).toString should
      (not include code and not include Verifier)
  }

  "a grant" should "keep a client name, take no other access level and start live" in
    withStore { fx =>
      val g = grantFor(fx, ceiling = "RW")
      g.id should fullyMatch regex "oag-[0-9a-f]{32}"
      g.username shouldBe "alice"
      g.clientName shouldBe Some("Claude")
      g.verbCeiling shouldBe "RW"
      g.capAt shouldBe None
      g.live shouldBe true
      an[IllegalArgumentException] should be thrownBy grantFor(fx, ceiling = "DDL")
    }

  "a refresh token" should "rotate into a new pair, the old access token living out its hour" in
    withStore { fx =>
      val g      = grantFor(fx)
      val first  = issued(redeem(fx, codeFor(fx, g)))
      val second = issued(fx.oauth.refresh(first.refresh, Client, Some(Resource)))
      second.refresh should not be first.refresh
      second.access should not be first.access
      fx.oauth.admitAccess(second.access, Resource).map(_.grant.id) shouldBe Some(g.id)
      fx.oauth.admitAccess(first.access, Resource).map(_.grant.id) shouldBe Some(g.id)
    }

  it should "revoke its grant when presented again" in withStore { fx =>
    val g      = grantFor(fx)
    val first  = issued(redeem(fx, codeFor(fx, g)))
    val second = issued(fx.oauth.refresh(first.refresh, Client, None))
    fx.oauth.refresh(first.refresh, Client, None) match
      case Redeemed.Reused(r) => r.id shouldBe g.id
      case other              => fail(s"expected a reuse, got $other")
    fx.oauth.grant(g.id).flatMap(_.revokedReason) shouldBe Some("reuse")
    fx.oauth.admitAccess(second.access, Resource) shouldBe None
    fx.oauth.refresh(second.refresh, Client, None) shouldBe Redeemed.Refused
  }

  it should "revoke its grant when another client presents it used" in withStore { fx =>
    val g     = grantFor(fx)
    val first = issued(redeem(fx, codeFor(fx, g)))
    issued(fx.oauth.refresh(first.refresh, Client, None))
    fx.oauth.refresh(first.refresh, "https://other.example/meta", None) match
      case Redeemed.Reused(r) => r.id shouldBe g.id
      case other              => fail(s"expected a reuse, got $other")
    fx.oauth.grant(g.id).flatMap(_.revokedReason) shouldBe Some("reuse")
  }

  it should "be refused once expired as often as it is presented, its grant never revoked" in
    withStore { fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      exec(
        fx.url,
        "UPDATE qodstate_oauth_token SET expires_at = NOW() - INTERVAL '1 second' " +
          s"WHERE token_hash = '${OAuthTokens.hash(t.refresh)}'"
      )
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
      spent(fx, t.refresh) shouldBe false
      val after = fx.oauth.grant(g.id).get
      after.live shouldBe true
      after.revokedReason shouldBe None
    }

  it should "be refused, and not spent, for another client or another resource" in withStore { fx =>
    val t = issued(redeem(fx, codeFor(fx, grantFor(fx))))
    fx.oauth.refresh(t.refresh, "https://other.example/meta", None) shouldBe Redeemed.Refused
    fx.oauth.refresh(t.refresh, Client, Some(Resource + "x")) shouldBe Redeemed.Refused
    issued(fx.oauth.refresh(t.refresh, Client, Some(Resource)))
  }

  it should "lapse with a grant unused for 30 days, refused again until the sweep says idle" in
    withStore { fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '40 days', " +
          s"last_used_at = NOW() - INTERVAL '31 days' WHERE id = '${g.id}'"
      )
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
      fx.oauth.admitAccess(t.access, Resource) shouldBe None
      spent(fx, t.refresh) shouldBe false
      val lapsed = fx.oauth.grant(g.id).get
      lapsed.live shouldBe false
      lapsed.revokedReason shouldBe None
      fx.oauth.sweep().revoked.map(r => r.id -> r.revokedReason) shouldBe
        List(g.id -> Some("idle"))
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
      fx.oauth.grant(g.id).flatMap(_.revokedReason) shouldBe Some("idle")
    }

  it should "stop at its grant's cap, refused again until the sweep says cap" in withStore { fx =>
    val g = grantFor(fx)
    val t = issued(redeem(fx, codeFor(fx, g)))
    exec(fx.url, s"UPDATE qodstate_user SET pat_max_ttl_sec = 7200 WHERE id = '${fx.alice}'")
    exec(
      fx.url,
      s"UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '3 hours' WHERE id = '${g.id}'"
    )
    fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
    fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
    spent(fx, t.refresh) shouldBe false
    val after = fx.oauth.grant(g.id).get
    after.capAt.exists(_.isBefore(java.time.Instant.now())) shouldBe true
    after.live shouldBe false
    after.revokedReason shouldBe None
    fx.oauth.sweep().revoked.map(r => r.id -> r.revokedReason) shouldBe List(g.id -> Some("cap"))
    fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
    fx.oauth.grant(g.id).flatMap(_.revokedReason) shouldBe Some("cap")
  }

  it should "be refused while its owner or tenant is disabled, and issue once enabled again" in
    withStore { fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      exec(fx.url, s"UPDATE qodstate_user SET enabled = false WHERE id = '${fx.alice}'")
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
      exec(fx.url, s"UPDATE qodstate_user SET enabled = true WHERE id = '${fx.alice}'")
      val next = issued(fx.oauth.refresh(t.refresh, Client, None))
      exec(fx.url, "UPDATE qodstate_tenant SET disabled = true WHERE id = 'acme'")
      fx.oauth.refresh(next.refresh, Client, None) shouldBe Redeemed.Refused
      fx.oauth.refresh(next.refresh, Client, None) shouldBe Redeemed.Refused
      exec(fx.url, "UPDATE qodstate_tenant SET disabled = false WHERE id = 'acme'")
      issued(fx.oauth.refresh(next.refresh, Client, None))
      val after = fx.oauth.grant(g.id).get
      after.live shouldBe true
      after.revokedReason shouldBe None
    }

  it should "issue to one of two concurrent refreshes and read the other as a reuse" in withStore {
    fx =>
      val g      = grantFor(fx)
      val t      = issued(redeem(fx, codeFor(fx, g)))
      val holder = DriverManager.getConnection(fx.url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        holder.setAutoCommit(false)
        val ps = holder.prepareStatement(
          "SELECT 1 FROM qodstate_oauth_token WHERE token_hash = ? FOR UPDATE"
        )
        try
          ps.setString(1, OAuthTokens.hash(t.refresh))
          ps.executeQuery().close()
        finally ps.close()
        val both = List.fill(2)(
          Future(fx.oauth.refresh(t.refresh, Client, None))(using ExecutionContext.global)
        )
        val deadline = System.nanoTime() + 10.seconds.toNanos
        while lockWaits(fx.url) < 2 && System.nanoTime() < deadline do Thread.sleep(20)
        withClue("the two refreshes never both waited on the token row: ") {
          lockWaits(fx.url) shouldBe 2
        }
        holder.commit()
        val got = both.map(Await.result(_, 10.seconds))
        got.count(_.isInstanceOf[Redeemed.Issued]) shouldBe 1
        got.collect { case Redeemed.Reused(r) => r.id } shouldBe List(g.id)
      finally
        Try(holder.rollback())
        holder.close()
      fx.oauth.grant(g.id).flatMap(_.revokedReason) shouldBe Some("reuse")
  }

  it should "issue an access token that ends at the cap when the cap falls inside the hour" in
    withStore { fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      exec(fx.url, s"UPDATE qodstate_user SET pat_max_ttl_sec = 7200 WHERE id = '${fx.alice}'")
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '90 minutes' " +
          s"WHERE id = '${g.id}'"
      )
      val next = issued(fx.oauth.refresh(t.refresh, Client, None))
      next.expiresInSec should (be > 1700L and be <= 1800L)
    }

  it should "stop at the manager-wide ceiling when the owner has no maximum" in
    withStoreCapped(7200L) { fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      exec(
        fx.url,
        s"UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '3 hours' WHERE id = '${g.id}'"
      )
      fx.oauth.refresh(t.refresh, Client, None) shouldBe Redeemed.Refused
    }

  "an access token" should "be admitted only on its grant's resource, live and unexpired" in
    withStore { fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      val a = fx.oauth.admitAccess(t.access, Resource).get
      a.grant.id shouldBe g.id
      a.accessExpiresAt.isAfter(java.time.Instant.now()) shouldBe true
      fx.oauth.admitAccess(t.access, "https://qod.example.com/mcp/t/globex") shouldBe None
      fx.oauth.admitAccess(t.refresh, Resource) shouldBe None
      exec(fx.url, s"UPDATE qodstate_user SET enabled = false WHERE id = '${fx.alice}'")
      fx.oauth.admitAccess(t.access, Resource) shouldBe None
      exec(fx.url, s"UPDATE qodstate_user SET enabled = true WHERE id = '${fx.alice}'")
      exec(fx.url, "UPDATE qodstate_tenant SET disabled = true WHERE id = 'acme'")
      fx.oauth.admitAccess(t.access, Resource) shouldBe None
      exec(fx.url, "UPDATE qodstate_tenant SET disabled = false WHERE id = 'acme'")
      exec(fx.url, "UPDATE qodstate_tenant SET mcp_oauth_disabled = true WHERE id = 'acme'")
      fx.oauth.admitAccess(t.access, Resource) shouldBe None
      exec(fx.url, "UPDATE qodstate_tenant SET mcp_oauth_disabled = false WHERE id = 'acme'")
      exec(
        fx.url,
        "UPDATE qodstate_oauth_token SET expires_at = NOW() - INTERVAL '1 second' " +
          s"WHERE token_hash = '${OAuthTokens.hash(t.access)}'"
      )
      fx.oauth.admitAccess(t.access, Resource) shouldBe None
    }

  it should "stamp its grant used only when admitted, and peek stamp nothing" in withStore { fx =>
    val g = grantFor(fx)
    val t = issued(redeem(fx, codeFor(fx, g)))
    exec(fx.url, "UPDATE qodstate_oauth_grant SET last_used_at = NULL")
    fx.oauth.admitAccess(t.access, Resource + "x") shouldBe None
    fx.oauth.grant(g.id).flatMap(_.lastUsedAt) shouldBe None
    fx.oauth.peekAccess(t.access).map(_.grant.id) shouldBe Some(g.id)
    fx.oauth.grant(g.id).flatMap(_.lastUsedAt) shouldBe None
    fx.oauth.admitAccess(t.access, Resource).map(_.grant.id) shouldBe Some(g.id)
    fx.oauth.grant(g.id).flatMap(_.lastUsedAt) should not be empty
  }

  it should "not be admitted, nor stamp its grant, past a revocation it waited on" in withStore {
    fx =>
      val g = grantFor(fx)
      val t = issued(redeem(fx, codeFor(fx, g)))
      exec(fx.url, "UPDATE qodstate_oauth_grant SET last_used_at = NULL")
      val revoker = DriverManager.getConnection(fx.url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        revoker.setAutoCommit(false)
        val ps = revoker.prepareStatement(
          "UPDATE qodstate_oauth_grant SET revoked_at = NOW(), revoked_reason = 'admin' WHERE id = ?"
        )
        try
          ps.setString(1, g.id)
          ps.executeUpdate() shouldBe 1
        finally ps.close()
        val admitted =
          Future(fx.oauth.admitAccess(t.access, Resource))(using ExecutionContext.global)
        val deadline = System.nanoTime() + 10.seconds.toNanos
        while lockWaits(fx.url) == 0 && System.nanoTime() < deadline do Thread.sleep(20)
        withClue("admitAccess never waited on the revocation's row lock: ") {
          lockWaits(fx.url) should be > 0
        }
        revoker.commit()
        Await.result(admitted, 10.seconds) shouldBe None
      finally
        Try(revoker.rollback())
        revoker.close()
      fx.oauth.grant(g.id).flatMap(_.revokedReason) shouldBe Some("admin")
      fx.oauth.grant(g.id).flatMap(_.lastUsedAt) shouldBe None
  }

  "revoke" should "revoke a refresh token's grant for its own client only" in withStore { fx =>
    val g = grantFor(fx)
    val t = issued(redeem(fx, codeFor(fx, g)))
    fx.oauth.revoke(t.refresh, "https://other.example/meta") shouldBe
      OAuthGrantStore.Revoked.Unchanged
    fx.oauth.grant(g.id).map(_.live) shouldBe Some(true)
    fx.oauth.revoke(t.refresh, Client) match
      case OAuthGrantStore.Revoked.GrantRevoked(r) =>
        r.id shouldBe g.id
        r.revokedReason shouldBe Some("client")
      case other => fail(s"expected the grant revoked, got $other")
    fx.oauth.admitAccess(t.access, Resource) shouldBe None
    fx.oauth.revoke(t.refresh, Client) shouldBe OAuthGrantStore.Revoked.Unchanged
  }

  it should "leave another grant of the same client and user live" in withStore { fx =>
    val g     = grantFor(fx)
    val other = grantFor(fx)
    val t     = issued(redeem(fx, codeFor(fx, g)))
    val o     = issued(redeem(fx, codeFor(fx, other)))
    fx.oauth.revoke(t.refresh, Client) shouldBe a[OAuthGrantStore.Revoked.GrantRevoked]
    fx.oauth.grant(g.id).map(_.live) shouldBe Some(false)
    fx.oauth.grant(other.id).map(_.live) shouldBe Some(true)
    fx.oauth.admitAccess(o.access, Resource).map(_.grant.id) shouldBe Some(other.id)
    issued(fx.oauth.refresh(o.refresh, Client, None))
  }

  it should "revoke an access token alone" in withStore { fx =>
    val g = grantFor(fx)
    val t = issued(redeem(fx, codeFor(fx, g)))
    fx.oauth.revoke(t.access, "https://other.example/meta") shouldBe
      OAuthGrantStore.Revoked.Unchanged
    fx.oauth.admitAccess(t.access, Resource) should not be empty
    fx.oauth.revoke(t.access, Client) shouldBe OAuthGrantStore.Revoked.AccessRevoked(g.id)
    fx.oauth.admitAccess(t.access, Resource) shouldBe None
    issued(fx.oauth.refresh(t.refresh, Client, None))
  }

  it should "change nothing for a value that is no token of the client" in withStore { fx =>
    fx.oauth.revoke("qod_pat_x", Client) shouldBe OAuthGrantStore.Revoked.Unchanged
    fx.oauth.revoke(OAuthTokens.mint(OAuthTokens.RefreshPrefix), Client) shouldBe
      OAuthGrantStore.Revoked.Unchanged
  }

  "the opt-out" should "revoke every grant of its tenant and none of another" in withStore { fx =>
    val a1 = grantFor(fx)
    val a2 = grantFor(fx, ceiling = "RW")
    val b  = grantFor(
      fx,
      userId = Some(fx.bob),
      tenant = "globex",
      resource = "https://qod.example.com/mcp/t/globex"
    )
    val got = fx.oauth.setTenantOptOut("acme", disabled = true).get
    got.map(_.id) should contain theSameElementsAs List(a1.id, a2.id)
    got.flatMap(_.revokedReason).distinct shouldBe List("opt_out")
    fx.oauth.grant(b.id).map(_.live) shouldBe Some(true)
    one(fx.url, "SELECT mcp_oauth_disabled FROM qodstate_tenant WHERE id = 'acme'") shouldBe "t"
    val cp = new PostgresControlPlaneStore(fx.url, TestPostgres.pgUser, TestPostgres.pgPass)
    try cp.upsertTenant(Tenant(id = "acme", displayName = "Acme"))
    finally cp.close()
    one(fx.url, "SELECT mcp_oauth_disabled FROM qodstate_tenant WHERE id = 'acme'") shouldBe "t"
    fx.oauth.setTenantOptOut("acme", disabled = true) shouldBe Some(Nil)
    fx.oauth.setTenantOptOut("acme", disabled = false) shouldBe Some(Nil)
    one(fx.url, "SELECT mcp_oauth_disabled FROM qodstate_tenant WHERE id = 'acme'") shouldBe "f"
    fx.oauth.grant(a1.id).map(_.live) shouldBe Some(false)
    fx.oauth.grant(a2.id).map(_.live) shouldBe Some(false)
    fx.oauth.setTenantOptOut("nosuch", disabled = true) shouldBe None
  }

  "the sweep" should "delete spent rows and revoke grants past their cap or unused 30 days" in
    withStore { fx =>
      val live   = grantFor(fx)
      val capped = grantFor(fx)
      val idle   = grantFor(
        fx,
        userId = Some(fx.bob),
        tenant = "globex",
        resource = "https://qod.example.com/mcp/t/globex"
      )

      val spentCode   = codeFor(fx, live)
      val first       = issued(redeem(fx, spentCode))
      val second      = issued(fx.oauth.refresh(first.refresh, Client, None))
      val expiredCode = codeFor(fx, live)
      exec(
        fx.url,
        "UPDATE qodstate_oauth_code SET expires_at = NOW() - INTERVAL '1 second' " +
          s"WHERE code_hash = '${OAuthTokens.hash(expiredCode)}'"
      )
      exec(
        fx.url,
        "UPDATE qodstate_oauth_token SET expires_at = NOW() - INTERVAL '1 second' " +
          s"WHERE token_hash = '${OAuthTokens.hash(first.access)}'"
      )
      exec(
        fx.url,
        "UPDATE qodstate_oauth_token SET used_at = NOW() - INTERVAL '31 days' " +
          s"WHERE token_hash = '${OAuthTokens.hash(first.refresh)}'"
      )
      exec(fx.url, s"UPDATE qodstate_user SET pat_max_ttl_sec = 7200 WHERE id = '${fx.alice}'")
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '3 hours' " +
          s"WHERE id = '${capped.id}'"
      )
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '40 days', " +
          s"last_used_at = NOW() - INTERVAL '31 days' WHERE id = '${idle.id}'"
      )

      val swept = fx.oauth.sweep()
      swept.revoked.map(g => g.id -> g.revokedReason) should contain theSameElementsAs List(
        capped.id -> Some("cap"),
        idle.id   -> Some("idle")
      )
      swept.deletedRows shouldBe 3
      fx.oauth.grant(live.id).map(_.live) shouldBe Some(true)
      one(
        fx.url,
        "SELECT count(*) FROM qodstate_oauth_code WHERE code_hash IN " +
          s"('${OAuthTokens.hash(spentCode)}', '${OAuthTokens.hash(expiredCode)}')"
      ) shouldBe "1"
      tokenRows(fx, first.access, first.refresh) shouldBe 0
      tokenRows(fx, second.access, second.refresh) shouldBe 2
      fx.oauth.sweep().revoked shouldBe Nil
    }

  it should "delete an unused refresh token past its expiry, read cap first and idle from creation" in
    withStore { fx =>
      val kept      = grantFor(fx)
      val both      = grantFor(fx)
      val neverUsed = grantFor(
        fx,
        userId = Some(fx.bob),
        tenant = "globex",
        resource = "https://qod.example.com/mcp/t/globex"
      )
      val recent = grantFor(
        fx,
        userId = Some(fx.bob),
        tenant = "globex",
        resource = "https://qod.example.com/mcp/t/globex"
      )
      val t = issued(redeem(fx, codeFor(fx, kept)))
      exec(
        fx.url,
        "UPDATE qodstate_oauth_token SET expires_at = NOW() - INTERVAL '1 second' " +
          s"WHERE token_hash = '${OAuthTokens.hash(t.refresh)}'"
      )
      exec(fx.url, s"UPDATE qodstate_user SET pat_max_ttl_sec = 7200 WHERE id = '${fx.alice}'")
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '40 days', " +
          s"last_used_at = NOW() - INTERVAL '31 days' WHERE id = '${both.id}'"
      )
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '31 days', " +
          s"last_used_at = NULL WHERE id = '${neverUsed.id}'"
      )
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '29 days', " +
          s"last_used_at = NULL WHERE id = '${recent.id}'"
      )

      val swept = fx.oauth.sweep()
      swept.revoked.map(g => g.id -> g.revokedReason) should contain theSameElementsAs List(
        both.id      -> Some("cap"),
        neverUsed.id -> Some("idle")
      )
      swept.deletedRows shouldBe 1
      tokenRows(fx, t.refresh) shouldBe 0
      tokenRows(fx, t.access) shouldBe 1
      fx.oauth.grant(kept.id).map(_.live) shouldBe Some(true)
      fx.oauth.grant(recent.id).map(_.live) shouldBe Some(true)
    }

  it should "not revoke as idle a grant a use stamped while it waited on the grant's lock" in
    withStore { fx =>
      val g = grantFor(fx)
      exec(
        fx.url,
        "UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '40 days', " +
          s"last_used_at = NOW() - INTERVAL '31 days' WHERE id = '${g.id}'"
      )
      val user = DriverManager.getConnection(fx.url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        user.setAutoCommit(false)
        val ps =
          user.prepareStatement("UPDATE qodstate_oauth_grant SET last_used_at = NOW() WHERE id = ?")
        try
          ps.setString(1, g.id)
          ps.executeUpdate() shouldBe 1
        finally ps.close()
        val swept    = Future(fx.oauth.sweep())(using ExecutionContext.global)
        val deadline = System.nanoTime() + 10.seconds.toNanos
        while lockWaits(fx.url) == 0 && System.nanoTime() < deadline do Thread.sleep(20)
        withClue("the sweep never waited on the use's row lock: ") {
          lockWaits(fx.url) should be > 0
        }
        user.commit()
        Await.result(swept, 10.seconds).revoked shouldBe Nil
      finally
        Try(user.rollback())
        user.close()
      fx.oauth.grant(g.id).map(_.live) shouldBe Some(true)
    }

  private def newGrant(fx: Fx, userId: String, tenant: String = "acme", ceiling: String = "RO") =
    NewGrant(userId, tenant, Client, "claude.ai", Some("Claude"), Redirect, Resource, ceiling)

  private def grantCount(fx: Fx): Int =
    one(fx.url, "SELECT count(*) FROM qodstate_oauth_grant").toInt

  "approve" should "write a grant and a code that redeems into tokens" in
    withStore { fx =>
      fx.oauth.approve(newGrant(fx, fx.alice, ceiling = "RW"), Challenge) match
        case Approved.Issued(g, code) =>
          g.verbCeiling shouldBe "RW"
          g.tenant shouldBe "acme"
          code should startWith(OAuthTokens.CodePrefix)
          issued(
            fx.oauth.redeemCode(
              CodeRedemption(code, Verifier, Some(Redirect), Client, Some(Resource))
            )
          ).access should startWith("qod_oat_")
        case other => fail(s"expected a grant, got $other")
    }

  it should "refuse a disabled or opted-out tenant, writing nothing" in
    withStore { fx =>
      exec(fx.url, "UPDATE qodstate_tenant SET mcp_oauth_disabled = true WHERE id = 'acme'")
      fx.oauth.approve(newGrant(fx, fx.alice), Challenge) shouldBe Approved.TenantClosed
      exec(fx.url, "UPDATE qodstate_tenant SET mcp_oauth_disabled = false, disabled = true")
      fx.oauth.approve(newGrant(fx, fx.alice), Challenge) shouldBe Approved.TenantClosed
      grantCount(fx) shouldBe 0
    }

  it should "refuse a user of another tenant or a disabled one" in
    withStore { fx =>
      fx.oauth.approve(newGrant(fx, fx.bob), Challenge) shouldBe Approved.UserGone
      exec(fx.url, s"UPDATE qodstate_user SET enabled = false WHERE id = '${fx.alice}'")
      fx.oauth.approve(newGrant(fx, fx.alice), Challenge) shouldBe Approved.UserGone
      grantCount(fx) shouldBe 0
    }

  it should "wait for an opt-out in flight and then refuse, holding the tenant's row" in
    withStore { fx =>
      given ExecutionContext = ExecutionContext.global
      val c = DriverManager.getConnection(fx.url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        c.setAutoCommit(false)
        c.createStatement()
          .executeUpdate("UPDATE qodstate_tenant SET mcp_oauth_disabled = true WHERE id = 'acme'")
        val approving = Future(fx.oauth.approve(newGrant(fx, fx.alice), Challenge))
        val deadline  = System.nanoTime() + 10.seconds.toNanos
        while lockWaits(fx.url) == 0 && System.nanoTime() < deadline do Thread.sleep(20)
        lockWaits(fx.url) shouldBe 1
        approving.isCompleted shouldBe false
        c.commit()
        Await.result(approving, 10.seconds) shouldBe Approved.TenantClosed
      finally c.close()
      grantCount(fx) shouldBe 0
    }

  it should "write a grant that a later opt-out revokes" in
    withStore { fx =>
      val g = fx.oauth.approve(newGrant(fx, fx.alice), Challenge) match
        case Approved.Issued(g, _) => g
        case other                 => fail(s"expected a grant, got $other")
      fx.oauth.setTenantOptOut("acme", disabled = true).get.map(_.id) shouldBe List(g.id)
    }

  "issueCode" should "take the client, the redirect URI and the resource from its grant" in
    withStore { fx =>
      val other = "https://qod.example.com/mcp"
      val g     = grantFor(fx, resource = other)
      val code  = fx.oauth.issueCode(g.id, Challenge)
      one(
        fx.url,
        "SELECT client_id || ' ' || redirect_uri || ' ' || resource FROM qodstate_oauth_code " +
          s"WHERE code_hash = '${OAuthTokens.hash(code)}'"
      ) shouldBe s"$Client $Redirect $other"
      issued(
        fx.oauth.redeemCode(CodeRedemption(code, Verifier, Some(Redirect), Client, Some(other)))
      )
    }

  "createGrant" should "refuse a tenant that does not accept OAuth" in
    withStore { fx =>
      exec(fx.url, "UPDATE qodstate_tenant SET mcp_oauth_disabled = true WHERE id = 'acme'")
      an[IllegalStateException] should be thrownBy grantFor(fx)
    }

  "tenantAcceptsOAuth" should "follow the opt-out and know no unknown tenant" in
    withStore { fx =>
      fx.oauth.tenantAcceptsOAuth("acme") shouldBe true
      exec(fx.url, "UPDATE qodstate_tenant SET mcp_oauth_disabled = true WHERE id = 'acme'")
      fx.oauth.tenantAcceptsOAuth("acme") shouldBe false
      fx.oauth.tenantAcceptsOAuth("nobody") shouldBe false
    }

  "a reuse" should "be reported once: a later presentation is refused and revokes nothing again" in
    withStore { fx =>
      val g    = grantFor(fx)
      val code = codeFor(fx, g)
      issued(redeem(fx, code))
      redeem(fx, code) shouldBe a[Redeemed.Reused]
      redeem(fx, code) shouldBe Redeemed.Refused

      val g2    = grantFor(fx)
      val first = issued(redeem(fx, codeFor(fx, g2)))
      issued(fx.oauth.refresh(first.refresh, Client, None))
      fx.oauth.refresh(first.refresh, Client, None) shouldBe a[Redeemed.Reused]
      fx.oauth.refresh(first.refresh, Client, None) shouldBe Redeemed.Refused
      fx.oauth.grant(g2.id).flatMap(_.revokedReason) shouldBe Some("reuse")
    }

  it should "not be reported for a grant revoked before the reuse" in withStore { fx =>
    val g    = grantFor(fx)
    val code = codeFor(fx, g)
    issued(redeem(fx, code))
    fx.oauth.revokeGrant(g.id, owner = None, OAuthGrantStore.Reason.Admin).map(_.id) shouldBe
      Some(g.id)
    redeem(fx, code) shouldBe Redeemed.Refused
    fx.oauth.grant(g.id).flatMap(_.revokedReason) shouldBe Some("admin")
  }

  "grantsOf" should "list a user's grants, live or not, newest first, without another user's" in
    withStore { fx =>
      val older = grantFor(fx)
      exec(
        fx.url,
        s"UPDATE qodstate_oauth_grant SET created_at = NOW() - INTERVAL '1 hour' WHERE id = '${older.id}'"
      )
      val newer = grantFor(fx)
      val bobs  = grantFor(fx, userId = Some(fx.bob), tenant = "globex")
      fx.oauth.revokeGrant(newer.id, owner = None, OAuthGrantStore.Reason.Admin)
      fx.oauth.grantsOf(fx.alice).map(g => (g.id, g.live)) shouldBe
        List((newer.id, false), (older.id, true))
      fx.oauth.grantsOf(fx.bob).map(_.id) shouldBe List(bobs.id)
      fx.oauth.grantsOf("nobody") shouldBe Nil
    }

  it should "leave out a grant revoked more than 30 days ago" in withStore { fx =>
    val g = grantFor(fx)
    fx.oauth.revokeGrant(g.id, owner = None, OAuthGrantStore.Reason.Admin)
    exec(
      fx.url,
      s"UPDATE qodstate_oauth_grant SET revoked_at = NOW() - INTERVAL '31 days' WHERE id = '${g.id}'"
    )
    fx.oauth.grantsOf(fx.alice) shouldBe Nil
  }

  "revokeGrant" should "revoke a grant of its owner once, and answer None after" in withStore {
    fx =>
      val g = grantFor(fx)
      fx.oauth
        .revokeGrant(g.id, owner = Some(fx.alice), OAuthGrantStore.Reason.User)
        .map(r => (r.id, r.live, r.revokedReason)) shouldBe Some((g.id, false, Some("user")))
      fx.oauth.revokeGrant(g.id, owner = Some(fx.alice), OAuthGrantStore.Reason.User) shouldBe None
  }

  it should "refuse another user's grant, an unknown id and a malformed one, writing nothing" in
    withStore { fx =>
      val g = grantFor(fx)
      fx.oauth.revokeGrant(g.id, owner = Some(fx.bob), OAuthGrantStore.Reason.User) shouldBe None
      fx.oauth.grant(g.id).map(_.live) shouldBe Some(true)
      fx.oauth.revokeGrant("oag-" + "0" * 32, owner = None, OAuthGrantStore.Reason.Admin) shouldBe
        None
      fx.oauth.revokeGrant("qod_ort_x", owner = None, OAuthGrantStore.Reason.Admin) shouldBe None
    }

  it should "take only the user's or an admin's reason" in withStore { fx =>
    val g = grantFor(fx)
    an[IllegalArgumentException] should be thrownBy
      fx.oauth.revokeGrant(g.id, owner = None, OAuthGrantStore.Reason.Reuse)
  }

  "clientHosts" should "answer the host of every grant that exists, in one read" in withStore {
    fx =>
      val g = grantFor(fx)
      fx.oauth.clientHosts(Set(g.id, "oag-" + "f" * 32)) shouldBe Map(g.id -> "claude.ai")
      fx.oauth.clientHosts(Set.empty) shouldBe Map.empty
  }

  "grantsByIds" should "read many grants in one statement" in withStore { fx =>
    val (a, b) = (grantFor(fx), grantFor(fx))
    fx.oauth.grantsByIds(List(b.id, a.id)).map(_.id).toSet shouldBe Set(a.id, b.id)
    fx.oauth.grantsByIds(Nil) shouldBe Nil
  }

  "the sweep" should "delete a grant revoked more than 30 days ago, its tokens with it" in
    withStore { fx =>
      val old    = grantFor(fx)
      val recent = grantFor(fx)
      issued(redeem(fx, codeFor(fx, old)))
      List(old, recent).foreach(g =>
        fx.oauth.revokeGrant(g.id, owner = None, OAuthGrantStore.Reason.Admin)
      )
      exec(
        fx.url,
        s"UPDATE qodstate_oauth_grant SET revoked_at = NOW() - INTERVAL '31 days' WHERE id = '${old.id}'"
      )
      fx.oauth.sweep().deletedRows should be >= 1
      fx.oauth.grant(old.id) shouldBe None
      fx.oauth.grant(recent.id).flatMap(_.revokedReason) shouldBe Some("admin")
      one(
        fx.url,
        s"SELECT count(*) FROM qodstate_oauth_token WHERE grant_id = '${old.id}'"
      ) shouldBe
        "0"
    }

  "isGrantId" should "take only an oag- id" in {
    OAuthGrantStore.isGrantId("oag-" + "a1" * 16) shouldBe true
    List("oag-" + "A1" * 16, "oag-123", "qod_oat_x", "", " oag-" + "a1" * 16).foreach(id =>
      withClue(id)(OAuthGrantStore.isGrantId(id) shouldBe false)
    )
  }
