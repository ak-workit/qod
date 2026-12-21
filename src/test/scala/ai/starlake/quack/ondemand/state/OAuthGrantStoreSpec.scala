package ai.starlake.quack.ondemand.state

import ai.starlake.quack.mcp.oauth.{IssuedTokens, OAuthTokens}
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.OAuthGrantStore.{CodeRedemption, Grant, NewGrant, Redeemed}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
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

  private def codeFor(fx: Fx, g: Grant): String =
    fx.oauth.issueCode(g.id, Challenge, Redirect, Client, g.resource)

  private def redeem(
      fx: Fx,
      code: String,
      verifier: String = Verifier,
      redirect: String = Redirect,
      client: String = Client,
      resource: Option[String] = Some(Resource)
  ): Redeemed =
    fx.oauth.redeemCode(CodeRedemption(code, verifier, redirect, client, resource))

  private def issued(r: Redeemed): IssuedTokens = r match
    case Redeemed.Issued(t, _) => t
    case other                 => fail(s"expected tokens, got $other")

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
      redeem(fx, codeFor(fx, g), redirect = Redirect + "x") shouldBe Redeemed.Refused
      redeem(fx, codeFor(fx, g), client = Client + "x") shouldBe Redeemed.Refused
      redeem(fx, codeFor(fx, g), resource = Some(Resource + "x")) shouldBe Redeemed.Refused
      fx.oauth.grant(g.id).map(_.live) shouldBe Some(true)
      one(fx.url, s"SELECT count(*) FROM qodstate_oauth_token WHERE grant_id = '${g.id}'") shouldBe
        "0"
      issued(redeem(fx, codeFor(fx, g), resource = None))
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
    CodeRedemption(code, Verifier, Redirect, Client, Some(Resource)).toString should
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
