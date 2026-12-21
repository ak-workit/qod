package ai.starlake.quack.security

import ai.starlake.quack.mcp.oauth.McpOAuthSettings
import ai.starlake.quack.ondemand.auth.PatAuthenticator
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PatStore, UserGrant, UserStore}
import io.circe.parser.parse
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

/** OAuth discovery through the whole manager server (issue #496): served at the root, outside the
  * API guard and ahead of the SPA, only while OAuth is on.
  */
class McpOAuthServerSpec
    extends AnyFlatSpec
    with Matchers
    with SecurityHttpHelpers
    with BeforeAndAfterAll:

  // The harness mounts MCP only beside a Postgres-backed token store, as Main does.
  TestPostgres.dropStrayTestDatabases("qodmcpoauth")

  private val dbName = s"qodmcpoauth_test_${System.nanoTime()}"

  private var users: UserStore          = null
  private var pats: PatStore            = null
  private var patAuth: PatAuthenticator = null

  override def beforeAll(): Unit =
    if TestPostgres.reachable then
      TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      pats = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      patAuth = new PatAuthenticator(
        pats,
        users.userById,
        u => List(UserGrant(u.tenant, u.kind)),
        tenantDisabled = _ => false
      )

  override def afterAll(): Unit =
    if pats != null then pats.close()
    if users != null then users.close()
    Try(TestPostgres.dropDatabase(dbName))
    ()

  private val Settings = McpOAuthSettings("https://qod.example.com", Nil)

  private def withServer(oauth: Option[McpOAuthSettings])(
      body: ManagerServerHarness.Harness => Unit
  ): Unit =
    TestPostgres.ensureReachable()
    val fix = SecurityFixtures.freshStore()
    val h   = ManagerServerHarness.boot(
      fix.store,
      patStore = Some(pats),
      patUserOf =
        Some((tenant, username) => users.userIdOf(tenant, username).flatMap(users.userById)),
      patAuth = Some(patAuth),
      mcpEnabled = true,
      mcpOAuth = oauth
    )
    try body(h)
    finally h.shutdown()

  "the discovery documents" should "be served with no credential while OAuth is on" in
    withServer(Some(Settings)) { h =>
      val as = get(h.httpClient, s"${h.baseUrl}/.well-known/oauth-authorization-server")
      as.statusCode shouldBe 200
      parse(as.body).toOption.flatMap(_.hcursor.get[String]("issuer").toOption) shouldBe
        Some("https://qod.example.com")
      val pr = get(h.httpClient, s"${h.baseUrl}/.well-known/oauth-protected-resource/mcp/t/acme")
      pr.statusCode shouldBe 200
      parse(pr.body).toOption.flatMap(_.hcursor.get[String]("resource").toOption) shouldBe
        Some("https://qod.example.com/mcp/t/acme")
    }

  it should "not be served while OAuth is off" in
    withServer(None) { h =>
      // MCP itself is mounted: its 401 carries no challenge while OAuth is off.
      val mcp = post(
        h.httpClient,
        s"${h.baseUrl}/mcp",
        """{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"""
      )
      mcp.statusCode shouldBe 401
      mcp.headers().firstValue("WWW-Authenticate").isPresent shouldBe false
      get(h.httpClient, s"${h.baseUrl}/.well-known/oauth-authorization-server").statusCode shouldBe
        404
    }

  "POST /mcp/t/<tenant> with no credential" should "be a 401 carrying the challenge" in
    withServer(Some(Settings)) { h =>
      val r = post(
        h.httpClient,
        s"${h.baseUrl}/mcp/t/acme",
        """{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"""
      )
      r.statusCode shouldBe 401
      r.headers().firstValue("WWW-Authenticate").orElse("") shouldBe
        """Bearer resource_metadata="https://qod.example.com/.well-known/oauth-protected-resource/mcp/t/acme""""
    }
