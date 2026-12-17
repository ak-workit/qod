package ai.starlake.quack.security

import ai.starlake.quack.ondemand.auth.PatAuthenticator
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.telemetry.{AuditRecorder, NoopTelemetryStore}
import ai.starlake.quack.ondemand.state.{
  InMemoryControlPlaneStore,
  LiquibaseRunner,
  PatStore,
  UserGrant,
  UserStore
}
import io.circe.parser.parse
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import java.time.{Duration, Instant}
import scala.util.Try

/** `POST /api/auth/pat/create` and `/list` under the owner's maximum lifetime. */
class PatLifetimeRestSpec
    extends AnyFlatSpec
    with Matchers
    with SecurityHttpHelpers
    with BeforeAndAfterAll:

  TestPostgres.dropStrayTestDatabases("qodpatlrest")

  private val dbName = s"qodpatlrest_test_${System.nanoTime()}"
  private val Week   = 7L * 86400

  private var users: UserStore = null
  private var pats: PatStore   = null

  private def sql(statement: String): Unit =
    val c = DriverManager.getConnection(
      TestPostgres.dbUrl(dbName),
      TestPostgres.pgUser,
      TestPostgres.pgPass
    )
    try
      val st = c.createStatement()
      try st.execute(statement)
      finally st.close()
    finally c.close()

  override def beforeAll(): Unit =
    if TestPostgres.reachable then
      TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      pats = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      users.upsertUser(None, SecurityFixtures.RootUsername, SecurityFixtures.RootPassword, "admin")
      users.upsertUser(
        Some(SecurityFixtures.TenantId),
        SecurityFixtures.AliceUsername,
        SecurityFixtures.AlicePassword,
        "admin"
      )
      sql(
        s"INSERT INTO qodstate_tenant (id, display_name, pat_max_ttl_sec) VALUES " +
          s"('${SecurityFixtures.TenantId}', '${SecurityFixtures.TenantId}', $Week)"
      )

  override def afterAll(): Unit =
    if pats != null then pats.close()
    if users != null then users.close()
    Try(TestPostgres.dropDatabase(dbName))
    ()

  private def withHarness(body: ManagerServerHarness.Harness => Unit): Unit =
    TestPostgres.ensureReachable()
    // One Postgres in production: the tenant write reaches the tokens' own database here too.
    val fix = SecurityFixtures.freshStore(new InMemoryControlPlaneStore() {
      override def updateTenantPatMaxTtl(tenantId: String, sec: Option[Long]): Unit =
        super.updateTenantPatMaxTtl(tenantId, sec)
        sql(
          s"UPDATE qodstate_tenant SET pat_max_ttl_sec = ${sec.fold("NULL")(_.toString)} " +
            s"WHERE id = '$tenantId'"
        )
    })
    val patAuth = new PatAuthenticator(
      pats,
      users.userById,
      u => List(UserGrant(u.tenant, u.kind)),
      tenantDisabled = _ => false
    )
    // As Main wires it: the recorder names the acting token, which `stopsCaller` reads.
    val audit = new AuditRecorder(
      NoopTelemetryStore,
      sessionLookup = patAuth.sessionOf,
      patIdOf = t => patAuth.resolve(t).map(_.patId)
    )
    val h = ManagerServerHarness.boot(
      fix.store,
      audit = audit,
      patStore = Some(pats),
      patUserOf =
        Some((tenant, username) => users.userIdOf(tenant, username).flatMap(users.userById)),
      patAuth = Some(patAuth)
    )
    try body(h)
    finally h.shutdown()

  private def field(body: String, name: String): Option[String] =
    parse(body).toOption.flatMap(_.hcursor.get[String](name).toOption)

  private def alice(h: ManagerServerHarness.Harness): String =
    h.mintToken(
      SecurityFixtures.AliceUsername,
      SecurityFixtures.AlicePassword,
      Some(SecurityFixtures.TenantId)
    )

  private def create(h: ManagerServerHarness.Harness, cred: String, expiresAt: Option[Instant]) =
    val exp = expiresAt.fold("")(e => s""","expiresAt":"$e"""")
    post(
      h.httpClient,
      s"${h.baseUrl}/api/auth/pat/create",
      s"""{"name":"t"$exp}""",
      apiKey = Some(cred)
    )

  private def near(a: Instant, b: Instant): Boolean =
    Duration.between(a, b).abs.compareTo(Duration.ofMinutes(1)) < 0

  "pat/create" should "give a token the bound when it asks for no expiry" in withHarness { h =>
    val res = create(h, alice(h), None)
    withClue(res.body())(res.statusCode() shouldBe 200)
    val exp = Instant.parse(field(res.body(), "expiresAt").get)
    near(exp, Instant.now().plusSeconds(Week)) shouldBe true
  }

  it should "clamp an expiry within five minutes past the bound" in withHarness { h =>
    val asked = Instant.now().plusSeconds(Week).plus(Duration.ofMinutes(2))
    val res   = create(h, alice(h), Some(asked))
    withClue(res.body())(res.statusCode() shouldBe 200)
    val exp = Instant.parse(field(res.body(), "expiresAt").get)
    exp.isBefore(asked) shouldBe true
    near(exp, Instant.now().plusSeconds(Week)) shouldBe true
  }

  it should "refuse one further past, naming the maximum" in withHarness { h =>
    val res = create(h, alice(h), Some(Instant.now().plusSeconds(30L * 86400)))
    res.statusCode() shouldBe 400
    field(res.body(), "error") shouldBe Some("pat_ttl_exceeded")
    field(res.body(), "message").get should include("7d")
  }

  it should "leave a token without a maximum unbounded" in withHarness { h =>
    val session =
      h.mintToken(SecurityFixtures.RootUsername, SecurityFixtures.RootPassword)
    val res = create(h, session, None)
    withClue(res.body())(res.statusCode() shouldBe 200)
    field(res.body(), "expiresAt") shouldBe None
  }

  it should "clamp a child asking past the maximum to its parent, never refuse it" in withHarness {
    h =>
      val parent = create(h, alice(h), None)
      val token  = field(parent.body(), "token").get
      val child  = create(h, token, Some(Instant.now().plusSeconds(30L * 86400)))
      withClue(child.body())(child.statusCode() shouldBe 200)
      field(child.body(), "expiresAt") shouldBe field(parent.body(), "expiresAt")
  }

  "pat/list" should "show what limits each token" in withHarness { h =>
    val session = alice(h)
    create(h, session, None).statusCode() shouldBe 200
    val res = post(h.httpClient, s"${h.baseUrl}/api/auth/pat/list", "", apiKey = Some(session))
    res.statusCode() shouldBe 200
    val limits = parse(res.body()).toOption.get.hcursor
      .downField("tokens")
      .as[List[io.circe.Json]]
      .toOption
      .get
      .flatMap(_.hcursor.get[String]("limitedBy").toOption)
    limits should not be empty
    limits.distinct shouldBe List("tenant")
  }

  "whoami" should "carry the caller's maximum, and none without one" in withHarness { h =>
    def maxOf(cred: String): Option[Long] =
      val res = get(h.httpClient, s"${h.baseUrl}/api/auth/whoami", Some(cred))
      withClue(res.body())(res.statusCode() shouldBe 200)
      parse(res.body()).toOption.get.hcursor.get[Option[Long]]("patMaxTtlSec").toOption.flatten
    maxOf(alice(h)) shouldBe Some(Week)
    val token = field(create(h, alice(h), None).body(), "token").get
    maxOf(token) shouldBe Some(Week)
    maxOf(h.mintToken(SecurityFixtures.RootUsername, SecurityFixtures.RootPassword)) shouldBe None
  }

  "a token past its maximum" should "get 401 like an expired one" in withHarness { h =>
    val res   = create(h, alice(h), None)
    val id    = field(res.body(), "id").get
    val token = field(res.body(), "token").get
    sql(
      "UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '8 days', " +
        s"chain_created_at = NOW() - INTERVAL '8 days' WHERE id = '$id'"
    )
    post(h.httpClient, s"${h.baseUrl}/api/auth/pat/list", "", apiKey = Some(token))
      .statusCode() shouldBe 401
  }

  "the tenant value" should "be previewed, then stop the tokens it puts past their bound" in
    withHarness { h =>
      sql(
        s"UPDATE qodstate_tenant SET pat_max_ttl_sec = NULL WHERE id = '${SecurityFixtures.TenantId}'"
      )
      // Only this test's token is live, so the count is exact.
      sql("UPDATE qodstate_pat SET revoked_at = NOW() WHERE revoked_at IS NULL")
      try
        val session = alice(h)
        val minted  = create(h, session, None)
        withClue(minted.body())(minted.statusCode() shouldBe 200)
        val id    = field(minted.body(), "id").get
        val token = field(minted.body(), "token").get
        // Eight days old: a 7 d maximum stops it.
        sql(
          "UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '8 days', " +
            s"chain_created_at = NOW() - INTERVAL '8 days' WHERE id = '$id'"
        )
        // The write leaves `dryRun` out, as the console does: it must decode as false.
        def setTo(cred: String, dryRun: Boolean) =
          val dryField = if dryRun then ""","dryRun":true""" else ""
          post(
            h.httpClient,
            s"${h.baseUrl}/api/tenant/setPatMaxTtl",
            s"""{"tenant":"${SecurityFixtures.TenantId}","maxTtlSec":$Week$dryField}""",
            apiKey = Some(cred)
          )
        def counts(body: String) =
          val c = parse(body).toOption.get.hcursor
          (c.get[Int]("stops").toOption, c.get[Boolean]("stopsCaller").toOption)

        val dry = setTo(token, dryRun = true)
        withClue(dry.body())(dry.statusCode() shouldBe 200)
        counts(dry.body()) shouldBe ((Some(1), Some(true)))
        get(h.httpClient, s"${h.baseUrl}/api/auth/whoami", Some(token)).statusCode() shouldBe 200

        val write = setTo(session, dryRun = false)
        withClue(write.body())(write.statusCode() shouldBe 200)
        counts(write.body()) shouldBe ((Some(1), Some(false)))
        get(h.httpClient, s"${h.baseUrl}/api/auth/whoami", Some(token)).statusCode() shouldBe 401
      finally
        sql(
          s"UPDATE qodstate_tenant SET pat_max_ttl_sec = $Week WHERE id = '${SecurityFixtures.TenantId}'"
        )
    }
