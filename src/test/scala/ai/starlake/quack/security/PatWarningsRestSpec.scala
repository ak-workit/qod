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

import java.net.URI
import java.net.http.{HttpRequest, HttpResponse}
import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.time.Instant
import scala.util.Try

/** whoami's `expiringTokens` / `stoppedTokens`, `pat/list`'s `expiring` mark and the token headers
  * of an `/api` answer.
  */
class PatWarningsRestSpec
    extends AnyFlatSpec
    with Matchers
    with SecurityHttpHelpers
    with BeforeAndAfterAll:

  TestPostgres.dropStrayTestDatabases("qodpatwarnrest")

  private val dbName = s"qodpatwarnrest_test_${System.nanoTime()}"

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
        s"INSERT INTO qodstate_tenant (id, display_name) VALUES " +
          s"('${SecurityFixtures.TenantId}', '${SecurityFixtures.TenantId}')"
      )

  override def afterAll(): Unit =
    if pats != null then pats.close()
    if users != null then users.close()
    Try(TestPostgres.dropDatabase(dbName))
    ()

  private def withHarness(body: ManagerServerHarness.Harness => Unit): Unit =
    withHarnessOf(mcpEnabled = false)(body)

  private def withHarnessOf(mcpEnabled: Boolean)(body: ManagerServerHarness.Harness => Unit): Unit =
    TestPostgres.ensureReachable()
    // The warnings read every token of the owner: each test starts with none, and with no
    // tenant maximum, whatever an earlier test left.
    sql("DELETE FROM qodstate_pat")
    sql(
      s"UPDATE qodstate_tenant SET pat_max_ttl_sec = NULL WHERE id = '${SecurityFixtures.TenantId}'"
    )
    // A test may disable alice: every test starts with her enabled.
    sql("UPDATE qodstate_user SET enabled = true")
    val fix     = SecurityFixtures.freshStore(new InMemoryControlPlaneStore())
    val patAuth = new PatAuthenticator(
      pats,
      users.userById,
      u => List(UserGrant(u.tenant, u.kind)),
      tenantDisabled = _ => false
    )
    // As Main wires it: the recorder names the acting token.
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
      patAuth = Some(patAuth),
      mcpEnabled = mcpEnabled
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

  private def create(
      h: ManagerServerHarness.Harness,
      cred: String,
      name: String,
      expiresAt: Option[Instant]
  ) =
    val exp = expiresAt.fold("")(e => s""","expiresAt":"$e"""")
    post(
      h.httpClient,
      s"${h.baseUrl}/api/auth/pat/create",
      s"""{"name":"$name"$exp}""",
      apiKey = Some(cred)
    )

  private def tokens(h: ManagerServerHarness.Harness, cred: String): List[io.circe.Json] =
    val res = post(h.httpClient, s"${h.baseUrl}/api/auth/pat/list", "", apiKey = Some(cred))
    withClue(res.body())(res.statusCode() shouldBe 200)
    parse(res.body()).toOption.get.hcursor.downField("tokens").as[List[io.circe.Json]].toOption.get

  private def whoami(h: ManagerServerHarness.Harness, cred: String): io.circe.HCursor =
    val res = get(h.httpClient, s"${h.baseUrl}/api/auth/whoami", Some(cred))
    withClue(res.body())(res.statusCode() shouldBe 200)
    parse(res.body()).toOption.get.hcursor

  "pat/list" should "mark a token that is expiring, and only that one" in withHarness { h =>
    val session = alice(h)
    val soon    =
      field(create(h, session, "soon", Some(Instant.now().plusSeconds(3600))).body(), "id").get
    // An hour left of a day and an hour: past three quarters of its life.
    sql(s"UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '1 day' WHERE id = '$soon'")
    create(h, session, "far", Some(Instant.now().plusSeconds(30L * 86400)))
      .statusCode() shouldBe 200
    val marks = tokens(h, session).map(t =>
      (t.hcursor.get[String]("id").toOption.get, t.hcursor.get[Boolean]("expiring").toOption.get)
    )
    marks.filter(_._2).map(_._1) shouldBe List(soon)
  }

  "whoami" should "list the caller's expiring tokens worth a warning and the stopped ones" in
    withHarness { h =>
      val session = alice(h)
      val soon    =
        field(create(h, session, "soon", Some(Instant.now().plusSeconds(86400))).body(), "id").get
      sql(
        "UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '6 days', " +
          s"chain_created_at = NOW() - INTERVAL '6 days', last_used_at = NOW() WHERE id = '$soon'"
      )
      val stopped =
        field(
          create(h, session, "stopped", Some(Instant.now().plusSeconds(60L * 86400))).body(),
          "id"
        ).get
      sql(
        "UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '9 days', " +
          s"chain_created_at = NOW() - INTERVAL '9 days', last_used_at = NOW() - INTERVAL '2 days' " +
          s"WHERE id = '$stopped'"
      )
      sql(
        s"UPDATE qodstate_tenant SET pat_max_ttl_sec = ${7L * 86400} WHERE id = '${SecurityFixtures.TenantId}'"
      )
      val w        = whoami(h, session)
      val expiring = w.downField("expiringTokens").as[List[io.circe.Json]].toOption.get
      expiring.flatMap(_.hcursor.get[String]("id").toOption) shouldBe List(soon)
      // The shape the console reads: the token's name, and its end as an ISO-8601 instant.
      expiring.flatMap(_.hcursor.get[String]("name").toOption) shouldBe List("soon")
      val expiresAt = expiring.flatMap(_.hcursor.get[String]("expiresAt").toOption)
      expiresAt should have size 1
      noException should be thrownBy Instant.parse(expiresAt.head)
      val st = w.downField("stoppedTokens").as[List[io.circe.Json]].toOption.get
      st.flatMap(_.hcursor.get[String]("id").toOption) shouldBe List(stopped)
      st.flatMap(_.hcursor.get[String]("limitedBy").toOption) shouldBe List("tenant")
    }

  it should "answer empty lists once the caller's account is disabled" in withHarness { h =>
    val session = alice(h)
    val soon    =
      field(create(h, session, "soon", Some(Instant.now().plusSeconds(86400))).body(), "id").get
    sql(
      "UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '6 days', " +
        s"chain_created_at = NOW() - INTERVAL '6 days', last_used_at = NOW() WHERE id = '$soon'"
    )
    whoami(h, session).downField("expiringTokens").as[List[io.circe.Json]].toOption.get should
      have size 1
    // Disabled while her session lives: pat/list refuses that session, so whoami names nothing.
    sql(
      s"UPDATE qodstate_user SET enabled = false WHERE tenant = '${SecurityFixtures.TenantId}' " +
        s"AND username = '${SecurityFixtures.AliceUsername}'"
    )
    val w = whoami(h, session)
    w.get[List[io.circe.Json]]("expiringTokens").toOption shouldBe Some(Nil)
    w.get[List[io.circe.Json]]("stoppedTokens").toOption shouldBe Some(Nil)
  }

  it should "answer empty lists for a caller with no such token" in withHarness { h =>
    val w = whoami(h, h.mintToken(SecurityFixtures.RootUsername, SecurityFixtures.RootPassword))
    w.get[List[io.circe.Json]]("expiringTokens").toOption shouldBe Some(Nil)
    w.get[List[io.circe.Json]]("stoppedTokens").toOption shouldBe Some(Nil)
  }

  it should "leave out a token already replaced" in withHarness { h =>
    val session = alice(h)
    val old     =
      field(create(h, session, "etl", Some(Instant.now().plusSeconds(86400))).body(), "id").get
    sql(
      "UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '6 days', " +
        s"chain_created_at = NOW() - INTERVAL '6 days', last_used_at = NOW() WHERE id = '$old'"
    )
    // Same name, created now, ends in 30 days: the old one is replaced.
    create(h, session, "etl", Some(Instant.now().plusSeconds(30L * 86400)))
      .statusCode() shouldBe 200
    whoami(h, session).get[List[io.circe.Json]]("expiringTokens").toOption shouldBe Some(Nil)
    // The list still marks it.
    tokens(h, session)
      .filter(_.hcursor.get[String]("id").toOption.contains(old))
      .flatMap(_.hcursor.get[Boolean]("expiring").toOption) shouldBe List(true)
  }

  it should "answer a token empty lists, whatever its owner holds" in withHarness { h =>
    val session = alice(h)
    val soon    =
      field(create(h, session, "soon", Some(Instant.now().plusSeconds(86400))).body(), "id").get
    sql(
      "UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '6 days', " +
        s"chain_created_at = NOW() - INTERVAL '6 days', last_used_at = NOW() WHERE id = '$soon'"
    )
    val token =
      field(
        create(h, session, "cli", Some(Instant.now().plusSeconds(30L * 86400))).body(),
        "token"
      ).get
    whoami(h, session).downField("expiringTokens").as[List[io.circe.Json]].toOption.get should
      have size 1
    val w = whoami(h, token)
    w.get[List[io.circe.Json]]("expiringTokens").toOption shouldBe Some(Nil)
    w.get[List[io.circe.Json]]("stoppedTokens").toOption shouldBe Some(Nil)
  }

  "an /api answer to a token" should "carry the token headers, and a session's none" in
    withHarness { h =>
      val session = alice(h)
      val res     = create(h, session, "soon", Some(Instant.now().plusSeconds(3600)))
      val id      = field(res.body(), "id").get
      val token   = field(res.body(), "token").get
      sql(s"UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '1 day' WHERE id = '$id'")
      val byToken = post(h.httpClient, s"${h.baseUrl}/api/auth/pat/list", "", apiKey = Some(token))
      byToken.headers().firstValue("X-QoD-Token-Id").orElse(null) shouldBe id
      byToken.headers().firstValue("X-QoD-Token-Expiring").orElse(null) shouldBe "1"
      byToken.headers().firstValue("X-QoD-Token-Expires").isPresent shouldBe true
      val bySession =
        post(h.httpClient, s"${h.baseUrl}/api/auth/pat/list", "", apiKey = Some(session))
      bySession.headers().firstValue("X-QoD-Token-Id").isPresent shouldBe false
    }

  it should "leave the expiring mark off a token outside its window" in withHarness { h =>
    val token =
      field(
        create(h, alice(h), "far", Some(Instant.now().plusSeconds(30L * 86400))).body(),
        "token"
      ).get
    val res = post(h.httpClient, s"${h.baseUrl}/api/auth/pat/list", "", apiKey = Some(token))
    res.headers().firstValue("X-QoD-Token-Id").isPresent shouldBe true
    res.headers().firstValue("X-QoD-Token-Expiring").isPresent shouldBe false
  }

  it should "carry them on a refusal of the token" in withHarness { h =>
    // dropAdmin keeps the token to the profile routes whoever owns it: the tenant list is refused.
    val res = post(
      h.httpClient,
      s"${h.baseUrl}/api/auth/pat/create",
      s"""{"name":"narrow","dropAdmin":true,"expiresAt":"${Instant.now().plusSeconds(86400)}"}""",
      apiKey = Some(alice(h))
    )
    val token   = field(res.body(), "token").get
    val refused = get(h.httpClient, s"${h.baseUrl}/api/tenant/list", Some(token))
    refused.statusCode() shouldBe 403
    refused.headers().firstValue("X-QoD-Token-Id").orElse(null) shouldBe field(res.body(), "id").get
  }

  "an /mcp answer to a token" should "carry no token header" in withHarnessOf(mcpEnabled = true) {
    h =>
      val token =
        field(
          create(h, alice(h), "agent", Some(Instant.now().plusSeconds(3600))).body(),
          "token"
        ).get
      val request = HttpRequest
        .newBuilder(URI.create(s"${h.baseUrl}/mcp"))
        .header("Content-Type", "application/json")
        .header("Authorization", s"Bearer $token")
        .POST(
          HttpRequest.BodyPublishers.ofString(
            """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""",
            StandardCharsets.UTF_8
          )
        )
        .timeout(RequestTimeout)
        .build()
      val res = h.httpClient.send(request, HttpResponse.BodyHandlers.ofString())
      withClue(res.body())(res.statusCode() shouldBe 200)
      res.body() should include("\"tools\"")
      res.headers().firstValue("X-QoD-Token-Id").isPresent shouldBe false
  }
