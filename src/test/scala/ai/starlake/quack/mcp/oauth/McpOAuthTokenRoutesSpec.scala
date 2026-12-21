package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.RestLimitsConfig
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.OAuthGrantStore.{Grant, NewGrant}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.state.{
  LiquibaseRunner,
  OAuthGrantStore,
  PatStore,
  PostgresControlPlaneStore
}
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import io.circe.parser.parse
import org.http4s.headers.`Content-Type`
import org.http4s.{Charset, Header, MediaType, Method, Request, Response, Status, Uri}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.sql.DriverManager
import java.util.Base64
import scala.collection.mutable.ListBuffer
import scala.concurrent.duration.*
import scala.util.Try

/** The token and revocation endpoints (issue #496) over a real grant store. */
class McpOAuthTokenRoutesSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll:

  TestPostgres.dropStrayTestDatabases("qodoauthroutes")

  private val dbName                 = s"qodoauthroutes_test_${System.nanoTime()}"
  private var url: String            = null
  private var oauth: OAuthGrantStore = null

  private val Settings  = McpOAuthSettings("https://qod.example.com", Nil)
  private val Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  private val Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  private val Client    = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  private val Redirect  = "https://claude.ai/api/mcp/auth_callback"
  private val Resource  = "https://qod.example.com/mcp/t/acme"

  override def beforeAll(): Unit =
    if TestPostgres.reachable then
      TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
      url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val cp = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        cp.upsertTenant(Tenant(id = "acme", displayName = "acme"))
        cp.upsertUserWithHash(Some("acme"), "alice", "x", "user")
      finally cp.close()
      oauth = new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)

  override def afterAll(): Unit =
    if oauth != null then oauth.close()
    Try(TestPostgres.dropDatabase(dbName))
    ()

  private final class Fx(
      settings: McpOAuthSettings = Settings,
      store: OAuthGrantStore = oauth,
      limits: RestLimitsConfig = RestLimitsConfig()
  ):
    val kills    = ListBuffer.empty[Set[String]]
    val recorded = new RecordingTelemetryStore
    val routes   = new McpOAuthTokenRoutes(
      settings,
      store,
      limits,
      new McpOAuthRevocations(ids => kills += ids, new AuditRecorder(recorded, _ => None))
    ).routes.orNotFound

  private def withFx(test: Fx => Unit): Unit =
    TestPostgres.ensureReachable()
    test(new Fx())

  private def aliceId: String =
    val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      val rs =
        c.createStatement().executeQuery("SELECT id FROM qodstate_user WHERE username = 'alice'")
      rs.next()
      rs.getString(1)
    finally c.close()

  private def setAliceEnabled(on: Boolean): Unit =
    val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      c.createStatement()
        .executeUpdate(s"UPDATE qodstate_user SET enabled = $on WHERE username = 'alice'")
      ()
    finally c.close()

  private def grant(): Grant =
    oauth.createGrant(
      NewGrant(aliceId, "acme", Client, "claude.ai", Some("Claude"), Redirect, Resource, "RO")
    )

  private def code(g: Grant): String = oauth.issueCode(g.id, Challenge, Redirect, Client, Resource)

  private def enc(s: String): String = URLEncoder.encode(s, UTF_8)

  private def form(params: (String, String)*): String =
    params.map((k, v) => s"${enc(k)}=${enc(v)}").mkString("&")

  private def redeemForm(
      c: String,
      verifier: String = Verifier,
      client: String = Client,
      redirect: Option[String] = Some(Redirect)
  ): String =
    form(
      List("grant_type" -> "authorization_code", "code" -> c, "code_verifier" -> verifier) ++
        redirect.map("redirect_uri" -> _) ++
        List("client_id" -> client, "resource" -> Resource)*
    )

  private def refreshForm(token: String, client: String = Client): String =
    form("grant_type" -> "refresh_token", "refresh_token" -> token, "client_id" -> client)

  private def post(
      fx: Fx,
      path: String,
      body: String,
      media: MediaType = MediaType.application.`x-www-form-urlencoded`,
      chunked: Boolean = false,
      headers: List[Header.Raw] = Nil
  ): Response[IO] =
    val req = Request[IO](Method.POST, Uri.unsafeFromString(path))
      .withEntity(body)
      .withContentType(`Content-Type`(media))
      .putHeaders(headers)
    fx.routes
      .run(
        if chunked then req.putHeaders(Header.Raw(CIString("Transfer-Encoding"), "chunked"))
        else req
      )
      .unsafeRunSync()

  private def json(r: Response[IO]) = parse(r.as[String].unsafeRunSync()).toOption.get.hcursor

  private def errorOf(r: Response[IO]): (Status, String) =
    (r.status, json(r).get[String]("error").getOrElse(""))

  private def tokensOf(r: Response[IO]): (String, String) =
    withClue(r.as[String].unsafeRunSync())(r.status shouldBe Status.Ok)
    (
      json(r).get[String]("access_token").toOption.get,
      json(r).get[String]("refresh_token").toOption.get
    )

  private def cacheControl(r: Response[IO]): Option[String] =
    r.headers.get(CIString("Cache-Control")).map(_.head.value)

  /** A store whose every call fails as a lost control plane does: its pool is closed. */
  private def failingStore(): OAuthGrantStore =
    val s = new OAuthGrantStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
    s.close()
    s

  "POST /oauth/token" should "trade a code for a bearer pair, never cached" in withFx { fx =>
    val r = post(fx, "/oauth/token", redeemForm(code(grant())))
    r.status shouldBe Status.Ok
    json(r).get[String]("token_type") shouldBe Right("Bearer")
    json(r).get[Long]("expires_in") shouldBe Right(3600L)
    json(r).get[String]("access_token").map(_.startsWith("qod_oat_")) shouldBe Right(true)
    json(r).get[String]("refresh_token").map(_.startsWith("qod_ort_")) shouldBe Right(true)
    cacheControl(r) shouldBe Some("no-store")
  }

  it should "trade a code sent with no redirect_uri, or an empty one (OAuth 2.1 10.2)" in
    withFx { fx =>
      tokensOf(post(fx, "/oauth/token", redeemForm(code(grant()), redirect = None)))
      tokensOf(
        post(fx, "/oauth/token", redeemForm(code(grant()), redirect = None) + "&redirect_uri=")
      )
      fx.kills shouldBe empty
    }

  it should "answer invalid_grant to a redirect_uri other than the code's" in withFx { fx =>
    errorOf(
      post(fx, "/oauth/token", redeemForm(code(grant()), redirect = Some(Redirect + "x")))
    ) shouldBe (Status.BadRequest, "invalid_grant")
    val twice =
      post(fx, "/oauth/token", redeemForm(code(grant())) + "&redirect_uri=" + enc(Redirect))
    errorOf(twice) shouldBe (Status.BadRequest, "invalid_request")
    json(twice).get[String]("error_description") shouldBe
      Right("a parameter is sent more than once")
    fx.kills shouldBe empty
  }

  it should "read a form that names its charset" in withFx { fx =>
    val req = Request[IO](Method.POST, Uri.unsafeFromString("/oauth/token"))
      .withEntity(redeemForm(code(grant())))
      .withContentType(
        `Content-Type`(MediaType.application.`x-www-form-urlencoded`, Charset.`UTF-8`)
      )
    fx.routes.run(req).unsafeRunSync().status shouldBe Status.Ok
  }

  it should "refuse what is no well-framed form" in withFx { fx =>
    errorOf(post(fx, "/oauth/token", "{}", MediaType.application.json)) shouldBe
      (Status.BadRequest, "invalid_request")
    errorOf(post(fx, "/oauth/token", redeemForm("x"), chunked = true)) shouldBe
      (Status.LengthRequired, "invalid_request")
    errorOf(post(fx, "/oauth/token", "grant_type=" + "a" * 70000)) shouldBe
      (Status.PayloadTooLarge, "invalid_request")
    val twice = post(fx, "/oauth/token", "grant_type=refresh_token&grant_type=refresh_token")
    errorOf(twice) shouldBe (Status.BadRequest, "invalid_request")
    json(twice).get[String]("error_description") shouldBe
      Right("a parameter is sent more than once")
    val many = post(fx, "/oauth/token", (1 to 33).map(i => s"p$i=v").mkString("&"))
    errorOf(many) shouldBe (Status.BadRequest, "invalid_request")
    json(many).get[String]("error_description") shouldBe Right("the body is not a well-formed form")
    errorOf(post(fx, "/oauth/token", "grant_type=%zz")) shouldBe
      (Status.BadRequest, "invalid_request")
  }

  it should "name a missing parameter, an unsupported grant type and a refused client" in
    withFx { fx =>
      val none = post(fx, "/oauth/token", form("code" -> "x"))
      errorOf(none) shouldBe (Status.BadRequest, "invalid_request")
      json(none).get[String]("error_description") shouldBe Right("the request has no grant_type")
      val noVerifier = post(
        fx,
        "/oauth/token",
        form("grant_type" -> "authorization_code", "code" -> "x", "evil<b>" -> "y")
      )
      json(noVerifier).get[String]("error_description") shouldBe Right(
        "the request has no code_verifier"
      )
      errorOf(post(fx, "/oauth/token", form("grant_type" -> "password"))) shouldBe
        (Status.BadRequest, "unsupported_grant_type")
      errorOf(
        post(fx, "/oauth/token", refreshForm("qod_ort_x", client = "http://claude.ai/m"))
      ) shouldBe (Status.Unauthorized, "invalid_client")
      val listed = new Fx(Settings.copy(allowedClients = List("https://chatgpt.com/m")))
      errorOf(post(listed, "/oauth/token", refreshForm("qod_ort_x"))) shouldBe
        (Status.Unauthorized, "invalid_client")
    }

  it should "take no client authentication from an Authorization header" in withFx { fx =>
    val basic = Base64.getEncoder.encodeToString(s"$Client:secret".getBytes(UTF_8))
    val r     = post(
      fx,
      "/oauth/token",
      redeemForm(code(grant())),
      headers = List(Header.Raw(CIString("Authorization"), s"Basic $basic"))
    )
    tokensOf(r)
    r.headers.get(CIString("WWW-Authenticate")) shouldBe None
  }

  it should "spend no code it refuses before the store" in withFx { fx =>
    val c = code(grant())
    errorOf(post(fx, "/oauth/token", redeemForm(c, client = "http://claude.ai/m"))) shouldBe
      (Status.Unauthorized, "invalid_client")
    val listed = new Fx(Settings.copy(allowedClients = List("https://chatgpt.com/m")))
    errorOf(post(listed, "/oauth/token", redeemForm(c))) shouldBe
      (Status.Unauthorized, "invalid_client")
    tokensOf(post(fx, "/oauth/token", redeemForm(c)))
    fx.kills shouldBe empty
  }

  it should "answer 408 and close to a body that stalls past the body timeout" in withFx { _ =>
    val fx  = new Fx(limits = RestLimitsConfig(bodyTimeoutSec = 1L))
    val req = Request[IO](Method.POST, Uri.unsafeFromString("/oauth/token"))
      .withBodyStream(
        fs2.Stream.emits("grant_type=".getBytes(UTF_8)).covary[IO] ++ fs2.Stream.never[IO]
      )
      .withContentType(`Content-Type`(MediaType.application.`x-www-form-urlencoded`))
    val r = fx.routes.run(req).unsafeRunTimed(10.seconds).get
    errorOf(r) shouldBe (Status.RequestTimeout, "invalid_request")
    r.headers.get(CIString("Connection")).map(_.head.value) shouldBe Some("close")
  }

  it should "answer invalid_grant to a wrong verifier, with nothing ended" in withFx { fx =>
    errorOf(post(fx, "/oauth/token", redeemForm(code(grant()), verifier = "x" * 43))) shouldBe
      (Status.BadRequest, "invalid_grant")
    fx.kills shouldBe empty
  }

  it should "end the grant's statements and audit a code presented twice" in withFx { fx =>
    val g = grant()
    val c = code(g)
    tokensOf(post(fx, "/oauth/token", redeemForm(c)))
    errorOf(post(fx, "/oauth/token", redeemForm(c))) shouldBe (Status.BadRequest, "invalid_grant")
    fx.kills.toList shouldBe List(Set(g.id))
    val row = fx.recorded.events.find(_.action == "auth.oauth.reuse").get
    row.actor shouldBe "alice"
    row.tenant shouldBe Some("acme")
    row.target shouldBe Some(g.id)
    row.detail shouldBe Map("clientId" -> Client, "access" -> "RO", "kind" -> "code")
    row.patId shouldBe Some(g.id)
  }

  it should "rotate a refresh token, and end the grant on its reuse" in withFx { fx =>
    val g                 = grant()
    val (_, firstRefresh) = tokensOf(post(fx, "/oauth/token", redeemForm(code(g))))
    val (_, nextRefresh)  = tokensOf(post(fx, "/oauth/token", refreshForm(firstRefresh)))
    nextRefresh should not be firstRefresh
    errorOf(post(fx, "/oauth/token", refreshForm(firstRefresh))) shouldBe
      (Status.BadRequest, "invalid_grant")
    fx.kills.toList shouldBe List(Set(g.id))
    fx.recorded.events.find(_.action == "auth.oauth.reuse").map(_.detail("kind")) shouldBe
      Some("refresh")
    errorOf(post(fx, "/oauth/token", refreshForm(nextRefresh))) shouldBe
      (Status.BadRequest, "invalid_grant")
  }

  it should "refuse a refresh while its owner is disabled as often as it is sent, ending nothing" in
    withFx { fx =>
      val (_, refresh) = tokensOf(post(fx, "/oauth/token", redeemForm(code(grant()))))
      setAliceEnabled(false)
      try
        for _ <- 1 to 2 do
          errorOf(post(fx, "/oauth/token", refreshForm(refresh))) shouldBe
            (Status.BadRequest, "invalid_grant")
      finally setAliceEnabled(true)
      fx.kills shouldBe empty
      fx.recorded.events.filter(_.action == "auth.oauth.reuse") shouldBe empty
      tokensOf(post(fx, "/oauth/token", refreshForm(refresh)))
    }

  it should "answer a store failure 503 with nothing of the failure in it" in withFx { _ =>
    val fx = new Fx(store = failingStore())
    val c  = code(grant())
    for body <- List(redeemForm(c), refreshForm("qod_ort_" + "a" * 43)) do
      val r = post(fx, "/oauth/token", body)
      r.status shouldBe Status.ServiceUnavailable
      r.as[String].unsafeRunSync() shouldBe ""
      cacheControl(r) shouldBe Some("no-store")
    fx.kills shouldBe empty
    // The code never reached a working store, so it is still good.
    tokensOf(post(new Fx(), "/oauth/token", redeemForm(c)))
  }

  "POST /oauth/revoke" should "revoke a refresh token's grant for its client and end it" in
    withFx { fx =>
      val g            = grant()
      val (_, refresh) = tokensOf(post(fx, "/oauth/token", redeemForm(code(g))))
      post(
        fx,
        "/oauth/revoke",
        form("token" -> refresh, "client_id" -> "https://o.example/m")
      ).status shouldBe Status.Ok
      fx.kills shouldBe empty
      val r = post(fx, "/oauth/revoke", form("token" -> refresh, "client_id" -> Client))
      r.status shouldBe Status.Ok
      r.as[String].unsafeRunSync() shouldBe ""
      cacheControl(r) shouldBe Some("no-store")
      fx.kills.toList shouldBe List(Set(g.id))
      val row = fx.recorded.events.find(_.action == "auth.oauth.revoke").get
      row.actor shouldBe "alice"
      row.tenant shouldBe Some("acme")
      row.target shouldBe Some(g.id)
      row.patId shouldBe Some(g.id)
      row.detail shouldBe
        Map("clientId" -> Client, "access" -> "RO", "by" -> "client", "reason" -> "client")
      errorOf(post(fx, "/oauth/token", refreshForm(refresh))) shouldBe
        (Status.BadRequest, "invalid_grant")
    }

  it should "revoke an access token alone, ending and auditing nothing" in withFx { fx =>
    val g                 = grant()
    val (access, refresh) = tokensOf(post(fx, "/oauth/token", redeemForm(code(g))))
    oauth.peekAccess(access) should not be empty
    post(fx, "/oauth/revoke", form("token" -> access, "client_id" -> Client)).status shouldBe
      Status.Ok
    oauth.peekAccess(access) shouldBe None
    fx.kills shouldBe empty
    fx.recorded.events shouldBe empty
    tokensOf(post(fx, "/oauth/token", refreshForm(refresh)))
  }

  it should "answer 200 to no token at all" in withFx { fx =>
    post(fx, "/oauth/revoke", form("client_id" -> Client)).status shouldBe Status.Ok
    post(fx, "/oauth/revoke", "").status shouldBe Status.Ok
    fx.kills shouldBe empty
  }

  it should "keep the status of a framing refusal" in withFx { fx =>
    errorOf(post(fx, "/oauth/revoke", "{}", MediaType.application.json)) shouldBe
      (Status.BadRequest, "invalid_request")
    errorOf(post(fx, "/oauth/revoke", form("token" -> "x"), chunked = true)) shouldBe
      (Status.LengthRequired, "invalid_request")
    errorOf(post(fx, "/oauth/revoke", "token=" + "a" * 70000)) shouldBe
      (Status.PayloadTooLarge, "invalid_request")
    errorOf(post(fx, "/oauth/revoke", "token=a&token=b")) shouldBe
      (Status.BadRequest, "invalid_request")
  }

  it should "answer a store failure 503, so the client knows nothing was revoked" in
    withFx { _ =>
      val fx = new Fx(store = failingStore())
      val r  =
        post(fx, "/oauth/revoke", form("token" -> ("qod_ort_" + "a" * 43), "client_id" -> Client))
      r.status shouldBe Status.ServiceUnavailable
      r.as[String].unsafeRunSync() shouldBe ""
      fx.kills shouldBe empty
    }
