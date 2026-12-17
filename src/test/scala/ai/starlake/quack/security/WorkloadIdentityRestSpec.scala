package ai.starlake.quack.security

import ai.starlake.quack.edge.config.WorkloadIdentityConfig
import ai.starlake.quack.edge.workload.{
  AwsWorkloadVerifier,
  JwtWorkloadVerifierSpec,
  WorkloadDirectory,
  WorkloadSignIn
}
import ai.starlake.quack.ondemand.api.WorkloadIdentityHandlers
import ai.starlake.quack.ondemand.telemetry.{AuditRecorder, WorkloadAudit}
import io.circe.parser.parse
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Clock

/** `POST /api/tenant/workload/...` through the real server: the guard keeps the eight routes to
  * admin sessions (a tenant user's session and a staff session get `403 admin_required`, no
  * credential a 401), and the handlers hold a tenant admin to its own tenant (`403
  * tenant_forbidden`). The proof dry run never reaches STS here: the proofs it gets are malformed.
  */
class WorkloadIdentityRestSpec extends AnyFlatSpec with Matchers with SecurityHttpHelpers:
  import SecurityFixtures.*

  private val Subject = "arn:aws:iam::123456789012:role/ExampleReader"

  /** Each route beside its body for a tenant. */
  private val Routes: List[(String, String => String)] = List(
    "issuer/list"   -> (t => s"""{"tenant":"$t"}"""),
    "issuer/create" ->
      (t =>
        s"""{"tenant":"$t","name":"corp-aws","kind":"aws","config":{"regions":["us-east-1"]}}"""
      ),
    "issuer/update"  -> (t => s"""{"tenant":"$t","name":"corp-aws","audience":""}"""),
    "issuer/delete"  -> (t => s"""{"tenant":"$t","name":"corp-aws"}"""),
    "mapping/list"   -> (t => s"""{"tenant":"$t"}"""),
    "mapping/create" ->
      (t => s"""{"tenant":"$t","issuer":"corp-aws","subject":"$Subject","user":"$BobUsername"}"""),
    "mapping/delete" -> (t => s"""{"tenant":"$t","issuer":"corp-aws","subject":"$Subject"}"""),
    "check"          -> (t => s"""{"tenant":"$t","proof":"qod_wi_v1_aws_x"}""")
  )

  private def withHarness[A](f: ManagerServerHarness.Harness => A): A =
    val fix = SecurityFixtures.freshStore()
    SecurityFixtures.addGlobexTenant(fix.store)
    val cfg = WorkloadIdentityConfig.default.copy(audience = "warehouse.example.com")
    val h   = ManagerServerHarness.boot(
      fix.store,
      workloadIdentityOf = Some(sup =>
        new WorkloadIdentityHandlers(
          sup,
          cfg,
          new WorkloadSignIn(
            cfg,
            WorkloadDirectory(sup),
            new AwsWorkloadVerifier(Clock.systemUTC(), _ => Left("no STS in this spec")),
            JwtWorkloadVerifierSpec.noKeys(),
            tlsEnabled = true,
            WorkloadAudit.noop
          ),
          AuditRecorder.noop
        )
      )
    )
    try f(h)
    finally h.shutdown()

  private def call(
      h: ManagerServerHarness.Harness,
      route: String,
      body: String,
      key: Option[String]
  ) =
    post(h.httpClient, s"${h.baseUrl}/api/tenant/workload/$route", body, apiKey = key)

  "the workload routes" should "be kept by the guard to admin sessions" in withHarness { h =>
    val bob   = h.mintToken(BobUsername, BobPassword, tenant = Some(TenantId))
    val staff = h.staffSession("sam", Set("hosted.tenant.read"))
    for
      (route, body)     <- Routes
      (who, credential) <- List("a tenant user" -> bob, "staff" -> staff)
    do
      val r = call(h, route, body(TenantId), Some(credential))
      withClue(s"$who on $route: ${r.statusCode()} ${r.body()}") {
        r.statusCode() shouldBe 403
        errorCode(r.body()) shouldBe Some("admin_required")
      }
    for (route, body) <- Routes do
      withClue(s"no credential on $route")(
        call(h, route, body(TenantId), None).statusCode() shouldBe 401
      )
  }

  they should "hold a tenant admin to its own tenant" in withHarness { h =>
    val alice = h.mintToken(AliceUsername, AlicePassword, tenant = Some(TenantId))
    for (route, body) <- Routes do
      val r = call(h, route, body(GlobexTenantId), Some(alice))
      withClue(s"$route of globex: ${r.statusCode()} ${r.body()}") {
        r.statusCode() shouldBe 403
        errorCode(r.body()) shouldBe Some("tenant_forbidden")
      }
    val created = call(h, "issuer/create", Routes(1)._2(TenantId), Some(alice))
    withClue(created.body())(created.statusCode() shouldBe 200)
    val listed = call(h, "issuer/list", Routes.head._2(TenantId), Some(alice))
    withClue(listed.body())(listed.statusCode() shouldBe 200)
    parse(listed.body()).toOption.get.hcursor
      .downField("issuers")
      .downArray
      .get[String]("name") shouldBe Right("corp-aws")
    val checked = call(h, "check", Routes.last._2(TenantId), Some(alice))
    withClue(checked.body())(checked.statusCode() shouldBe 200)
    val answer = parse(checked.body()).toOption.get.hcursor
    (answer.get[Boolean]("ok"), answer.get[String]("reason")) shouldBe
      ((Right(false), Right("malformed_proof")))
  }
