package ai.starlake.quack.ondemand.state

import ai.starlake.quack.model.{Tenant, WorkloadIssuer, WorkloadKind, WorkloadMapping}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import io.circe.Json
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.util.Try

class WorkloadStoreSpec extends AnyFlatSpec with Matchers:
  TestPostgres.dropStrayTestDatabases("qodwi")

  private def withStore(test: PostgresControlPlaneStore => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodwi_test_${java.util.UUID.randomUUID().toString.take(8)}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        store.upsertTenant(Tenant("acme"))
        store.upsertTenant(Tenant("globex"))
        test(store)
      finally store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private val Regions = Json.obj("regions" -> Json.arr(Json.fromString("us-east-1")))

  private def issuer(
      id: String,
      tenant: String = "acme",
      name: String = "corp-aws",
      key: String = "aws:aws"
  ) =
    WorkloadIssuer(
      id,
      tenant,
      name,
      WorkloadKind.Aws,
      Regions,
      key,
      None,
      1761200000000L,
      1761200000000L
    )

  private def mapping(
      id: String,
      issuerId: String,
      userId: String,
      subject: String = "arn:aws:iam::123456789012:role/loader"
  ) =
    WorkloadMapping(id, issuerId, userId, subject, 1761200000000L)

  "insertWorkloadIssuer" should "round-trip an issuer, audience and config included" in withStore {
    store =>
      val i = issuer("a" * 32).copy(audience = Some("warehouse.example.com"))
      store.insertWorkloadIssuer(i) shouldBe true
      store.listWorkloadIssuers("acme") shouldBe List(i)
      store.listWorkloadIssuers("globex") shouldBe Nil
      store.listAllWorkloadIssuers() shouldBe List(i)
  }

  it should "refuse a second issuer of one name (ignoring case) or one key in a tenant" in withStore {
    store =>
      store.insertWorkloadIssuer(issuer("a" * 32)) shouldBe true
      store.insertWorkloadIssuer(
        issuer("b" * 32, name = "CORP-AWS", key = "aws:aws-cn")
      ) shouldBe false
      store.insertWorkloadIssuer(issuer("c" * 32, name = "other")) shouldBe false
      store.insertWorkloadIssuer(issuer("d" * 32, tenant = "globex")) shouldBe true
  }

  "updateWorkloadIssuer" should "change config and audience of the named tenant's issuer only" in withStore {
    store =>
      store.insertWorkloadIssuer(issuer("a" * 32))
      val two =
        Json.obj("regions" -> Json.arr(Json.fromString("us-east-1"), Json.fromString("us-west-2")))
      store.updateWorkloadIssuer("globex", "a" * 32, two, Some("x"), 1761300000000L) shouldBe None
      val updated = store.updateWorkloadIssuer("acme", "a" * 32, two, Some("x"), 1761300000000L).get
      (updated.config, updated.audience, updated.updatedAt) shouldBe ((
        two,
        Some("x"),
        1761300000000L
      ))
      store.listWorkloadIssuers("acme") shouldBe List(updated)
  }

  "mappings" should "round-trip, list with names, and go with their issuer and their user" in withStore {
    store =>
      val alice = store.upsertUserWithHash(Some("acme"), "alice", "x", "user")
      val bob   = store.upsertUserWithHash(Some("acme"), "bob", "x", "user")
      store.insertWorkloadIssuer(issuer("a" * 32))
      store.insertWorkloadIssuer(issuer("b" * 32, name = "corp-aws-cn", key = "aws:aws-cn"))
      val m1 = mapping("c" * 32, "a" * 32, alice)
      val m2 = mapping("d" * 32, "b" * 32, bob, "arn:aws-cn:iam::123456789012:role/loader")
      store.insertWorkloadMapping(m1) shouldBe true
      store.insertWorkloadMapping(m1.copy(id = "e" * 32, userId = bob)) shouldBe false
      store.insertWorkloadMapping(m2) shouldBe true
      store.findWorkloadMapping("a" * 32, m1.subject) shouldBe Some(m1)
      store.getWorkloadMapping("d" * 32) shouldBe Some(m2)
      store.listWorkloadMappings("acme").map(v => (v.issuerName, v.username, v.mapping)) shouldBe
        List(("corp-aws", "alice", m1), ("corp-aws-cn", "bob", m2))
      store.listWorkloadMappings("globex") shouldBe Nil
      store.deleteWorkloadMapping("b" * 32, "c" * 32) shouldBe None
      store.deleteUser(bob)
      store.getWorkloadMapping("d" * 32) shouldBe None
      store.deleteWorkloadIssuer("globex", "a" * 32) shouldBe None
      store.deleteWorkloadIssuer("acme", "a" * 32).map(_.name) shouldBe Some("corp-aws")
      store.getWorkloadMapping("c" * 32) shouldBe None
  }
