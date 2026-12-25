package ai.starlake.quack.edge.opa

import ai.starlake.acl.model.TableRef
import ai.starlake.acl.parser.{TableAccess, Verb}
import ai.starlake.quack.edge.BoundedHttp
import ai.starlake.quack.edge.config.OpaConfig
import ai.starlake.quack.model.{OpaUrl, PoolKey, Tenant, TenantAcl}
import ai.starlake.quack.observability.metrics.OpaInstruments
import ai.starlake.quack.ondemand.rbac.{EffectiveSet, HandshakeDenial}
import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import ai.starlake.quack.ondemand.state.RbacUser
import ch.qos.logback.classic.Level
import com.github.tomakehurst.wiremock.WireMockServer
import com.github.tomakehurst.wiremock.client.WireMock.*
import com.github.tomakehurst.wiremock.core.WireMockConfiguration.options
import io.circe.Json
import org.scalatest.{BeforeAndAfterAll, BeforeAndAfterEach}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.InetAddress
import java.util.concurrent.{CountDownLatch, TimeUnit}

/** A tenant admin picks `opaUrl`, so the manager asks it only at an address the operator allows.
  * The server here listens on loopback, as an internal service would.
  */
class TenantOpaGuardSpec
    extends AnyFlatSpec
    with Matchers
    with BeforeAndAfterAll
    with BeforeAndAfterEach:

  private val wm                  = new WireMockServer(options().dynamicPort())
  override def beforeAll(): Unit  = wm.start()
  override def afterAll(): Unit   = wm.stop()
  override def beforeEach(): Unit =
    wm.resetAll()
    wm.stubFor(post(anyUrl()).willReturn(okJson("""{"result":{"allow":true}}""")))

  private def loopback = s"http://127.0.0.1:${wm.port()}"
  private val target   = OpaTarget("acme", "tpch", "bi", Nil)
  private val alice    = OpaUser("alice", List("analyst"), Nil, Map.empty)
  private val orders   = Set(TableAccess(TableRef("tpch", "main", "orders"), Verb.Read))

  private def tenant(opaUrl: Option[String]) =
    Tenant("acme", acl = TenantAcl(mode = Some("opa"), opaUrl = opaUrl))

  private def live(managerUrl: String = "", privateHosts: String = "") =
    OpaAuthorizer.live(
      OpaConfig("qod", managerUrl, 2000, 0, privateHosts),
      new OpaDecisionCache(0),
      OpaInstruments.noop
    )

  private def ask(authorizer: OpaAuthorizer, opaUrl: Option[String]): Decision =
    authorizer.statement(tenant(opaUrl), target, alice, "u1", "flightsql", "READ", orders, "")

  private def asked: Int = wm.findAll(postRequestedFor(anyUrl())).size

  /** An authorizer whose guard resolves every name as `resolve` says. */
  private def resolving(resolve: String => Option[List[InetAddress]], timeoutMs: Int = 2000) =
    new OpaAuthorizer(
      OpaConfig("qod", "", timeoutMs, 0),
      new OpaClient(timeoutMs, OpaClient.jdkPost(timeoutMs, new TenantOpaGuard("", resolve))),
      new OpaDecisionCache(0),
      OpaInstruments.noop
    )

  "a tenant's own OPA URL" should "not be asked at an address that is not public" in:
    List(
      loopback,
      s"http://localhost:${wm.port()}",
      s"http://[::1]:${wm.port()}",
      s"http://[::ffff:127.0.0.1]:${wm.port()}",
      "http://10.0.0.5:8181",
      "http://169.254.169.254"
    ).foreach { url =>
      withClue(s"$url: ") {
        ask(live(), Some(url)) match
          case Decision.Error(why) => why should include("QOD_OPA_PRIVATE_HOSTS")
          case other               => fail(s"expected no decision, got $other")
      }
    }
    asked shouldBe 0

  it should "be asked at a host the operator listed, and at no other" in:
    ask(live(privateHosts = "opa.internal, 127.0.0.1"), Some(loopback)) shouldBe
      Decision.Allow(None)
    asked shouldBe 1
    ask(live(privateHosts = "opa.internal"), Some(loopback)) shouldBe a[Decision.Error]
    asked shouldBe 1

  it should "be asked at a host that resolves to public addresses" in:
    val public = InetAddress.getByName("93.184.216.34")
    ask(resolving(_ => Some(List(public))), Some(loopback)) shouldBe Decision.Allow(None)
    asked shouldBe 1

  it should "not be asked when one of its host's addresses is not public" in:
    val both = List("93.184.216.34", "10.0.0.1").map(InetAddress.getByName)
    ask(resolving(_ => Some(both)), Some(loopback)) shouldBe a[Decision.Error]
    ask(resolving(_ => None), Some(loopback)) shouldBe a[Decision.Error]
    asked shouldBe 0

  it should "be checked even when it equals the operator's" in:
    ask(live(managerUrl = loopback), Some(loopback)) shouldBe a[Decision.Error]
    asked shouldBe 0

  it should "be checked in a dry run, and at the handshake, which names no reason" in:
    live().dryRun(tenant(Some(loopback)), Json.obj(), "statement", orders) shouldBe
      a[Decision.Error]
    val user = RbacUser(id = "u1", tenant = Some("acme"), username = "alice", kind = "user")
    live().connect(
      tenant(Some(loopback)),
      PoolKey("acme", "tpch", "bi"),
      Nil,
      user,
      EffectiveSet(user, Nil, Nil, Nil, Nil),
      "flightsql"
    ) shouldBe Left(HandshakeDenial.Unavailable(OpaAuthorizer.UnavailableMessage))
    asked shouldBe 0

  it should "not lead elsewhere through a redirect" in:
    wm.resetAll()
    wm.stubFor(
      post(urlPathMatching("/v1/data/.*"))
        .willReturn(temporaryRedirect(s"http://localhost:${wm.port()}/elsewhere"))
    )
    ask(live(privateHosts = "127.0.0.1"), Some(loopback)) shouldBe a[Decision.Error]
    wm.verify(0, anyRequestedFor(urlEqualTo("/elsewhere")))

  it should "have its host looked up within the time of a decision" in:
    val answered = new CountDownLatch(1)
    val slow     = resolving(
      _ => { answered.await(10, TimeUnit.SECONDS); None },
      timeoutMs = 500
    )
    val started = System.nanoTime()
    try
      ask(slow, Some("http://opa.example.com")) shouldBe a[Decision.Error]
      (System.nanoTime() - started) / 1000000L should be < 5000L
    finally answered.countDown()

  it should "say in the log why it was not asked, once for a host" in:
    val authorizer  = live()
    val (_, events) = LogCapture.logged(classOf[TenantOpaGuard].getName) {
      ask(authorizer, Some(loopback))
      ask(authorizer, Some(loopback))
    }
    events.map(e => (e.getLevel, e.getFormattedMessage)) shouldBe List(
      Level.ERROR -> ("a tenant's OPA server was not asked: host '127.0.0.1' resolves to 127.0.0.1, " +
        "which is not a public address. If this is an OPA server you trust, add the host to " +
        "QOD_OPA_PRIVATE_HOSTS")
    )

  "the operator's OPA URL" should "be asked at any address" in:
    ask(live(managerUrl = loopback), None) shouldBe Decision.Allow(None)
    asked shouldBe 1

  "the OPA exchanges" should "share their permits, whoever chose the URL" in:
    val none = OpaClient.jdkPost(500, new TenantOpaGuard("127.0.0.1"), new BoundedHttp.Exchanges(0))
    List(true, false).foreach { byTenant =>
      none(OpaUrl(loopback, byTenant), "{}", None) shouldBe
        Left(BoundedHttp.Busy)
    }
