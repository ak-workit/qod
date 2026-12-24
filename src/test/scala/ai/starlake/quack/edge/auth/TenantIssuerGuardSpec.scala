package ai.starlake.quack.edge.auth

import ai.starlake.quack.edge.BoundedHttp
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import ch.qos.logback.classic.Level
import com.nimbusds.jose.util.{Resource, ResourceRetriever}
import com.sun.net.httpserver.HttpServer
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.IOException
import java.net.{InetAddress, InetSocketAddress, URI}
import java.util.concurrent.{ConcurrentLinkedQueue, CountDownLatch, TimeUnit}
import scala.jdk.CollectionConverters.*

class TenantIssuerGuardSpec extends AnyFlatSpec with Matchers:

  private def address(text: String): InetAddress = InetAddress.getByName(text)

  /** A guard over a fixed name table; an IP literal resolves to itself. */
  private def guard(listed: String = "", names: Map[String, List[String]] = Map.empty) =
    new TenantIssuerGuard(
      listed,
      host =>
        names.get(host) match
          case Some(addresses) => Some(addresses.map(address))
          case None            =>
            Option.when(host.startsWith("[") || host.forall(c => c.isDigit || c == '.'))(
              List(address(host))
            )
    )

  private val internal = List(
    "http://127.0.0.1:8080/realms/a",
    "http://127.8.9.1/",
    "http://10.0.0.5/",
    "http://172.16.0.1/",
    "http://192.168.1.10/",
    "http://169.254.169.254/latest/meta-data",
    "http://100.100.100.200/",
    "http://0.0.0.0/",
    "http://[::1]:8080/",
    "http://[fe80::1]/",
    "http://[fd00:ec2::254]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://[64:ff9b::a00:1]/",
    "http://someone@127.0.0.1/"
  )

  "TenantIssuerGuard" should "refuse an address that is not public, in IPv4 and IPv6 forms" in:
    internal.foreach { url =>
      withClue(s"$url: ") {
        guard().check(url).left.getOrElse("") should include("QOD_AUTH_PRIVATE_ISSUER_HOSTS")
      }
    }

  it should "allow a host that resolves to public addresses only" in:
    val g = guard(names = Map("idp.example.com" -> List("93.184.216.34", "2606:2800:220:1::1")))
    g.check("https://idp.example.com/realms/a") shouldBe Right(())
    g.check("https://8.8.8.8/") shouldBe Right(())

  it should "judge a name by every address it resolves to" in:
    val g = guard(names =
      Map(
        "metadata.example" -> List("169.254.169.254"),
        "half.example"     -> List("93.184.216.34", "10.0.0.1")
      )
    )
    g.check("http://metadata.example/").isLeft shouldBe true
    g.check("http://half.example/").isLeft shouldBe true

  it should "refuse a name that does not resolve, and a URL with no host" in:
    guard().check("http://nowhere.example/").isLeft shouldBe true
    guard().check("file:/etc/passwd").isLeft shouldBe true
    guard().check("not a url").isLeft shouldBe true
    guard().check("http://2130706433/").isLeft shouldBe true

  it should "allow a listed host, matched exactly and in any case, and no other" in:
    val g = guard(
      " Keycloak.Internal , ::1,[fe80::2], 169.254.169.254",
      Map("keycloak.internal.evil" -> List("10.0.0.1"), "sub.keycloak.internal" -> List("10.0.0.1"))
    )
    g.check("http://keycloak.internal:8080/realms/a") shouldBe Right(())
    g.check("http://KEYCLOAK.INTERNAL/") shouldBe Right(())
    g.check("http://[::1]/") shouldBe Right(())
    g.check("http://[fe80::2]/") shouldBe Right(())
    g.check("http://169.254.169.254/") shouldBe Right(())
    g.check("http://keycloak.internal.evil/").isLeft shouldBe true
    g.check("http://sub.keycloak.internal/").isLeft shouldBe true
    g.check("http://127.0.0.1/").isLeft shouldBe true

  it should "resolve real loopback names with the JDK" in:
    new TenantIssuerGuard("").check("http://localhost:1/").isLeft shouldBe true

  it should "log a refused host at ERROR, once while it is remembered" in:
    val g           = guard()
    val (_, events) = LogCapture.logged(classOf[TenantIssuerGuard].getName) {
      List("http://10.0.0.5/a", "http://10.0.0.5:81/b", "http://10.0.0.6/").foreach(g.check)
    }
    events.map(_.getLevel).distinct shouldBe List(Level.ERROR)
    events.map(_.getFormattedMessage).map(m => m.contains("10.0.0.5")) shouldBe List(true, false)

  // ----- the key set of a tenant's issuer -----

  private val Jwks = """{"keys":[]}"""

  /** `127.0.0.1` stands for a host the guard allows, `localhost` for an internal one. */
  private def redirecting(test: (String, ConcurrentLinkedQueue[String]) => Any): Unit =
    val server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
    val paths  = new ConcurrentLinkedQueue[String]
    val port   = server.getAddress.getPort
    server.createContext(
      "/",
      ex =>
        val path = ex.getRequestURI.getPath
        paths.add(path)
        val location = path match
          case "/to-internal" => Some(s"http://localhost:$port/keys")
          case "/once"        => Some("/keys")
          case "/loop"        => Some("/loop")
          case _              => None
        location match
          case Some(to) =>
            ex.getResponseHeaders.add("Location", to)
            ex.sendResponseHeaders(302, -1)
          case None =>
            ex.sendResponseHeaders(200, Jwks.length.toLong)
            ex.getResponseBody.write(Jwks.getBytes("UTF-8"))
        ex.close()
    )
    server.start()
    try
      test(s"http://127.0.0.1:$port", paths)
      ()
    finally server.stop(0)

  private def read(listed: String, url: String): String =
    OidcBearerAuthenticator
      .tenantJwksRetriever(new TenantIssuerGuard(listed))
      .retrieveResource(URI.create(url).toURL)
      .getContent

  "The key set retriever of a tenant's issuer" should "not ask an internal host" in
    redirecting { (base, paths) =>
      an[IOException] should be thrownBy read("", s"$base/keys")
      paths.asScala shouldBe empty
    }

  it should "follow a redirect between allowed URLs" in
    redirecting { (base, paths) =>
      read("127.0.0.1", s"$base/once") shouldBe Jwks
      paths.asScala.toList shouldBe List("/once", "/keys")
    }

  it should "not follow a redirect to an internal host" in
    redirecting { (base, paths) =>
      val thrown = the[IOException] thrownBy read("127.0.0.1", s"$base/to-internal")
      thrown.getMessage shouldBe OidcBearerAuthenticator.JwksUnavailable
      paths.asScala.toList shouldBe List("/to-internal")
    }

  it should "wait for a slow name lookup no longer than for a slow provider" in:
    val answered = new CountDownLatch(1)
    // The lookup ends by itself, so a wait that nothing bounds fails this test and does not hang it.
    val slow = new TenantIssuerGuard(
      "",
      _ => { answered.await(3 * BoundedHttp.JwksTimeoutMs, TimeUnit.MILLISECONDS); None }
    )
    val keys    = OidcBearerAuthenticator.tenantJwksRetriever(slow)
    val started = System.nanoTime()
    try
      an[IOException] should be thrownBy keys.retrieveResource(
        URI.create("https://idp.example.com/keys").toURL
      )
      (System.nanoTime() - started) / 1000000L should (be >= BoundedHttp.JwksTimeoutMs - 500 and
        be < 2 * BoundedHttp.JwksTimeoutMs)
    finally answered.countDown()

  it should "stop after 5 redirects" in
    redirecting { (base, paths) =>
      an[IOException] should be thrownBy read("127.0.0.1", s"$base/loop")
      paths.size shouldBe 6
    }

  // ----- which per-tenant authenticators read their keys through it -----

  "TenantOidcRegistry" should "read the key sets of keycloak and aws through the tenant retriever" in:
    val asked                        = new ConcurrentLinkedQueue[String]
    val recording: ResourceRetriever = url =>
      asked.add(url.toString)
      new Resource(Jwks, "application/json")
    val token = ai.starlake.quack.security.JwtTestSigner.mint(Map("sub" -> "a"), issuer = "i")

    def authenticate(provider: String, config: Map[String, String]): Unit =
      val tenant = Tenant("t", "t", authProvider = provider, authConfig = config)
      new TenantOidcRegistry(_ => Some(tenant), "role", recording)
        .forTenant("t")
        .foreach(_.authenticate(token))

    authenticate(
      "keycloak",
      Map("baseUrl" -> "http://10.0.0.1", "realm" -> "r", "clientId" -> "c")
    )
    authenticate(
      "aws",
      Map("region" -> "x@10.0.0.2/", "userPoolId" -> "p", "clientId" -> "c")
    )

    val urls = asked.asScala.toList.distinct
    urls.map(URI.create(_).getHost) shouldBe List("10.0.0.1", "10.0.0.2")
    urls.foreach(url => guard().check(url).isLeft shouldBe true)
