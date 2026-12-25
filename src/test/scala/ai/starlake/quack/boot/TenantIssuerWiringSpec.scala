package ai.starlake.quack.boot

import ai.starlake.quack.{Main, ManagerConfig}
import ai.starlake.quack.edge.BoundedHttp
import ai.starlake.quack.edge.auth.{
  LocalIdp,
  OidcScope,
  OidcSsoError,
  OidcSsoService,
  TenantIssuerGuard
}
import ai.starlake.quack.edge.config.AuthenticationConfig
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import ai.starlake.quack.security.JwtTestSigner
import ch.qos.logback.classic.Level
import io.circe.Json
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import pureconfig.ConfigSource

import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import scala.jdk.CollectionConverters.*

/** [[ManagementAuthWiring.build]] against a stub IdP on loopback. `127.0.0.1` listed stands for a
  * host a tenant may use, `localhost` (never listed here) for an internal one.
  */
class TenantIssuerWiringSpec extends AnyFlatSpec with Matchers:
  import Main.given

  private def managerConfig(issuer: String): ManagerConfig =
    ConfigSource
      .string(
        s"""quack-on-demand.auth.management {
           |  identitySource = "oidc"
           |  sessionJwtSecret = "tenant-issuer-wiring-secret-0123456789"
           |  publicBaseUrl = "https://qod.example.com"
           |  oidc { issuerUrl = "$issuer", clientId = "app", clientSecret = "" }
           |}""".stripMargin
      )
      .withFallback(ConfigSource.default)
      .at("quack-on-demand")
      .loadOrThrow[ManagerConfig]

  private def document(issuer: String, token: String, jwks: String): String =
    Json
      .obj(
        List(
          "issuer"                 -> issuer,
          "authorization_endpoint" -> s"$issuer/auth",
          "token_endpoint"         -> token,
          "jwks_uri"               -> jwks
        ).map((k, v) => k -> Json.fromString(v))*
      )
      .noSpaces

  private def service(privateHosts: String, tenantIssuer: String, system: String = "") =
    val tenant = Tenant(
      "acme",
      "acme",
      authProvider = "keycloak",
      authConfig = Map("issuerUrl" -> tenantIssuer, "clientId" -> "app"),
      authClientSecret = Some("s3cret")
    )
    ManagementAuthWiring
      .build(
        managerConfig(system),
        AuthenticationConfig.disabled.copy(privateIssuerHosts = privateHosts),
        id => Option.when(id == "acme")(tenant)
      )
      .oidcSso
      .getOrElse(fail("no SSO service"))

  /** A whole sign-in of `scope`, the token answer carrying the nonce of the start. */
  private def signIn(sso: OidcSsoService, scope: OidcScope, idp: LocalIdp, issuer: String) =
    sso.startAuth(scope, "/ui/", "seed").flatMap { started =>
      val nonce = java.net.URLDecoder.decode(
        """[?&]nonce=([^&]+)""".r
          .findFirstMatchIn(started.redirectLocation)
          .map(_.group(1))
          .getOrElse(fail("no nonce")),
        StandardCharsets.UTF_8
      )
      val idToken = JwtTestSigner.mint(
        Map("sub" -> "alice", "nonce" -> nonce),
        issuer = issuer,
        audience = Some("app")
      )
      idp.serve("/t/token", 200, s"""{"id_token":"$idToken"}""")
      sso
        .completeAuth(
          "code",
          started.stateParam,
          started.stateCookieValue,
          System.currentTimeMillis()
        )
        .map(_.profile.username)
    }

  private def withIdp(test: (LocalIdp, String, String) => Any): Unit =
    val idp = new LocalIdp
    try
      idp.serve("/t/jwks", 200, JwtTestSigner.jwksJson().noSpaces)
      val listed = s"${idp.base}/t"
      test(idp, listed, listed.replace("127.0.0.1", "localhost"))
      ()
    finally idp.close()

  private def paths(idp: LocalIdp): List[String] = idp.requests.asScala.map(_._1).toList

  private val Discovery = "/t/.well-known/openid-configuration"

  "A tenant's sign-in" should "not ask an internal issuer, and say only that discovery failed" in
    withIdp { (idp, issuer, _) =>
      idp.serve(Discovery, 200, document(issuer, s"$issuer/token", s"$issuer/jwks"))
      val (result, events) = LogCapture.logged(classOf[TenantIssuerGuard].getName) {
        service("", issuer).startAuth(OidcScope.Tenant("acme"), "/ui/", "seed")
      }
      result shouldBe Left(OidcSsoError.DiscoveryFailed)
      paths(idp) shouldBe empty
      // At ERROR, the one level the shipped logback.xml shows.
      events.map(_.getLevel) shouldBe List(Level.ERROR)
      events.head.getFormattedMessage should include("127.0.0.1")
      events.head.getFormattedMessage should include("QOD_AUTH_PRIVATE_ISSUER_HOSTS")
    }

  // A lookup lasts as long as the DNS server of the tenant's name likes: it needs a permit too.
  it should "not look a host up when no identity provider exchange is free" in {
    val looked = new AtomicInteger
    val guard  = new TenantIssuerGuard("", _ => { looked.incrementAndGet(); None })
    val none   = new BoundedHttp.Exchanges(0)
    val url    = "https://idp.example.com/x"
    ManagementAuthWiring.tenantDiscoveryGet(guard, url, none) shouldBe Left(BoundedHttp.Busy)
    ManagementAuthWiring.tenantTokenExchange(guard, url, "f", none) shouldBe
      Left(BoundedHttp.TokenEndpointFailed)
    looked.get shouldBe 0
    val one = new BoundedHttp.Exchanges(1)
    ManagementAuthWiring.tenantDiscoveryGet(guard, url, one) shouldBe
      Left(ManagementAuthWiring.DiscoveryUnavailable)
    ManagementAuthWiring.tenantTokenExchange(guard, url, "f", one) shouldBe
      Left(BoundedHttp.TokenEndpointFailed)
    looked.get shouldBe 2
  }

  it should "work against a listed internal issuer" in
    withIdp { (idp, issuer, _) =>
      idp.serve(Discovery, 200, document(issuer, s"$issuer/token", s"$issuer/jwks"))
      val sso = service("127.0.0.1", issuer)
      signIn(sso, OidcScope.Tenant("acme"), idp, issuer) shouldBe Right("alice")
      paths(idp).sorted shouldBe List(Discovery, "/t/jwks", "/t/token")
    }

  it should "not post the code and secret to an internal token_endpoint" in
    withIdp { (idp, issuer, internal) =>
      idp.serve(Discovery, 200, document(issuer, s"$internal/token", s"$issuer/jwks"))
      val sso = service("127.0.0.1", issuer)
      signIn(sso, OidcScope.Tenant("acme"), idp, issuer) shouldBe Left(OidcSsoError.IdpError)
      paths(idp) shouldBe List(Discovery)
    }

  it should "not read an internal jwks_uri" in
    withIdp { (idp, issuer, internal) =>
      idp.serve(Discovery, 200, document(issuer, s"$issuer/token", s"$internal/jwks"))
      val sso = service("127.0.0.1", issuer)
      signIn(sso, OidcScope.Tenant("acme"), idp, issuer) shouldBe Left(OidcSsoError.IdpError)
      paths(idp) shouldBe List(Discovery, "/t/token")
    }

  "The operator's internal issuer" should "sign in with nothing listed, a tenant refused for it or not" in
    withIdp { (idp, issuer, _) =>
      idp.serve(Discovery, 200, document(issuer, s"$issuer/token", s"$issuer/jwks"))
      val sso = service("", issuer, system = issuer)
      sso.startAuth(OidcScope.Tenant("acme"), "/ui/", "seed") shouldBe
        Left(OidcSsoError.DiscoveryFailed)
      signIn(sso, OidcScope.System, idp, issuer) shouldBe Right("alice")
      // And the document the operator's login cached is not the tenant's.
      sso.startAuth(OidcScope.Tenant("acme"), "/ui/", "seed") shouldBe
        Left(OidcSsoError.DiscoveryFailed)
    }
