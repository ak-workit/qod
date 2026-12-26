package ai.starlake.quack.edge.auth

import ai.starlake.quack.ManagementOidcConfig
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.secrets.SecretRefResolver
import org.scalatest.EitherValues
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.charset.StandardCharsets.UTF_8

/** The MCP OAuth request in the OIDC state (issue #496, step 5a): signed with the state, read back
  * by the callback, never together with a driver handoff, and states signed before still verify.
  */
class OidcMcpHandoffSpec extends AnyFlatSpec with Matchers with EitherValues:

  private val codec = new OidcStateCodec("test-secret", 600_000L)
  private val now   = System.currentTimeMillis()
  private val blob  = "eyJhIjoxfQ.c2lnbmF0dXJl"

  private def claims(handoff: Option[String] = None, mcp: Option[String] = None) =
    OidcStateClaims("tenant", Some("sso"), "n", "/ui/", now, handoff, mcp)

  "the state" should "carry the MCP request and read it back" in {
    codec.verify(codec.sign(claims(mcp = Some(blob))), now).value.mcpRequest shouldBe Some(blob)
    codec.verify(codec.sign(claims(mcp = Some(blob))), now).value.handoff shouldBe None
  }

  it should "never carry a driver handoff and an MCP request together" in {
    an[IllegalArgumentException] should be thrownBy
      codec.sign(claims(handoff = Some("h"), mcp = Some(blob)))
  }

  it should "still read a state with no seventh field, with or without a handoff" in {
    val plain = codec.verify(codec.sign(claims()), now).value
    (plain.handoff, plain.mcpRequest) shouldBe (None, None)
    val driver = codec.verify(codec.sign(claims(handoff = Some("h"))), now).value
    (driver.handoff, driver.mcpRequest) shouldBe (Some("h"), None)
  }

  it should "refuse a state whose MCP request was changed" in {
    val Array(body, sig) = codec.sign(claims(mcp = Some(blob))).split('.')
    val payload          = new String(java.util.Base64.getUrlDecoder.decode(body), UTF_8)
    val forged           = payload.dropRight(4) + "AAAA"
    val forgedBody       =
      java.util.Base64.getUrlEncoder.withoutPadding().encodeToString(forged.getBytes(UTF_8))
    codec.verify(s"$forgedBody.$sig", now).isLeft shouldBe true
  }

  private val discovery = new OidcDiscovery(httpGet = {
    case "https://idp.example.com/.well-known/openid-configuration" =>
      Right(
        """{"issuer":"https://idp.example.com","authorization_endpoint":"https://idp.example.com/authorize",""" +
          """"token_endpoint":"https://idp.example.com/token","jwks_uri":"https://idp.example.com/jwks"}"""
      )
    case other => Left(s"unexpected $other")
  })

  private val resolver = new OidcEndpointResolver(
    loadTenant = {
      case "sso" =>
        Some(
          Tenant(
            id = "sso",
            displayName = "SSO",
            authProvider = "keycloak",
            authConfig = Map(
              "issuerUrl"       -> "https://idp.example.com",
              "clientId"        -> "sso-app",
              "clientSecretRef" -> "env:SSO"
            )
          )
        )
      case _ => None
    },
    secrets = new SecretRefResolver:
      def resolve(ref: String) = Right("resolved")
    ,
    discovery = discovery,
    tenantDiscovery = discovery
  )

  private def service(seed: String) =
    new OidcSsoService(
      resolver = resolver,
      mgmt = ManagementOidcConfig("https://idp.example.com", "sys-app", "sys-secret", "openid"),
      codec = codec,
      roleClaim = "role",
      publicBaseUrlOf = () => "https://qod.example.com",
      httpExchange = (_, _) => Right("""{"id_token":"x"}"""),
      tenantHttpExchange = (_, _) => Right("""{"id_token":"x"}"""),
      buildValidator = _ =>
        new OidcBearerAuthenticator("oidc", "https://idp.example.com/jwks", "", "", "role"):
          override def authenticate(token: String) =
            Right(
              AuthenticatedProfile(
                "carol",
                "user",
                Set.empty,
                Map("nonce" -> codec.genNonce(seed)),
                "oidc"
              )
            )
      ,
      nowMillis = () => now
    )

  "OidcSsoService" should "carry the MCP request from the start to the callback" in {
    val svc   = service("seed-1")
    val start =
      svc.startAuth(OidcScope.Tenant("sso"), "/ui/", "seed-1", mcpRequest = Some(blob)).value
    val state = start.stateParam
    svc.mcpRequestOf(state, now) shouldBe Some(blob)
    val done = svc.completeAuth("code", state, start.stateCookieValue, now).value
    done.mcpRequest shouldBe Some(blob)
    done.handoff shouldBe None
    done.scope shouldBe OidcScope.Tenant("sso")
  }

  it should "keep the state cookie under 4000 characters with a blob at its cap" in {
    // The longest tenant id (128), a nonce and a blob at its cap; the cookie is
    // `<state>::<43-character verifier>`.
    val state = codec.sign(
      OidcStateClaims("tenant", Some("t" * 128), "n" * 43, "/ui/", now, None, Some("a" * 1536))
    )
    (state.length + 2 + 43) should be < 4000
  }

  "mcpRequestOf" should "answer nothing for a state it did not sign" in {
    service("s").mcpRequestOf("garbage", now) shouldBe None
  }
