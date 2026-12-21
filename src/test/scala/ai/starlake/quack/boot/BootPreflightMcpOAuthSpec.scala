package ai.starlake.quack.boot

import ai.starlake.quack.{McpConfig, McpOAuthConfig}
import org.scalatest.EitherValues
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class BootPreflightMcpOAuthSpec extends AnyFlatSpec with Matchers with EitherValues:

  private val On = McpConfig(oauth = McpOAuthConfig(enabled = true))

  "checkMcpOAuth" should "pass while OAuth is off, whatever the base URL" in {
    BootPreflight.checkMcpOAuth(McpConfig(), "") shouldBe Right(())
  }

  it should "pass with OAuth on and an https origin" in {
    BootPreflight.checkMcpOAuth(On, "https://qod.example.com") shouldBe Right(())
  }

  it should "refuse OAuth on with no public base URL, naming the setting" in {
    BootPreflight.checkMcpOAuth(On, "").left.value should include(
      "QOD_MGMT_PUBLIC_BASE_URL"
    )
  }
