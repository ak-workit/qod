package ai.starlake.quack.mcp.oauth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class PkceSpec extends AnyFlatSpec with Matchers:

  // RFC 7636 Appendix B.
  private val Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  private val Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

  "s256" should "match RFC 7636's example" in {
    Pkce.s256(Verifier) shouldBe Challenge
    Pkce.matches(Verifier, Challenge) shouldBe true
  }

  "matches" should "refuse another verifier, the plain method and a malformed verifier" in {
    Pkce.matches(Verifier.reverse, Challenge) shouldBe false
    Pkce.matches(Verifier, Verifier) shouldBe false
    Pkce.matches("a" * 42, Pkce.s256("a" * 42)) shouldBe false
    Pkce.matches("a" * 129, Pkce.s256("a" * 129)) shouldBe false
    Pkce.matches("a" * 42 + "é", Pkce.s256("a" * 42 + "é")) shouldBe false
    Pkce.matches("a" * 42 + "+", Pkce.s256("a" * 42 + "+")) shouldBe false
  }

  "validVerifier" should "take 43 to 128 unreserved characters" in {
    Pkce.validVerifier("a" * 43) shouldBe true
    Pkce.validVerifier("aZ09-._~" * 16) shouldBe true
  }
