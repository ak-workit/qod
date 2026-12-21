package ai.starlake.quack.mcp.oauth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class OAuthTokensSpec extends AnyFlatSpec with Matchers:

  "mint" should "give 32 random bytes in base64url behind the prefix" in {
    val a = OAuthTokens.mint(OAuthTokens.AccessPrefix)
    a should startWith("qod_oat_")
    a.length shouldBe "qod_oat_".length + 43
    a.drop(8).forall(c => c.isLetterOrDigit || c == '-' || c == '_') shouldBe true
    OAuthTokens.mint(OAuthTokens.AccessPrefix) should not be a
  }

  "hash" should "be the SHA-256 in hex PATs are stored as" in {
    OAuthTokens.hash("abc") shouldBe
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  }

  "isOAuthValue" should "read the three prefixes, and only at the start" in {
    List("qod_oat_x", "qod_ort_x", "qod_oac_x").map(OAuthTokens.isOAuthValue) shouldBe
      List(true, true, true)
    List("qod_pat_x", "pw-qod_oat_x", "").map(OAuthTokens.isOAuthValue) shouldBe
      List(false, false, false)
  }

  "IssuedTokens" should "never print either token" in {
    val shown = IssuedTokens("qod_oat_secretA", "qod_ort_secretR", 3600L).toString
    shown should (not include "qod_oat_secretA" and not include "qod_ort_secretR")
  }
