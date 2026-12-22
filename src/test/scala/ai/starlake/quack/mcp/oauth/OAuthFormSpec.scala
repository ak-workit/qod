package ai.starlake.quack.mcp.oauth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.charset.StandardCharsets.US_ASCII

class OAuthFormSpec extends AnyFlatSpec with Matchers:

  import OAuthForm.Refusal

  private def parse(s: String) = OAuthForm.parse(s.getBytes(US_ASCII))

  "parse" should "decode percent escapes and '+' as a space" in {
    parse("grant_type=refresh_token&redirect_uri=https%3A%2F%2Fa.example%2Fcb&n=a+b") shouldBe
      Right(
        Map(
          "grant_type"   -> "refresh_token",
          "redirect_uri" -> "https://a.example/cb",
          "n"            -> "a b"
        )
      )
  }

  it should "read a parameter with no value as left out (RFC 6749 3.1), and skip empty pairs" in {
    parse("a=&b=2&&c") shouldBe Right(Map("b" -> "2"))
    parse("") shouldBe Right(Map.empty)
  }

  it should "refuse a parameter sent twice, with or without a value" in {
    parse("a=1&a=2") shouldBe Left(Refusal.Duplicate)
    parse("a=&a=2") shouldBe Left(Refusal.Duplicate)
  }

  it should "compare names as decoded, so an escaped repeat is a duplicate" in {
    parse("a=1&%61=2") shouldBe Left(Refusal.Duplicate)
  }

  it should "refuse broken escapes, bad UTF-8, control characters, raw non-ASCII and no key" in {
    List("a=%zz", "a=%4", "a=%ff", "a=%00", "=1", "a=%0A").foreach(s =>
      withClue(s)(parse(s) shouldBe Left(Refusal.Malformed))
    )
    OAuthForm.parse("a=é".getBytes("UTF-8")) shouldBe Left(Refusal.Malformed)
  }

  it should "refuse a raw DEL byte and a decoded C1 control character" in {
    OAuthForm.parse(Array[Byte]('a', '=', 'x', 0x7f)) shouldBe Left(Refusal.Malformed)
    parse("a=%C2%85") shouldBe Left(Refusal.Malformed)
  }

  it should "read UTF-8 escapes" in {
    parse("name=%C3%A9") shouldBe Right(Map("name" -> "é"))
  }

  it should "refuse more parameters than it reads" in {
    parse((1 to 33).map(i => s"p$i=1").mkString("&")) shouldBe Left(Refusal.TooMany)
    parse((1 to 32).map(i => s"p$i=1").mkString("&")).map(_.size) shouldBe Right(32)
  }
