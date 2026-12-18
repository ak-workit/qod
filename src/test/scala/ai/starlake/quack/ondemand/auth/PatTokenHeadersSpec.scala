package ai.starlake.quack.ondemand.auth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

class PatTokenHeadersSpec extends AnyFlatSpec with Matchers:

  private val T0 = Instant.parse("2026-12-01T00:00:00Z")

  "PatTokenHeaders.of" should "carry the id and the expiry, and mark an expiring token" in {
    val t = PatTokenLife("pat-1", T0, Some(T0.plusSeconds(7 * 86400)))
    PatTokenHeaders.of(t, T0.plusSeconds(86400)) shouldBe List(
      "X-QoD-Token-Id"      -> "pat-1",
      "X-QoD-Token-Expires" -> "2026-12-08T00:00:00Z"
    )
    PatTokenHeaders.of(t, T0.plusSeconds(6 * 86400)) shouldBe List(
      "X-QoD-Token-Id"       -> "pat-1",
      "X-QoD-Token-Expires"  -> "2026-12-08T00:00:00Z",
      "X-QoD-Token-Expiring" -> "1"
    )
  }

  it should "carry the id alone for a token that never expires" in {
    PatTokenHeaders.of(PatTokenLife("pat-2", T0, None), T0) shouldBe List(
      "X-QoD-Token-Id" -> "pat-2"
    )
  }
