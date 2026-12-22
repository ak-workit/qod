package ai.starlake.quack.mcp.oauth

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import io.circe.parser.parse
import org.http4s.{Response, Status}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

class OAuthAnswersSpec extends AnyFlatSpec with Matchers:

  private def body(r: Response[IO]) = parse(r.as[String].unsafeRunSync()).toOption.get.hcursor

  private def header(r: Response[IO], name: String): Option[String] =
    r.headers.get(CIString(name)).map(_.head.value)

  "an error" should "be RFC 6749 5.2 JSON with its fixed description, never cached" in {
    val r = OAuthAnswers.error(OAuthError.InvalidGrant)
    r.status shouldBe Status.BadRequest
    body(r).get[String]("error") shouldBe Right("invalid_grant")
    body(r).get[String]("error_description") shouldBe
      Right("the authorization code or refresh token is invalid, expired or revoked")
    header(r, "Cache-Control") shouldBe Some("no-store")
    header(r, "Pragma") shouldBe Some("no-cache")
    header(r, "Connection") shouldBe None
  }

  it should "name a missing parameter from the endpoint's own list" in {
    body(OAuthAnswers.error(OAuthError.Missing("code_verifier")))
      .get[String]("error_description") shouldBe Right("the request has no code_verifier")
  }

  it should "answer invalid_client with 401, and close the connection when the body is unread" in {
    OAuthAnswers.error(OAuthError.InvalidClient).status shouldBe Status.Unauthorized
    OAuthAnswers.error(OAuthError.Chunked).status shouldBe Status.LengthRequired
    List(OAuthError.Chunked, OAuthError.NotForm, OAuthError.TooLarge, OAuthError.TimedOut)
      .map(e => header(OAuthAnswers.error(e), "Connection")) shouldBe List.fill(4)(Some("close"))
  }

  "tokens" should "answer RFC 6749 5.1's four fields, never cached" in {
    val r = OAuthAnswers.tokens(IssuedTokens("qod_oat_a", "qod_ort_r", 3600L))
    r.status shouldBe Status.Ok
    body(r).get[String]("access_token") shouldBe Right("qod_oat_a")
    body(r).get[String]("token_type") shouldBe Right("Bearer")
    body(r).get[Long]("expires_in") shouldBe Right(3600L)
    body(r).get[String]("refresh_token") shouldBe Right("qod_ort_r")
    header(r, "Cache-Control") shouldBe Some("no-store")
  }

  "revoked" should "be a 200 with no body, never cached" in {
    OAuthAnswers.revoked.status shouldBe Status.Ok
    OAuthAnswers.revoked.as[String].unsafeRunSync() shouldBe ""
    header(OAuthAnswers.revoked, "Cache-Control") shouldBe Some("no-store")
  }
