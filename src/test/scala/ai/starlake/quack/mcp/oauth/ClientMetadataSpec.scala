package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.BoundedHttp
import com.github.benmanes.caffeine.cache.Ticker
import org.scalatest.EitherValues
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.InetAddress

/** A client metadata document (issue #496): the parser's rules and the fetcher's address check,
  * caches and failures. Errors name the rule, never the document's content.
  */
class ClientMetadataSpec extends AnyFlatSpec with Matchers with EitherValues:

  private val Client   = "https://claude.ai/oauth/mcp-oauth-client-metadata"
  private val Redirect = "https://claude.ai/api/mcp/auth_callback"
  private val Doc      =
    s"""{"client_id":"$Client","client_name":"Claude","redirect_uris":["$Redirect"],""" +
      """"token_endpoint_auth_method":"none"}"""

  "ClientMetadata.parse" should "read the client's own document" in {
    ClientMetadata.parse(Client, Doc).value shouldBe
      ClientMetadata(Client, List(Redirect), Some("Claude"))
  }

  it should "take a document with no client name and no auth method" in {
    val doc = s"""{"client_id":"$Client","redirect_uris":["$Redirect"]}"""
    ClientMetadata.parse(Client, doc).value.clientName shouldBe None
  }

  it should "take a client whose auth methods list names none, whatever method it declares" in {
    // ChatGPT's document: private_key_jwt as its method, none among the methods it supports.
    val doc =
      s"""{"client_id":"$Client","redirect_uris":["$Redirect"],""" +
        """"token_endpoint_auth_method":"private_key_jwt",""" +
        """"token_endpoint_auth_methods_supported":["none","private_key_jwt"]}"""
    ClientMetadata.parse(Client, doc).value.redirectUris shouldBe List(Redirect)
  }

  it should "read the auth methods list before the declared method" in {
    val doc =
      s"""{"client_id":"$Client","redirect_uris":["$Redirect"],""" +
        """"token_endpoint_auth_method":"none","token_endpoint_auth_methods_supported":["private_key_jwt"]}"""
    ClientMetadata.parse(Client, doc).left.value shouldBe ClientMetadata.BadAuthMethod
  }

  it should "refuse each broken rule by its name, never quoting the document" in
    List(
      "[1]"                     -> "not a JSON object",
      "{"                       -> "not a JSON object",
      ("[" * 300) + ("]" * 300) -> "not a JSON object",
      s"""{"client_id":"https://evil.example.com/x","redirect_uris":["$Redirect"]}""" ->
        "client_id",
      s"""{"client_id":"$Client"}"""                                   -> "redirect_uris",
      s"""{"client_id":"$Client","redirect_uris":[]}"""                -> "redirect_uris",
      s"""{"client_id":"$Client","redirect_uris":["relative/path"]}""" -> "redirect_uris",
      s"""{"client_id":"$Client","redirect_uris":[42]}"""              -> "redirect_uris",
      s"""{"client_id":"$Client","redirect_uris":["$Redirect"],"token_endpoint_auth_method":"client_secret_basic"}""" ->
        "token_endpoint_auth_method",
      s"""{"client_id":"$Client","redirect_uris":["$Redirect"],"token_endpoint_auth_methods_supported":["private_key_jwt"]}""" ->
        "token_endpoint_auth_methods_supported",
      s"""{"client_id":"$Client","redirect_uris":["$Redirect"],"token_endpoint_auth_methods_supported":[]}""" ->
        "token_endpoint_auth_methods_supported",
      s"""{"client_id":"$Client","redirect_uris":["$Redirect"],"token_endpoint_auth_methods_supported":"none"}""" ->
        "token_endpoint_auth_methods_supported",
      s"""{"client_id":"$Client","redirect_uris":["$Redirect"],"token_endpoint_auth_methods_supported":null}""" ->
        "token_endpoint_auth_methods_supported"
    ).foreach { case (doc, rule) =>
      withClue(s"$doc: ") {
        val err = ClientMetadata.parse(Client, doc).left.value
        err should include(rule)
        err should not include "evil"
        err should not include "relative"
      }
    }

  private final class FakeTicker extends Ticker:
    @volatile var nanos: Long        = 0L
    def read(): Long                 = nanos
    def advance(seconds: Long): Unit = nanos += seconds * 1_000_000_000L

  private def answer(status: Int = 200, ct: String = "application/json", body: String = Doc) =
    Right(BoundedHttp.Answer(status, Some(ct), body))

  private final class Fx(
      addresses: List[String] = List("160.79.104.10"),
      reply: () => Either[BoundedHttp.Unanswered, BoundedHttp.Answer] = () => answer()
  ):
    val ticker  = new FakeTicker
    var fetches = 0
    val fetcher = new ClientMetadataFetcher(
      resolve = _ => Some(addresses.map(InetAddress.getByName)),
      get = _ => { fetches += 1; reply() },
      ticker = ticker
    )

  "ClientMetadataFetcher.of" should "fetch once and serve the document for 5 minutes" in {
    val fx = new Fx()
    fx.fetcher.of(Client).value.redirectUris shouldBe List(Redirect)
    fx.fetcher.of(Client).value.redirectUris shouldBe List(Redirect)
    fx.fetches shouldBe 1
    fx.ticker.advance(301)
    fx.fetcher.of(Client)
    fx.fetches shouldBe 2
  }

  it should "never fetch from a host that resolves to a non-public address" in {
    val fx = new Fx(addresses = List("160.79.104.10", "10.0.0.5"))
    fx.fetcher.of(Client).left.value should include("not public")
    fx.fetches shouldBe 0
  }

  it should "remember a failure for 10 seconds" in {
    val fx = new Fx(reply = () => answer(status = 404))
    fx.fetcher.of(Client).left.value should include("HTTP 404")
    fx.fetcher.of(Client)
    fx.fetches shouldBe 1
    fx.ticker.advance(11)
    fx.fetcher.of(Client)
    fx.fetches shouldBe 2
  }

  it should "not remember a busy pool" in {
    val fx = new Fx(reply = () => Left(BoundedHttp.Unanswered.Busy))
    fx.fetcher.of(Client).left.value should include("retry")
    fx.fetcher.of(Client)
    fx.fetches shouldBe 2
  }

  it should "take application/json with parameters and refuse any other type" in {
    new Fx(reply = () => answer(ct = "application/json; charset=utf-8")).fetcher
      .of(Client)
      .isRight shouldBe true
    new Fx(reply = () => answer(ct = "text/html")).fetcher.of(Client).left.value should
      include("application/json")
  }

  it should "read a Content-Type made of semicolons, or none, as not JSON, never as an error" in {
    List(";", ";;", " ; charset=utf-8").foreach { ct =>
      withClue(s"'$ct': ") {
        new Fx(reply = () => answer(ct = ct)).fetcher.of(Client).left.value shouldBe
          ClientMetadataFetcher.NotJsonType
      }
    }
    new Fx(reply = () => Right(BoundedHttp.Answer(200, None, Doc))).fetcher
      .of(Client)
      .left
      .value shouldBe ClientMetadataFetcher.NotJsonType
  }

  it should "show a limit's own text and nothing of a failure" in {
    new Fx(reply =
      () => Left(BoundedHttp.Unanswered.Limited("client metadata response exceeds 5 KiB"))
    ).fetcher.of(Client).left.value should include("exceeds 5 KiB")
    new Fx(reply = () => Left(BoundedHttp.Unanswered.Failed)).fetcher.of(Client).left.value shouldBe
      ClientMetadataFetcher.Unreachable
  }

  it should "refuse a host that does not resolve, and a client ID the rule refuses, unfetched" in {
    val none = new ClientMetadataFetcher(_ => None, _ => fail("fetched"), new FakeTicker)
    none.of(Client).left.value should include("does not resolve")
    none.of("https://10.0.0.1/x").left.value should include("client ID")
  }
