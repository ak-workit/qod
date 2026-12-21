package ai.starlake.quack.edge

import com.sun.net.httpserver.HttpServer
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.{InetSocketAddress, URI}
import java.net.http.HttpRequest
import java.nio.charset.StandardCharsets.UTF_8

/** `BoundedHttp.fetch` (issue #496): the answer with its content type, the cap and the busy pool
  * typed so that a caller can show them.
  */
class BoundedHttpFetchSpec extends AnyFlatSpec with Matchers:

  private def withServer(contentType: String, body: String)(test: String => Unit): Unit =
    val server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0)
    server.createContext(
      "/doc",
      ex => {
        val bytes = body.getBytes(UTF_8)
        ex.getResponseHeaders.add("Content-Type", contentType)
        ex.sendResponseHeaders(200, bytes.length.toLong)
        ex.getResponseBody.write(bytes)
        ex.close()
      }
    )
    server.start()
    try test(s"http://127.0.0.1:${server.getAddress.getPort}/doc")
    finally server.stop(0)

  private def request(url: String) = HttpRequest.newBuilder(URI.create(url)).GET().build()

  "BoundedHttp.fetch" should "give the status, the content type and the body" in
    withServer("application/json; charset=utf-8", """{"a":1}""") { url =>
      BoundedHttp.fetch(request(url), 1024, 5000, "test", new BoundedHttp.Exchanges(4)) shouldBe
        Right(BoundedHttp.Answer(200, Some("application/json; charset=utf-8"), """{"a":1}"""))
    }

  it should "answer a body past the cap as its own limit" in
    withServer("application/json", "x" * 2048) { url =>
      BoundedHttp.fetch(request(url), 1024, 5000, "test", new BoundedHttp.Exchanges(4)) match
        case Left(BoundedHttp.Unanswered.Limited(text)) => text should include("exceeds 1 KiB")
        case other                                      => fail(s"expected the cap, got $other")
    }

  it should "answer a refused connection as a failure that carries nothing" in {
    BoundedHttp.fetch(
      request("http://127.0.0.1:1/doc"),
      1024,
      2000,
      "test",
      new BoundedHttp.Exchanges(4)
    ) shouldBe Left(BoundedHttp.Unanswered.Failed)
  }
