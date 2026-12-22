package ai.starlake.quack.edge

import com.sun.net.httpserver.HttpServer
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.{InetSocketAddress, URI}
import java.net.http.HttpRequest
import java.nio.charset.StandardCharsets.UTF_8
import java.util.concurrent.atomic.AtomicBoolean

/** `BoundedHttp.fetch` (issue #496): the answer with its content type, the cap and the busy pool
  * typed so that a caller can show them, and a redirect answered as it is: following one would
  * reach an address the caller never checked.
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

  it should "answer a redirect as it is, never following it" in {
    val followed = new AtomicBoolean(false)
    val server   = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0)
    val base     = s"http://127.0.0.1:${server.getAddress.getPort}"
    server.createContext(
      "/doc",
      ex => {
        ex.getResponseHeaders.add("Location", s"$base/internal")
        ex.sendResponseHeaders(302, -1)
        ex.close()
      }
    )
    server.createContext(
      "/internal",
      ex => {
        followed.set(true)
        ex.sendResponseHeaders(200, -1)
        ex.close()
      }
    )
    server.start()
    try
      BoundedHttp
        .fetch(request(s"$base/doc"), 1024, 5000, "test", new BoundedHttp.Exchanges(4))
        .map(_.status) shouldBe Right(302)
      followed.get shouldBe false
    finally server.stop(0)
  }

  it should "answer a full pool as busy, with nothing sent" in {
    val exchanges = new BoundedHttp.Exchanges(4)
    val held      = exchanges.drain()
    // Port 1 refuses connections: an exchange started there would answer Failed, not Busy.
    try
      BoundedHttp.fetch(request("http://127.0.0.1:1/doc"), 1024, 2000, "test", exchanges) shouldBe
        Left(BoundedHttp.Unanswered.Busy)
    finally exchanges.give(held)
  }
