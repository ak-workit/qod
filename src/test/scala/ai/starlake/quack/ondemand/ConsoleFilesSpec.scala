package ai.starlake.quack.ondemand

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.http4s.*
import org.http4s.implicits.*
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

import java.io.ByteArrayInputStream
import java.util.zip.GZIPInputStream

/** The console's files as the manager serves them, over the build on the classpath. */
class ConsoleFilesSpec extends AnyFlatSpec with Matchers:

  private val routes = ConsoleFiles.routes.orNotFound

  private def get(path: String, headers: (String, String)*): Response[IO] =
    routes
      .run(
        Request[IO](uri = Uri.unsafeFromString(path)).withHeaders(
          Headers(headers.toList.map((k, v) => Header.Raw(CIString(k), v)))
        )
      )
      .unsafeRunSync()

  private def body(r: Response[IO]): Array[Byte] = r.body.compile.to(Array).unsafeRunSync()

  private def header(r: Response[IO], name: String): Option[String] =
    r.headers.get(CIString(name)).map(_.head.value)

  private def unzipped(bytes: Array[Byte]): Array[Byte] =
    new GZIPInputStream(new ByteArrayInputStream(bytes)).readAllBytes()

  private val gzip = "Accept-Encoding" -> "gzip, deflate, br"

  private lazy val page: String = new String(body(get("/ui/")), "UTF-8")

  /** What the page makes a browser load before it shows anything. */
  private lazy val firstLoad: List[String] =
    raw"""(?:src|href)="(/ui/assets/[^"]+)"""".r.findAllMatchIn(page).map(_.group(1)).toList

  "the console's scripts" should "go compressed to a browser that takes it" in:
    firstLoad.count(_.endsWith(".js")) should be >= 1
    firstLoad.count(_.endsWith(".css")) shouldBe 1
    firstLoad.foreach { path =>
      withClue(path) {
        val (plain, zipped) = (get(path), get(path, gzip))
        zipped.status shouldBe Status.Ok
        header(plain, "Content-Encoding") shouldBe None
        header(zipped, "Content-Encoding") shouldBe Some("gzip")
        header(zipped, "Content-Type") shouldBe header(plain, "Content-Type")
        // A shared cache must not hand one browser the other's form.
        header(plain, "Vary") shouldBe Some("Accept-Encoding")
        header(zipped, "Vary") shouldBe Some("Accept-Encoding")
        unzipped(body(zipped)).toSeq shouldBe body(plain).toSeq
      }
    }

  it should "be kept for good by a browser, as their names change with their content" in:
    firstLoad.foreach { path =>
      header(get(path), "Cache-Control") shouldBe Some("public, max-age=31536000, immutable")
    }

  it should "stay small on a first visit: a page's own code comes with the page" in:
    val sent = body(get("/ui/", gzip)).length + firstLoad.map(p => body(get(p, gzip)).length).sum
    info(s"$sent bytes for ${firstLoad.size + 1} files")
    sent should be < 100_000

  it should "be a 404 when this build does not have them, never the page" in:
    val r = get("/ui/assets/index-00000000.js", gzip)
    r.status shouldBe Status.NotFound
    header(r, "Cache-Control") shouldBe Some("no-store")
    body(r) shouldBe empty

  "the console's page" should "answer every route of the console, and be asked for again each time" in:
    List("/ui", "/ui/", "/ui/index.html", "/ui/all/dashboard", "/ui/t/acme/pools/lake/bi").foreach {
      path =>
        withClue(path) {
          val r = get(path)
          r.status shouldBe Status.Ok
          header(r, "Content-Type").getOrElse("") should startWith("text/html")
          header(r, "Cache-Control") shouldBe Some("no-cache")
          new String(body(r), "UTF-8") shouldBe page
        }
    }

  it should "be sent whole to a browser that holds one of a later build" in:
    // A jar's files carry the jar's date: after a downgrade, a 304 would keep a page whose scripts
    // are gone.
    val r = get("/ui/", "If-Modified-Since" -> "Fri, 01 Jan 2100 00:00:00 GMT")
    r.status shouldBe Status.Ok
    new String(body(r), "UTF-8") shouldBe page

  "the console's other files" should "be served as themselves" in:
    val r = get("/ui/mark-dark.svg")
    r.status shouldBe Status.Ok
    header(r, "Content-Type") shouldBe Some("image/svg+xml")
    header(r, "Cache-Control") shouldBe Some("no-cache")
