package ai.starlake.quack.ondemand.exports

import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}

class S3ExportObjectStoreSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll:

  private var weed: WeedStore.Running = null

  override def beforeAll(): Unit =
    if WeedStore.bin.isDefined then
      weed = WeedStore.start()
      weed.createBucket("exports")

  override def afterAll(): Unit = if weed != null then weed.stop()

  override def withFixture(test: NoArgTest): org.scalatest.Outcome =
    if WeedStore.bin.isEmpty then
      org.scalatest.Canceled("no weed: set QOD_DEMO_WEED_BIN or put one on PATH")
    else super.withFixture(test)

  private def bytes(n: Int, fill: Char) = Array.fill(n)(fill.toByte)

  "S3ExportObjectStore" should "publish an upload of two parts, readable through its link" in {
    val s = new S3ExportObjectStore(weed.destination("exports", "a/"))
    try
      val key = "a/x.csv"
      val id  = s.start(key).toOption.get
      val p1  = s.part(key, id, 1, bytes(5 * 1024 * 1024, 'a'), 5 * 1024 * 1024).toOption.get
      val p2  = s.part(key, id, 2, bytes(10, 'b'), 3).toOption.get
      weed.keys("exports", "a/") shouldBe Nil
      s.complete(key, id, List(p1, p2)) shouldBe Right(())
      weed.keys("exports", "a/") shouldBe List(key)
      val got = HttpClient
        .newHttpClient()
        .send(
          HttpRequest.newBuilder(URI.create(s.link(key, 60))).build(),
          HttpResponse.BodyHandlers.ofByteArray()
        )
      got.statusCode() shouldBe 200
      got.body().length shouldBe 5 * 1024 * 1024 + 3
      got.body().takeRight(3).map(_.toChar).mkString shouldBe "bbb"
    finally s.close()
  }

  it should "leave nothing after an abort" in {
    val s = new S3ExportObjectStore(weed.destination("exports", "b/"))
    try
      val id = s.start("b/y.csv").toOption.get
      s.part("b/y.csv", id, 1, bytes(10, 'a'), 10).isRight shouldBe true
      s.abort("b/y.csv", id) shouldBe Right(())
      weed.keys("exports", "b/") shouldBe Nil
    finally s.close()
  }

  it should "prove good keys and answer a refusal with its status only" in {
    val good = new S3ExportObjectStore(weed.destination("exports", "c/"))
    val bad  = new S3ExportObjectStore(weed.destination("exports", "c/", secret = "wrong-secret"))
    try
      ExportObjectStore.probe(good, "c/") shouldBe Right(())
      weed.keys("exports", "c/") shouldBe Nil
      val refused = ExportObjectStore.probe(bad, "c/")
      refused.left.map(_.transient) shouldBe Left(false)
      refused.left.map(_.status.exists(s => s == 403 || s == 400)) shouldBe Left(true)
      refused.left.map(_.text).left.toOption.get should not include "wrong-secret"
    finally
      good.close()
      bad.close()
  }

  it should "call a missing store transient" in {
    val s = new S3ExportObjectStore(
      weed.destination("exports", "d/").copy(endpoint = Some("http://127.0.0.1:1"))
    )
    try s.start("d/z.csv").left.map(_.transient) shouldBe Left(true)
    finally s.close()
  }
