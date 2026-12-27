package ai.starlake.quack.ondemand.exports

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class MultipartSinkSpec extends AnyFlatSpec with Matchers:

  private def bytes(s: String) = s.getBytes("UTF-8")

  "MultipartSink" should "upload full parts as they fill and the rest at the end" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    sink.write(bytes("abcdefghij"))
    store.parts(id).map(_._1).toList shouldBe List(1, 2)
    val parts = sink.finish()
    parts.map(_.number) shouldBe List(1, 2, 3)
    store.complete("k", id, parts)
    store.text("k") shouldBe "abcdefghij"
    sink.bytes shouldBe 10
  }

  it should "upload one part for a result that never filled one" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    sink.finish().map(_.number) shouldBe List(1)
  }

  it should "refuse a write past its size limit, uploading nothing more" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 5, partBytes = 4)
    sink.write(bytes("abc"))
    val e = intercept[ExportLimitExceeded](sink.write(bytes("def")))
    e.code shouldBe "too_large"
    store.parts(id) shouldBe empty
  }

  it should "throw the store's failure of a part" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    store.failPart = Some(StoreFailure(Some(503), transient = true))
    val sink = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    intercept[ExportStoreFailed](sink.write(bytes("abcd"))).failure shouldBe
      StoreFailure(Some(503), transient = true)
  }

  it should "say only the store's status in its failure" in {
    val e = new ExportStoreFailed(StoreFailure(Some(403), transient = false))
    e.getMessage shouldBe "the object store answered HTTP 403"
    e.getCause shouldBe null
  }

  it should "take a write that reaches its size limit exactly, with no empty last part" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 8, partBytes = 4)
    sink.write(bytes("abcdefgh"))
    val parts = sink.finish()
    parts.map(_.number) shouldBe List(1, 2)
    store.complete("k", id, parts)
    store.text("k") shouldBe "abcdefgh"
    sink.bytes shouldBe 8
  }

  it should "upload every part but the last at the part size, across writes" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    (1 to 7).foreach(_ => sink.write(bytes("abc")))
    val parts = sink.finish()
    store.parts(id).map(_._2.length).toList shouldBe List(4, 4, 4, 4, 4, 1)
    store.complete("k", id, parts)
    store.text("k") shouldBe "abc" * 7
    sink.bytes shouldBe 21
  }

  it should "write the slice its offset and length name" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    sink.write(bytes("xxabcdefyy"), 2, 6)
    store.complete("k", id, sink.finish())
    store.text("k") shouldBe "abcdef"
    sink.bytes shouldBe 6
  }

  it should "refuse a slice outside its array, writing nothing" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 5, partBytes = 4)
    an[IndexOutOfBoundsException] should be thrownBy sink.write(bytes("abc"), 1, -1)
    an[IndexOutOfBoundsException] should be thrownBy sink.write(bytes("abc"), 2, 5)
    sink.bytes shouldBe 0
    sink.write(bytes("abcde"))
    sink.bytes shouldBe 5
  }

  it should "finish nothing once a part failed, uploading nothing more" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    store.failPart = Some(StoreFailure(None, transient = false))
    val sink = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    intercept[ExportStoreFailed](sink.write(bytes("abcdef")))
    store.failPart = None
    intercept[ExportStoreFailed](sink.finish()).failure shouldBe
      StoreFailure(None, transient = false)
    intercept[ExportStoreFailed](sink.write(bytes("g")))
    store.parts(id) shouldBe empty
  }

  it should "finish nothing once a write passed its size limit" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 5, partBytes = 4)
    sink.write(bytes("abc"))
    intercept[ExportLimitExceeded](sink.write(bytes("def")))
    intercept[ExportLimitExceeded](sink.write(bytes("d")))
    intercept[ExportLimitExceeded](sink.finish()).code shouldBe "too_large"
    store.parts(id) shouldBe empty
  }

  it should "end as a write past its size limit does when it admits no more, writing nothing" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 5, partBytes = 4)
    sink.write(bytes("abc"))
    sink.admit(2)
    sink.bytes shouldBe 3
    intercept[ExportLimitExceeded](sink.admit(3)).code shouldBe "too_large"
    intercept[ExportLimitExceeded](sink.write(bytes("d"))).code shouldBe "too_large"
    intercept[ExportLimitExceeded](sink.finish()).code shouldBe "too_large"
    store.parts(id) shouldBe empty
  }

  it should "refuse a write once finished, and answer the same parts again" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    sink.write(bytes("ab"))
    val parts = sink.finish()
    an[IllegalStateException] should be thrownBy sink.write(bytes("c"))
    sink.finish() shouldBe parts
    store.parts(id).map(_._1).toList shouldBe List(1)
  }

  it should "refuse a part size or a size limit it cannot keep" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    an[IllegalArgumentException] should be thrownBy
      new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 0)
    an[IllegalArgumentException] should be thrownBy
      new MultipartSink(store, "k", id, maxBytes = -1, partBytes = 4)
  }

  /** A store whose every part calls `during` with its number before it answers. */
  private final class PartsObserved(inner: FakeExportObjectStore, during: Int => Unit)
      extends ExportObjectStore:
    export inner.{part as _, *}
    def part(
        key: String,
        uploadId: String,
        number: Int,
        bytes: Array[Byte],
        length: Int
    ): Either[StoreFailure, UploadedPart] =
      during(number)
      inner.part(key, uploadId, number, bytes, length)

  private object Stop extends RuntimeException("stopped", null, false, false)

  it should "throw a stop's failure from its next write, uploading nothing more" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    sink.write(bytes("abc"))
    sink.stoppedWith shouldBe None
    sink.stop(Stop)
    sink.stoppedWith shouldBe Some(Stop)
    intercept[Stop.type](sink.write(bytes("d")))
    intercept[Stop.type](sink.finish())
    store.parts(id) shouldBe empty
  }

  it should "throw a stop's failure from finish, uploading no last part" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val sink  = new MultipartSink(store, "k", id, maxBytes = 100, partBytes = 4)
    sink.write(bytes("abc"))
    sink.stop(Stop)
    intercept[Stop.type](sink.finish())
    store.parts(id) shouldBe empty
  }

  it should "let only the part in flight go on when it is stopped during one" in {
    val store            = new FakeExportObjectStore
    val id               = store.start("k").toOption.get
    var stop: () => Unit = () => ()
    val observed         = new PartsObserved(store, n => if n == 2 then stop())
    val sink             = new MultipartSink(observed, "k", id, maxBytes = 100, partBytes = 4)
    // From another thread, as the runner stops it.
    stop = () =>
      val t = new Thread(() => sink.stop(Stop))
      t.start()
      t.join(10000)
    intercept[Stop.type](sink.write(bytes("abcdefghijklmnop")))
    store.parts(id).map(_._1).toList shouldBe List(1, 2)
    intercept[Stop.type](sink.finish())
    store.parts(id).map(_._1).toList shouldBe List(1, 2)
  }

  it should "answer no parts when it is stopped during the last one" in {
    val store            = new FakeExportObjectStore
    val id               = store.start("k").toOption.get
    var stop: () => Unit = () => ()
    val sink             = new MultipartSink(
      new PartsObserved(store, _ => stop()),
      "k",
      id,
      maxBytes = 100,
      partBytes = 4
    )
    sink.write(bytes("ab"))
    stop = () => sink.stop(Stop)
    intercept[Stop.type](sink.finish())
  }

  it should "keep the failure that ended it, and the first of two stops" in {
    val store = new FakeExportObjectStore
    val id    = store.start("k").toOption.get
    val over  = new MultipartSink(store, "k", id, maxBytes = 2, partBytes = 4)
    intercept[ExportLimitExceeded](over.write(bytes("abc")))
    over.stop(Stop)
    intercept[ExportLimitExceeded](over.finish())
    val twice = new MultipartSink(store, "k", id, maxBytes = 2, partBytes = 4)
    twice.stop(Stop)
    twice.stop(new IllegalStateException("second"))
    intercept[Stop.type](twice.finish())
  }

  "ExportLimitExceeded" should "name its limit and its code" in {
    val large = ExportLimitExceeded.tooLarge(512)
    large.code shouldBe "too_large"
    large.getMessage should include("512 bytes")
    val rows = ExportLimitExceeded.tooManyRows(9)
    rows.code shouldBe "too_many_rows"
    rows.getMessage should include("more than 9 rows")
  }
