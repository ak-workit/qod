package ai.starlake.quack.ondemand.exports

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.concurrent.duration.FiniteDuration

/** [[ExportObjectStore.probe]] over the store in memory; S3ExportObjectStoreSpec runs it against a
  * real store.
  */
class ExportObjectStoreSpec extends AnyFlatSpec with Matchers:

  private val Unavailable = StoreFailure(Some(503), transient = true)
  private val Forbidden   = StoreFailure(Some(403), transient = false)

  /** The probe's one upload: its key and id. */
  private def theUpload(store: FakeExportObjectStore): (String, String) =
    store.started.toList match
      case List(key) => (key, store.parts.keys.head)
      case other     => fail(s"expected one upload, got ${other.size}")

  "ExportObjectStore.probe" should "start, upload one part of one byte, then abort, leaving no object" in {
    val store = new FakeExportObjectStore
    ExportObjectStore.probe(store, "c/") shouldBe Right(())
    store.calls.toList shouldBe List("start", "part", "abort")
    val (key, id) = theUpload(store)
    key should startWith("c/.qod-probe-")
    store.parts(id).toList.map((n, b) => (n, b.length)) shouldBe List((1, 1))
    store.aborted.toList shouldBe List((key, id))
    store.completed shouldBe empty
  }

  it should "fail with a refused part's failure, and abort the upload" in {
    val store = new FakeExportObjectStore
    store.failPart = Some(Unavailable)
    ExportObjectStore.probe(store, "c/") shouldBe Left(Unavailable)
    store.calls.toList shouldBe List("start", "part", "abort")
    val (key, id) = theUpload(store)
    store.aborted.toList shouldBe List((key, id))
    store.completed shouldBe empty
  }

  it should "fail with the abort's failure after a good part" in {
    val store = new FakeExportObjectStore
    store.failAbort = Some(Forbidden)
    ExportObjectStore.probe(store, "c/") shouldBe Left(Forbidden)
    store.calls.toList shouldBe List("start", "part", "abort")
    val (_, id) = theUpload(store)
    store.parts(id).size shouldBe 1
    store.completed shouldBe empty
  }

  it should "answer the part's failure when the abort fails too" in {
    val store = new FakeExportObjectStore
    store.failPart = Some(Unavailable)
    store.failAbort = Some(Forbidden)
    ExportObjectStore.probe(store, "c/") shouldBe Left(Unavailable)
    store.calls.toList shouldBe List("start", "part", "abort")
  }

  it should "send nothing more after a refused start" in {
    val store = new FakeExportObjectStore
    store.failStart = Some(Forbidden)
    ExportObjectStore.probe(store, "c/") shouldBe Left(Forbidden)
    store.calls.toList shouldBe List("start")
  }

  it should "abort after an interrupted part, and leave the interrupt flag set" in {
    // As the SDK does: an interrupted call fails, not transient, and leaves the flag set, and a
    // call made while the flag is set fails at once.
    val inner   = new FakeExportObjectStore
    val stopped = StoreFailure(None, transient = false)
    val store   = new ExportObjectStore:
      def start(key: String) = inner.start(key)
      def part(
          key: String,
          uploadId: String,
          number: Int,
          bytes: Array[Byte],
          length: Int
      ): Either[StoreFailure, UploadedPart] =
        Thread.currentThread().interrupt()
        Left(stopped)
      def complete(key: String, uploadId: String, parts: List[UploadedPart]) =
        inner.complete(key, uploadId, parts)
      def abort(key: String, uploadId: String): Either[StoreFailure, Unit] =
        if Thread.currentThread().isInterrupted then Left(stopped) else inner.abort(key, uploadId)
      def exists(key: String, within: FiniteDuration) = inner.exists(key, within)
      def link(key: String, seconds: Int)             = inner.link(key, seconds)
      def close()                                     = inner.close()
    try
      ExportObjectStore.probe(store, "c/") shouldBe Left(stopped)
      val stillSet = Thread.currentThread().isInterrupted
      Thread.interrupted()
      stillSet shouldBe true
      val (key, id) = theUpload(inner)
      inner.aborted.toList shouldBe List((key, id))
    finally Thread.interrupted()
  }
