package ai.starlake.quack.ondemand.exports

import java.util.UUID
import scala.concurrent.duration.*

/** What an object store answered when a call failed: its HTTP status (None when nothing answered)
  * and whether a later try may succeed. Never the store's message, which can quote a bucket policy,
  * an account or a key id.
  */
final case class StoreFailure(status: Option[Int], transient: Boolean):
  def text: String =
    status.fold("the object store did not answer")(s => s"the object store answered HTTP $s")

final case class UploadedPart(number: Int, etag: String)

/** The calls an export makes on its destination's store: one multipart upload completed last, its
  * abort, a look at whether the object is there, and a presigned GET. Keys are object keys in the
  * destination's bucket.
  */
trait ExportObjectStore extends AutoCloseable:
  def start(key: String): Either[StoreFailure, String]

  def part(
      key: String,
      uploadId: String,
      number: Int,
      bytes: Array[Byte],
      length: Int
  ): Either[StoreFailure, UploadedPart]

  def complete(key: String, uploadId: String, parts: List[UploadedPart]): Either[StoreFailure, Unit]

  /** Ends `uploadId`. A success does not prove that the upload was still open: some stores (MinIO)
    * answer one for an upload that is gone, completed or not; others answer HTTP 404.
    */
  def abort(key: String, uploadId: String): Either[StoreFailure, Unit]

  /** Whether the object is there. Left when the store does not say: keys that may only write read
    * HTTP 403, and so do, on AWS and for an object that is absent, keys that may not list the
    * bucket. The call ends itself `within` that time, its retries included, as a store that did not
    * answer: whoever asks says how long it may hold the thread.
    */
  def exists(key: String, within: FiniteDuration): Either[StoreFailure, Boolean]

  /** A GET of `key` signed for `seconds` seconds. */
  def link(key: String, seconds: Int): String

  def close(): Unit

object ExportObjectStore:

  /** The longest one call on the store may take, its retries included, where the caller names no
    * bound of its own.
    */
  val CallBound: FiniteDuration = 5.minutes

  /** Proves the keys may write under `prefix` and leaves no object (decision 7): starts a multipart
    * upload of a probe key, uploads one part holding one byte through the store's own part call,
    * then aborts the upload, which is never completed, so no object is ever made. A store that
    * takes the start and refuses the part therefore refuses the probe, as it would every export.
    *
    * The abort runs whatever the part answered, so no upload is left open when the part fails. An
    * interrupted part leaves the thread's interrupt flag set, and the SDK would then fail the abort
    * at once: the flag is cleared for the abort and set again after it, so the interrupt is not
    * lost. The answer is the first failure: the start's, else the part's, else the abort's.
    */
  def probe(store: ExportObjectStore, prefix: String): Either[StoreFailure, Unit] =
    val key = s"$prefix.qod-probe-${UUID.randomUUID().toString.take(8)}"
    store.start(key).flatMap { id =>
      val uploaded    = store.part(key, id, 1, Array[Byte](0), 1)
      val interrupted = Thread.interrupted()
      val aborted     =
        try store.abort(key, id)
        finally if interrupted then Thread.currentThread().interrupt()
      uploaded.flatMap(_ => aborted)
    }
