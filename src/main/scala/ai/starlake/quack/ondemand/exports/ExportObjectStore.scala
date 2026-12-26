package ai.starlake.quack.ondemand.exports

import java.util.UUID

/** What an object store answered when a call failed: its HTTP status (None when nothing answered)
  * and whether a later try may succeed. Never the store's message, which can quote a bucket policy,
  * an account or a key id.
  */
final case class StoreFailure(status: Option[Int], transient: Boolean):
  def text: String =
    status.fold("the object store did not answer")(s => s"the object store answered HTTP $s")

final case class UploadedPart(number: Int, etag: String)

/** The calls an export makes on its destination's store: one multipart upload completed last, its
  * abort, and a presigned GET. Keys are object keys in the destination's bucket.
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

  def abort(key: String, uploadId: String): Either[StoreFailure, Unit]

  /** A GET of `key` signed for `seconds` seconds. */
  def link(key: String, seconds: Int): String

  def close(): Unit

object ExportObjectStore:

  /** Proves the keys may write under `prefix` and leaves no object (decision 7): starts a multipart
    * upload of a probe key and aborts it.
    */
  def probe(store: ExportObjectStore, prefix: String): Either[StoreFailure, Unit] =
    val key = s"$prefix.qod-probe-${UUID.randomUUID().toString.take(8)}"
    store.start(key).flatMap(id => store.abort(key, id))
