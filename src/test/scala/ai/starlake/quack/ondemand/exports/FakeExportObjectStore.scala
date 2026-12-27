package ai.starlake.quack.ondemand.exports

import scala.collection.mutable
import scala.concurrent.duration.FiniteDuration

/** An [[ExportObjectStore]] in memory: what was started, uploaded, completed and aborted. Each
  * `fail*` makes the matching call answer that failure and record nothing but its name in `calls`,
  * which lists every call made, in order, failed ones and the store's own close included.
  *
  * `failLink` is thrown by [[link]], which answers no failure of its own.
  *
  * `loseComplete` makes a completion land and answer that failure. An abort is then taken for an
  * upload that is gone, as MinIO does; `failAbort` with a 404 is what other stores answer.
  */
final class FakeExportObjectStore extends ExportObjectStore:
  @volatile var failStart: Option[StoreFailure]    = None
  @volatile var failPart: Option[StoreFailure]     = None
  @volatile var failComplete: Option[StoreFailure] = None
  @volatile var loseComplete: Option[StoreFailure] = None
  @volatile var failAbort: Option[StoreFailure]    = None
  @volatile var failExists: Option[StoreFailure]   = None
  @volatile var failLink: Option[RuntimeException] = None

  private var uploads = 0
  val parts           = mutable.Map.empty[String, mutable.ArrayBuffer[(Int, Array[Byte])]]
  val completed       = mutable.Map.empty[String, Array[Byte]]
  val aborted         = mutable.ArrayBuffer.empty[(String, String)]
  val started         = mutable.ArrayBuffer.empty[String]
  val calls           = mutable.ArrayBuffer.empty[String]

  /** The bound each look was given. */
  val lookBounds = mutable.ArrayBuffer.empty[FiniteDuration]

  def start(key: String): Either[StoreFailure, String] = synchronized {
    calls += "start"
    failStart.toLeft {
      uploads += 1
      val id = s"up-$uploads"
      started += key
      parts(id) = mutable.ArrayBuffer.empty
      id
    }
  }

  def part(
      key: String,
      uploadId: String,
      number: Int,
      bytes: Array[Byte],
      length: Int
  ): Either[StoreFailure, UploadedPart] = synchronized {
    calls += "part"
    failPart.toLeft {
      parts(uploadId) += ((number, java.util.Arrays.copyOf(bytes, length)))
      UploadedPart(number, s"etag-$number")
    }
  }

  def complete(
      key: String,
      uploadId: String,
      done: List[UploadedPart]
  ): Either[StoreFailure, Unit] =
    synchronized {
      calls += "complete"
      failComplete
        .toLeft {
          val byNumber = parts(uploadId).toMap
          completed(key) = done.sortBy(_.number).flatMap(p => byNumber(p.number)).toArray
        }
        .flatMap(_ => loseComplete.toLeft(()))
    }

  def abort(key: String, uploadId: String): Either[StoreFailure, Unit] = synchronized {
    calls += "abort"
    failAbort.toLeft {
      aborted += ((key, uploadId))
      ()
    }
  }

  def exists(key: String, within: FiniteDuration): Either[StoreFailure, Boolean] = synchronized {
    calls += "exists"
    lookBounds += within
    failExists.toLeft(completed.contains(key))
  }

  def link(key: String, seconds: Int): String = synchronized {
    calls += "link"
    failLink.foreach(throw _)
    s"https://fake.invalid/$key?${FakeExportObjectStore.Credential}&expires=$seconds"
  }

  def close(): Unit = synchronized { calls += "close"; () }

  def text(key: String): String =
    new String(completed(key), java.nio.charset.StandardCharsets.UTF_8)

object FakeExportObjectStore:
  /** The part of a presigned link that names the key it was signed with. */
  val Credential: String =
    "X-Amz-Credential=AKIAEXAMPLE%2F20261227%2Fus-east-1%2Fs3%2Faws4_request"
