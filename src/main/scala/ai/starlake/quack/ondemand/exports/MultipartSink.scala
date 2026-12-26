package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.ExportConfig

import java.util.Objects
import scala.util.control.NonFatal

/** Where an export's encoder writes its bytes. */
trait ExportSink:
  def write(bytes: Array[Byte], offset: Int, length: Int): Unit

  def write(bytes: Array[Byte]): Unit = write(bytes, 0, bytes.length)

/** An export stopped short of its end by a limit (decisions 14 and 15): nothing is published. */
final class ExportLimitExceeded(val code: String, message: String)
    extends RuntimeException(message, null, false, false)

object ExportLimitExceeded:
  def tooLarge(max: Long): ExportLimitExceeded =
    ExportLimitExceeded("too_large", s"the file would pass $max bytes, the export's size limit")

  def tooManyRows(max: Long): ExportLimitExceeded =
    ExportLimitExceeded(
      "too_many_rows",
      s"the result has more than $max rows, the row limit of the token that started the export"
    )

/** A part the store refused or never answered for. Its message is the failure's text, which quotes
  * only an HTTP status, and it carries no cause.
  */
final class ExportStoreFailed(val failure: StoreFailure)
    extends RuntimeException(failure.text, null, false, false)

/** Buffers what an export writes into parts of `partBytes` and uploads each as it fills, so at most
  * one part is held, about 8 MiB of heap, whatever the store's pace: a write waits while its full
  * part uploads. Every part but the last is `partBytes` long, so `partBytes` must be at least S3's
  * 5 MiB for a real store. Past `maxBytes` written it throws [[ExportLimitExceeded]] before
  * buffering anything of that write, and a part the store refuses throws [[ExportStoreFailed]].
  * Either ends the sink: every later write and [[finish]] throws the same failure and uploads
  * nothing more, so nothing short of the whole result reaches [[finish]]. One encoder writes it, on
  * one thread.
  */
final class MultipartSink(
    store: ExportObjectStore,
    key: String,
    uploadId: String,
    maxBytes: Long,
    partBytes: Int = ExportConfig.PartBytes
) extends ExportSink:
  require(partBytes > 0, "the part size must be positive")
  require(maxBytes >= 0, "the size limit must not be negative")

  private val buffer                               = new Array[Byte](partBytes)
  private var filled                               = 0
  private var written                              = 0L
  private var next                                 = 1
  private var uploaded                             = List.empty[UploadedPart]
  private var failed: Option[Throwable]            = None
  private var finished: Option[List[UploadedPart]] = None

  /** The bytes written so far, every one of them buffered or uploaded. */
  def bytes: Long = written

  def write(bytes: Array[Byte], offset: Int, length: Int): Unit =
    Objects.checkFromIndexSize(offset, length, bytes.length)
    failed.foreach(e => throw e)
    if finished.isDefined then throw IllegalStateException("the export's file is finished")
    ending {
      if written + length > maxBytes then throw ExportLimitExceeded.tooLarge(maxBytes)
      var off  = offset
      var left = length
      while left > 0 do
        val n = math.min(left, buffer.length - filled)
        System.arraycopy(bytes, off, buffer, filled, n)
        filled += n
        off += n
        left -= n
        if filled == buffer.length then flush()
      written += length
    }

  /** Uploads what is buffered as the last part and answers every part in order. A result that never
    * filled a part still uploads one, so the upload can complete. A second call answers the same
    * parts.
    */
  def finish(): List[UploadedPart] =
    failed.foreach(e => throw e)
    finished.getOrElse {
      ending(if filled > 0 || next == 1 then flush())
      val parts = uploaded.reverse
      finished = Some(parts)
      parts
    }

  private def flush(): Unit =
    store.part(key, uploadId, next, buffer, filled) match
      case Right(p) =>
        uploaded = p :: uploaded
        next += 1
        filled = 0
      case Left(f) => throw ExportStoreFailed(f)

  /** Runs `body`; a failure of it ends the sink, as a write it cut short left bytes unwritten. */
  private def ending(body: => Unit): Unit =
    try body
    catch
      case NonFatal(e) =>
        failed = Some(e)
        throw e
