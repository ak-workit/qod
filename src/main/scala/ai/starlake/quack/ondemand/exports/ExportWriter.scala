package ai.starlake.quack.ondemand.exports

import org.apache.arrow.vector.ipc.ArrowReader

import java.nio.file.{Files, Path}
import scala.util.Try

/** Who writes an export's file (decision 2). The manager's writer reads the routed answer and
  * uploads; a node writer (designed in a later session) would run the COPY on a node instead.
  * Either way nothing is published here: the runner completes the upload after its last checks.
  *
  * A writer never closes `reader` (its caller owns it, and closes it on every path) and never
  * aborts the upload: a failure of the encoder, the file or the sink propagates as it came, and the
  * runner aborts on every end but a publish.
  */
trait ExportWriter:
  def write(plan: ExportWriter.Plan, reader: ArrowReader, sink: MultipartSink): ExportWriter.Written

object ExportWriter:
  final case class Plan(
      format: ExportFormat,
      spreadsheet: Boolean,
      maxBytes: Long,
      maxRows: Option[Long]
  )

  final case class Written(rows: Long, bytes: Long, parts: List[UploadedPart])

/** Writes on the manager: CSV straight into the sink; Parquet into a file of its own under
  * `tempRoot` (a folder per export, its spills included, deleted at the end whatever happens), then
  * copied into the sink 1 MiB at a time. The sink is finished only once every byte reached it: a
  * failure before that ends the sink, and [[MultipartSink.finish]] is never called after one.
  */
final class ManagerExportWriter(tempRoot: Path) extends ExportWriter:

  def write(
      plan: ExportWriter.Plan,
      reader: ArrowReader,
      sink: MultipartSink
  ): ExportWriter.Written =
    plan.format match
      case ExportFormat.Csv =>
        val rows  = new CsvExportEncoder(plan.spreadsheet, plan.maxRows).write(reader, sink)
        val parts = sink.finish()
        ExportWriter.Written(rows, sink.bytes, parts)
      case ExportFormat.Parquet =>
        val dir = Files.createTempDirectory(tempRoot, "qod-export-")
        try
          val file = ParquetExportFile.write(reader, dir, plan.maxBytes, plan.maxRows)
          val in   = Files.newInputStream(file.path)
          try
            val buffer = new Array[Byte](1 << 20)
            var n      = in.read(buffer)
            while n >= 0 do
              if n > 0 then sink.write(buffer, 0, n)
              n = in.read(buffer)
          finally in.close()
          val parts = sink.finish()
          ExportWriter.Written(file.rows, sink.bytes, parts)
        finally ManagerExportWriter.deleteTree(dir)

object ManagerExportWriter:

  /** Removes `dir` and everything under it, as far as it can. A failure is dropped, so it never
    * replaces the write's own outcome; what it left stays until the manager's [[ExportWorkspace]]
    * goes, at its shutdown or by the next boot's sweep.
    */
  private[exports] def deleteTree(dir: Path): Unit =
    Try {
      val tree = Files.walk(dir)
      try tree.sorted(java.util.Comparator.reverseOrder()).forEach(p => Files.deleteIfExists(p))
      finally tree.close()
    }
