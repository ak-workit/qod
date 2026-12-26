package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.rest.RestResultEncoder
import io.circe.Json
import org.apache.arrow.vector.ipc.ArrowReader

import java.nio.charset.StandardCharsets.UTF_8

/** The export's CSV (issue 495, decision 13): the data edge's form (RFC 4180 with CRLF, a header
  * row, UTF-8, nested values as JSON text, NULL an empty field, an empty string `""`), written row
  * by row into a sink, never a whole result in memory. With `spreadsheet`, a text cell starting
  * with `=`, `+`, `-` or `@` is prefixed with `'` and the file starts with a UTF-8 byte order mark,
  * so a spreadsheet opens it as text and runs no formula; a number keeps its sign. A text cell is
  * one the data edge writes as a JSON string, so a HUGEINT or an infinity, which it writes so, is
  * prefixed too. Past `maxRows` rows it throws [[ExportLimitExceeded]] (decision 15).
  */
final class CsvExportEncoder(spreadsheet: Boolean, maxRows: Option[Long]):
  import CsvExportEncoder.*

  /** Writes the header and every row of `reader` to `sink`; the rows written. The header is written
    * first, so an answer with no rows still makes a file.
    */
  def write(reader: ArrowReader, sink: ExportSink): Long =
    if spreadsheet then sink.write(Bom)
    sink.write(line(RestResultEncoder.fieldNames(reader).map(RestResultEncoder.csvField)))
    val root = reader.getVectorSchemaRoot
    var rows = 0L
    while reader.loadNextBatch() do
      val cells = RestResultEncoder.batchCells(reader)
      val n     = root.getRowCount
      maxRows.foreach(m => if rows + n > m then throw ExportLimitExceeded.tooManyRows(m))
      var i = 0
      while i < n do
        sink.write(line(cells.map(c => cell(c(i)))))
        i += 1
      rows += n
    rows

  private def cell(j: Json): String =
    j.asString match
      case Some(s) if spreadsheet && s.nonEmpty && Formula(s.charAt(0)) =>
        RestResultEncoder.csvField("'" + s)
      case _ => RestResultEncoder.csvCell(j)

object CsvExportEncoder:
  private val Bom: Array[Byte]   = Array(0xef.toByte, 0xbb.toByte, 0xbf.toByte)
  private val Formula: Set[Char] = Set('=', '+', '-', '@')

  private def line(cells: Seq[String]): Array[Byte] =
    cells.mkString("", ",", "\r\n").getBytes(UTF_8)
