package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.rest.RestResultEncoder
import io.circe.Json
import org.apache.arrow.vector.ipc.ArrowReader
import org.apache.arrow.vector.{Decimal256Vector, DecimalVector, FieldVector}

import java.nio.charset.StandardCharsets.UTF_8
import scala.jdk.CollectionConverters.*

/** The export's CSV (issue 495, decision 13): the data edge's form (RFC 4180 with CRLF, a header
  * row, UTF-8, nested values as JSON text, NULL an empty field, an empty string `""`), written row
  * by row into a sink, never a whole result in memory. With `spreadsheet`, a header name or a text
  * cell starting with `=`, `+`, `-`, `@`, a tab or a carriage return (OWASP's list for CSV
  * injection) is prefixed with `'` and the file starts with a UTF-8 byte order mark, so a
  * spreadsheet opens it as text and runs no formula. A number keeps its sign (decision 1): a cell
  * the data edge writes as a JSON number, and every cell of a DECIMAL column, which is how DuckDB
  * exports HUGEINT and UHUGEINT (as DECIMAL(38,0), which the data edge writes as a JSON string;
  * `sum()` of an integer column is one), is never prefixed. A floating column's NaN and infinities
  * are text, so `-Infinity` is. Past `maxRows` rows it throws [[ExportLimitExceeded]] (decision 15)
  * before writing the batch that passes them.
  *
  * A row is text on the heap, several times over, before the sink counts it. So its floor
  * (`RestResultEncoder.floorOf`: what its values take at least, read from their lengths) is judged
  * first, before any cell is decoded: against the file's size limit, then against [[MaxRowMiB]],
  * whatever that limit.
  */
final class CsvExportEncoder(spreadsheet: Boolean, maxRows: Option[Long]):
  import CsvExportEncoder.*

  /** Writes the header and every row of `reader` to `sink`; the rows written. The header is written
    * first, so an answer with no rows still makes a file.
    */
  def write(reader: ArrowReader, sink: ExportSink): Long =
    if spreadsheet then sink.write(Bom)
    sink.write(
      line(RestResultEncoder.fieldNames(reader).map(n => RestResultEncoder.csvField(guard(n))))
    )
    val root = reader.getVectorSchemaRoot
    var rows = 0L
    while reader.loadNextBatch() do
      val vectors = root.getFieldVectors.asScala.toVector
      val columns = RestResultEncoder.batchCells(reader).zip(vectors.map(numeric))
      val floors  = vectors.map(RestResultEncoder.floorOf)
      val n       = root.getRowCount
      maxRows.foreach(m => if rows + n > m then throw ExportLimitExceeded.tooManyRows(m))
      var i = 0
      while i < n do
        val floor = floors.foldLeft(0L)((acc, f) => acc + f(i))
        sink.admit(floor)
        if floor > (MaxRowMiB << 20) then throw ExportLimitExceeded.rowTooLarge(MaxRowMiB)
        sink.write(line(columns.map((encode, number) => cell(encode(i), number))))
        i += 1
      rows += n
    rows

  /** `s` as a spreadsheet should read it: with `spreadsheet`, prefixed with `'` when it starts with
    * a formula character; as it is otherwise.
    */
  private def guard(s: String): String =
    if spreadsheet && s.nonEmpty && Formula(s.charAt(0)) then "'" + s else s

  /** A cell of a `number` column is never guarded, whatever JSON shape the data edge gives it. */
  private def cell(j: Json, number: Boolean): String =
    j.asString match
      case Some(s) if spreadsheet && !number && s.nonEmpty =>
        RestResultEncoder.csvField(guard(s))
      case _ => RestResultEncoder.csvCell(j)

object CsvExportEncoder:

  /** The largest row a CSV export takes, in MiB of its values: Parquet has no such limit. */
  private val MaxRowMiB: Long = 16

  private val Bom: Array[Byte]   = Array(0xef.toByte, 0xbb.toByte, 0xbf.toByte)
  private val Formula: Set[Char] = Set('=', '+', '-', '@', '\t', '\r')

  /** A DECIMAL column holding its values (no dictionary): the data edge writes DECIMAL(38,0), how
    * DuckDB exports HUGEINT and UHUGEINT, as a JSON string, yet each cell is a number. A dictionary
    * column (an ENUM) holds indexes into text values, so it is never one.
    */
  private def numeric(v: FieldVector): Boolean =
    v.getField.getDictionary == null && (v match
      case _: DecimalVector | _: Decimal256Vector => true
      case _                                      => false)

  private def line(cells: Seq[String]): Array[Byte] =
    cells.mkString("", ",", "\r\n").getBytes(UTF_8)
