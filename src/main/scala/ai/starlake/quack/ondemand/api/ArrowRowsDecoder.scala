package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.rest.RestResultEncoder
import io.circe.Json
import org.apache.arrow.vector.ipc.ArrowReader
import org.apache.arrow.vector.{BitVector, FieldVector, FloatingPointVector}
import org.apache.arrow.vector.util.Text

import scala.jdk.CollectionConverters._

/** Bounded Arrow-to-JSON row decoder for the catalog preview endpoint ([[CatalogPreviewHandlers]]).
  * `decode` drains an `ArrowReader` one `loadNextBatch()` at a time and stops as soon as `maxRows`
  * rows have been collected, so a query that would return millions of rows never fully buffers in
  * the manager process -- once the cap is hit, no further batch is pulled from the reader.
  *
  * Value rendering: DuckDB integers/floats decode through Arrow's numeric vectors and render as
  * native `Json` numbers; booleans render as `Json` booleans; strings (`Text`/`VarCharVector`)
  * render as `Json` strings. Every other Arrow type (dates, decimals, lists, structs, ...) falls
  * back to `getObject(i).toString`, which is lossy for structured types but keeps the preview
  * viewer functional for the full DuckDB type zoo without a per-type branch here. Null cells always
  * render as `Json.Null`, checked before the type dispatch.
  */
object ArrowRowsDecoder:

  /** Decodes at most `maxRows` rows from `reader`. Returns the column list (name + Arrow type
    * name), the decoded rows, and whether more rows existed beyond the cap (`truncated`).
    *
    * `reader.getVectorSchemaRoot` is stable across `loadNextBatch()` calls (Arrow re-populates the
    * same root's vectors per batch), so the schema is read once before the loop.
    */
  def decode(reader: ArrowReader, maxRows: Int): (List[PreviewColumn], List[List[Json]], Boolean) =
    val all = page(reader, maxRows, Long.MaxValue)
    (all.columns, all.rows, all.truncated)

  /** At most `maxRows` rows. `cut`: the size limit, not the row limit, ended them. */
  final case class Page(
      columns: List[PreviewColumn],
      rows: List[List[Json]],
      truncated: Boolean,
      cut: Boolean
  ):
    /** The first row alone is past the size limit, so there is none to show. */
    def rowTooLarge: Boolean = cut && rows.isEmpty

  /** [[decode]], holding at most about `maxBytes` of rendered values too: what the rows of a user's
    * statement are read with. A row that cannot fit is left out before any value of it is decoded
    * ([[RestResultEncoder.leastOf]]), so the answer ends at a row, with `truncated` set.
    */
  def page(reader: ArrowReader, maxRows: Int, maxBytes: Long): Page =
    val root    = reader.getVectorSchemaRoot
    val columns = root.getSchema.getFields.asScala.toList.map { f =>
      PreviewColumn(f.getName, f.getType.toString)
    }

    val rows      = List.newBuilder[List[Json]]
    var collected = 0
    var truncated = false
    var used      = 0L
    var cut       = false
    val bounded   = maxBytes < Long.MaxValue
    var hasMore   = reader.loadNextBatch()

    while hasMore && collected < maxRows do
      val vecs     = root.getFieldVectors.asScala.toList
      val least    = if bounded then vecs.map(RestResultEncoder.leastOf(_, reader)) else Nil
      val rowCount = root.getRowCount
      var i        = 0
      while !cut && i < rowCount && collected < maxRows do
        val floor = least.foldLeft(0L)((acc, bytes) => acc + bytes(i))
        if used + floor > maxBytes then cut = true
        else
          val row = vecs.map(v => renderCell(v, i))
          if bounded then used += math.max(floor, row.foldLeft(0L)((acc, c) => acc + sizeOf(c)))
          if used > maxBytes then cut = true
          else
            rows += row
            collected += 1
            i += 1
      if cut then
        truncated = true
        hasMore = false
      else if collected >= maxRows then
        // Either this batch had more rows left (i < rowCount), or a further batch is
        // still pending: either way the cap -- not exhaustion of the reader -- stopped us.
        truncated = i < rowCount || reader.loadNextBatch()
        hasMore = false
      else hasMore = reader.loadNextBatch()

    Page(columns, rows.result(), truncated, cut)

  /** What a rendered cell takes in the answer, a text without its escapes. */
  private def sizeOf(cell: Json): Long =
    cell.asString.fold(cell.noSpaces.length.toLong)(_.length + 2L)

  private def renderCell(vector: FieldVector, i: Int): Json =
    if vector.isNull(i) then Json.Null
    else
      vector match
        case bit: BitVector          => Json.fromBoolean(bit.get(i) != 0)
        case fp: FloatingPointVector => renderDouble(fp.getValueAsDouble(i))
        case _                       =>
          vector.getObject(i) match
            case null                => Json.Null
            case d: java.lang.Double => renderDouble(d.doubleValue)
            case f: java.lang.Float  => renderDouble(f.doubleValue)
            case n: Number           =>
              Json
                .fromBigDecimal(new java.math.BigDecimal(n.toString))
            case t: Text   => Json.fromString(t.toString)
            case s: String => Json.fromString(s)
            case other     => Json.fromString(other.toString)

  /** A finite double as a JSON number; NaN, Infinity and -Infinity, which DuckDB's DOUBLE and FLOAT
    * hold but JSON has no number for (and `BigDecimal` refuses), as the strings `"NaN"`,
    * `"Infinity"` and `"-Infinity"`.
    */
  private[api] def renderDouble(d: Double): Json =
    if d.isNaN || d.isInfinite then Json.fromString(d.toString)
    else Json.fromBigDecimal(java.math.BigDecimal.valueOf(d))
