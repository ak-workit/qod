package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.StoppableReader
import ai.starlake.quack.edge.adapter.TestArrow
import ai.starlake.quack.ondemand.InProcessDuckDb
import org.apache.arrow.c.{ArrowArrayStream, Data}
import org.duckdb.DuckDBConnection
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Path}
import java.sql.{Connection, DriverManager, SQLException}
import java.util.concurrent.atomic.AtomicReference
import scala.util.Try

/** Spike for decision 12 of the export spec: an in-process DuckDB 2.0.1 reads a routed answer's
  * Arrow stream through `registerArrowStream` and writes it to a Parquet file, with external access
  * off and one folder allowed, and a cancel from another thread stops the COPY.
  */
class ParquetFromArrowSpikeSpec extends AnyFlatSpec with Matchers:

  Class.forName("org.duckdb.DuckDBDriver")

  private val Columns =
    "id, label, amount, ts, xs, st, kind::VARCHAR AS kind, flag, day, blob_len"

  private val Source =
    """SELECT i::INTEGER AS id, 'v' || i AS label, (i * 1.5)::DECIMAL(12,2) AS amount,
      |  TIMESTAMPTZ '2026-01-01 00:00:00+00' + to_hours(i) AS ts,
      |  CASE WHEN i % 3 = 0 THEN NULL ELSE [i, i + 1] END AS xs,
      |  {'a': i, 'b': 'x' || i} AS st,
      |  CAST(CASE WHEN i % 2 = 0 THEN 'e0' ELSE 'e1' END AS ENUM('e0', 'e1')) AS kind,
      |  i % 2 = 0 AS flag, DATE '2026-01-01' + i::INTEGER AS day,
      |  length(repeat('b', i % 7)) AS blob_len
      |FROM range(1, 5001) t(i)""".stripMargin

  private def connect(): DuckDBConnection =
    DriverManager
      .getConnection("jdbc:duckdb:", InProcessDuckDb.properties)
      .asInstanceOf[DuckDBConnection]

  private def rows(c: Connection, sql: String): List[List[String]] =
    val st = c.createStatement()
    try
      val rs = st.executeQuery(sql)
      val n  = rs.getMetaData.getColumnCount
      Iterator
        .continually(rs.next())
        .takeWhile(identity)
        .map(_ => (1 to n).map(i => Option(rs.getString(i)).getOrElse("<null>")).toList)
        .toList
    finally st.close()

  private def quoted(p: Path): String = "'" + p.toString.replace("'", "''") + "'"

  /** `p` as a folder literal: DuckDB matches allowed directories as prefixes ending in `/`. */
  private def folder(p: Path): String = "'" + (p.toString + "/").replace("'", "''") + "'"

  /** COPYs `reader` to `out` through `registerArrowStream`, external access off.
    *
    * The export allocator is a child of the reader's own root: `Data.exportVectorSchemaRoot` loads
    * each batch's buffers into a struct vector under it, and Arrow refuses to associate a buffer
    * with an allocator of another root ("A buffer can only be associated between two allocators
    * that share the same root").
    */
  private def copy(reader: org.apache.arrow.vector.ipc.ArrowReader, dir: Path, out: Path)(
      during: java.sql.Statement => Unit = _ => ()
  ): Unit =
    val alloc  = TestArrow.sharedAllocator.newChildAllocator("qod-export-spike", 0, Long.MaxValue)
    val stream = ArrowArrayStream.allocateNew(alloc)
    val conn   = connect()
    try
      Data.exportArrayStream(alloc, reader, stream)
      val st = conn.createStatement()
      try
        st.execute(s"SET allowed_directories = [${folder(dir)}]")
        st.execute("SET enable_external_access = false")
        conn.registerArrowStream("qod_export_src", stream)
        during(st)
        st.execute(s"COPY (SELECT * FROM qod_export_src) TO ${quoted(out)} (FORMAT parquet)")
      finally st.close()
    finally
      conn.close()
      stream.close()
      Try(alloc.close())

  "registerArrowStream" should "write a routed answer to a Parquet file that reads back unchanged" in {
    val dir = Files.createTempDirectory("qod-export-spike").toRealPath()
    val out = dir.resolve("out.parquet")
    copy(new StoppableReader(TestArrow.readerFor(Source)), dir, out)()
    val check = connect()
    try
      val written = rows(check, s"SELECT $Columns FROM read_parquet(${quoted(out)}) ORDER BY id")
      written should have size 5000
      written shouldBe rows(check, s"SELECT $Columns FROM ($Source) ORDER BY id")
      info(
        "parquet columns: " + rows(
          check,
          s"SELECT column_name, column_type FROM (DESCRIBE SELECT * FROM read_parquet(${quoted(out)}))"
        ).map(_.mkString(" ")).mkString(", ")
      )
    finally check.close()
  }

  it should "refuse a path outside the allowed folder" in {
    val dir   = Files.createTempDirectory("qod-export-spike").toRealPath()
    val other = Files.createTempDirectory("qod-export-elsewhere").toRealPath()
    val err   = intercept[SQLException] {
      copy(TestArrow.readerFor("SELECT 1 AS x"), dir, other.resolve("x.parquet"))()
    }
    info(s"refusal: ${err.getMessage}")
    err.getMessage should include("Permission")
    Files.exists(other.resolve("x.parquet")) shouldBe false
  }

  it should "stop when the statement is cancelled from another thread" in {
    val dir       = Files.createTempDirectory("qod-export-spike").toRealPath()
    val out       = dir.resolve("big.parquet")
    val failure   = new AtomicReference[Throwable](null)
    val big       = TestArrow.readerFor("SELECT i, 'x' || i AS s FROM range(0, 200000000) t(i)")
    val started   = System.nanoTime()
    val canceller = new AtomicReference[Thread](null)
    val cancelled = new AtomicReference[java.lang.Long](null)
    try
      copy(big, dir, out) { st =>
        val t = new Thread(() => {
          while !Files.exists(out) || Files.size(out) < (1L << 20) do Thread.sleep(50)
          cancelled.set(System.nanoTime())
          st.cancel()
        })
        t.setDaemon(true)
        t.start()
        canceller.set(t)
      }
    catch case e: Throwable => failure.set(e)
    val ended = System.nanoTime()
    info(
      s"failure: ${Option(failure.get()).map(_.getMessage)}, " +
        s"cancelled after ${Option(cancelled.get()).map(c => (c - started) / 1000000)} ms, " +
        s"ended after ${(ended - started) / 1000000} ms"
    )
    failure.get() should not be null
    // The COPY ended because of the cancel, not before it for another reason.
    cancelled.get() should not be null
    failure.get().getMessage should include("Interrupted")
    (ended - started) should be < 60L * 1000 * 1000 * 1000
  }
