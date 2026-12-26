package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.adapter.{InterruptsNode, QuackWireError, TestArrow}
import ai.starlake.quack.edge.{RouterFailure, StatementStopped, StoppableReader}
import ai.starlake.quack.ondemand.InProcessDuckDb
import org.apache.arrow.vector.VectorSchemaRoot
import org.apache.arrow.vector.dictionary.Dictionary
import org.apache.arrow.vector.ipc.ArrowReader
import org.apache.arrow.vector.types.pojo.Schema
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Path}
import java.sql.{Connection, DriverManager, SQLException}
import java.util.Comparator
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger, AtomicReference}
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.util.{Failure, Success, Try}

class ParquetExportFileSpec extends AnyFlatSpec with Matchers:

  Class.forName("org.duckdb.DuckDBDriver")

  private val Mib = 1024L * 1024

  /** Runs `f` on a fresh temporary folder (its real path), removed with everything in it after. */
  private def inTempDir[A](f: Path => A): A =
    val dir = Files.createTempDirectory("qod-parquet-spec").toRealPath()
    try f(dir)
    finally
      val walk = Files.walk(dir)
      try walk.sorted(Comparator.reverseOrder[Path]()).forEach(p => Files.deleteIfExists(p))
      finally walk.close()

  private def connect(): Connection =
    DriverManager.getConnection("jdbc:duckdb:", InProcessDuckDb.properties)

  private def quoted(p: Path): String = "'" + p.toString.replace("'", "''") + "'"

  private def rows(sql: String): List[List[String]] =
    val c = connect()
    try
      val rs = c.createStatement().executeQuery(sql)
      val n  = rs.getMetaData.getColumnCount
      Iterator
        .continually(rs.next())
        .takeWhile(identity)
        .map(_ => (1 to n).map(i => Option(rs.getString(i)).getOrElse("<null>")).toList)
        .toList
    finally c.close()

  /** Each column of `query`'s result, as `List(name, type)`, in order. */
  private def types(query: String): List[List[String]] =
    rows(s"SELECT column_name, column_type FROM (DESCRIBE $query)")

  private def count(path: Path): Long =
    val c = connect()
    try
      val rs = c
        .createStatement()
        .executeQuery(s"SELECT count(*), sum(i) FROM read_parquet(${quoted(path)})")
      rs.next()
      rs.getLong(1) * 1000000 + rs.getLong(2)
    finally c.close()

  /** `inner` with every call delegated, recording whether it was closed: the routed reader, whose
    * owner closes it.
    */
  private class Delegating(inner: ArrowReader) extends ArrowReader(TestArrow.sharedAllocator):
    val wasClosed                                      = new AtomicBoolean(false)
    override def getVectorSchemaRoot: VectorSchemaRoot = inner.getVectorSchemaRoot
    override def getDictionaryVectors: java.util.Map[java.lang.Long, Dictionary] =
      inner.getDictionaryVectors
    override def lookup(id: Long): Dictionary                    = inner.lookup(id)
    override def getDictionaryIds: java.util.Set[java.lang.Long] = inner.getDictionaryIds
    override def loadNextBatch(): Boolean                        = inner.loadNextBatch()
    override def bytesRead(): Long                               = inner.bytesRead()
    override def close(): Unit                                   = close(true)
    override def close(closeReadSource: Boolean): Unit           =
      wasClosed.set(true)
      inner.close(closeReadSource)
    override protected def closeReadSource(): Unit = ()
    override protected def readSchema(): Schema    = inner.getVectorSchemaRoot.getSchema

  /** `inner`'s first `batches` batches, then `failure`, as a node lost mid-answer. */
  private final class FailingAfter(inner: ArrowReader, batches: Int, failure: Throwable)
      extends Delegating(inner):
    private val loads                     = new AtomicInteger()
    override def loadNextBatch(): Boolean =
      if loads.incrementAndGet() > batches then throw failure else super.loadNextBatch()

  /** `inner`'s first `fast` batches, then a read that waits, as on a node still producing its next
    * batch, until the node is asked to interrupt the statement; past 60 s it fails on its own.
    */
  private final class WaitsOnNode(inner: ArrowReader, fast: Int)
      extends Delegating(inner)
      with InterruptsNode:
    val interrupted                       = new CountDownLatch(1)
    private val loads                     = new AtomicInteger()
    override def interruptNode(): Unit    = interrupted.countDown()
    override def loadNextBatch(): Boolean =
      if loads.incrementAndGet() <= fast then super.loadNextBatch()
      else if interrupted.await(60, TimeUnit.SECONDS) then
        throw new RuntimeException("INTERRUPT Error: Interrupted!")
      else throw new RuntimeException("no interrupt came within 60 s")

  /** [[ParquetExportFile.writeTo]] into `dir`, with what the write left behind. */
  private def observed(
      reader: ArrowReader,
      dir: Path,
      file: Path,
      maxBytes: Long = 64 * Mib,
      maxRows: Option[Long] = None
  ): (Try[ParquetExportFile.Written], ParquetExportFile.Ended) =
    var ended: Option[ParquetExportFile.Ended] = None
    val outcome                                = Try(
      ParquetExportFile.writeTo(reader, dir, file, maxBytes, maxRows, e => ended = Some(e))
    )
    withClue("a write that started reports how it ended: ")(ended should not be empty)
    (outcome, ended.get)

  /** The stream DuckDB took was released, which closed the view it read, and the export's allocator
    * held nothing once the connection and the stream were closed.
    */
  private def leftNothing(e: ParquetExportFile.Ended): Unit =
    e.released shouldBe true
    e.viewClosed shouldBe true
    e.leftAllocated shouldBe 0L

  "ParquetExportFile" should "write the whole result and count its rows" in inTempDir { dir =>
    val reader = new StoppableReader(TestArrow.readerFor("SELECT i FROM range(0, 3000) t(i)"))
    try
      val w = ParquetExportFile.write(reader, dir, maxBytes = 64 * Mib, maxRows = None)
      w.rows shouldBe 3000
      w.bytes shouldBe Files.size(w.path)
      w.path.getParent shouldBe dir
      count(w.path) shouldBe 3000L * 1000000 + (0L until 3000L).sum
    finally reader.close()
  }

  it should "stop past its size limit" in inTempDir { dir =>
    val reader = TestArrow.readerFor("SELECT i, md5(i::VARCHAR) AS h FROM range(0, 3000000) t(i)")
    try
      val e = intercept[ExportLimitExceeded] {
        ParquetExportFile.write(reader, dir, maxBytes = Mib, maxRows = None)
      }
      e.code shouldBe "too_large"
    finally reader.close()
  }

  it should "stop past its row limit" in inTempDir { dir =>
    val reader = TestArrow.readerFor("SELECT i FROM range(0, 5000) t(i)")
    try
      intercept[ExportLimitExceeded] {
        ParquetExportFile.write(reader, dir, maxBytes = 64 * Mib, maxRows = Some(100))
      }.code shouldBe "too_many_rows"
    finally reader.close()
  }

  it should "answer what stopped the reader, not DuckDB's error" in inTempDir { dir =>
    val r = new StoppableReader(TestArrow.readerFor("SELECT i FROM range(0, 5000) t(i)"))
    try
      r.stop(RouterFailure.TimedOut("the statement passed its time limit"))
      val e = intercept[StatementStopped] {
        ParquetExportFile.write(r, dir, maxBytes = 64 * Mib, maxRows = None)
      }
      e.failure shouldBe RouterFailure.TimedOut("the statement passed its time limit")
    finally r.close()
  }

  it should "answer the reader's own transport failure, not DuckDB's error" in inTempDir { dir =>
    val lost = QuackWireError.Transient("the node went away")
    val r    = new StoppableReader(
      new FailingAfter(TestArrow.readerFor("SELECT i FROM range(0, 5000) t(i)"), 2, lost)
    )
    try
      val (outcome, ended) = observed(r, dir, dir.resolve("export.parquet"))
      outcome match
        case Failure(t) => t shouldBe theSameInstanceAs(lost)
        case Success(w) => fail(s"wrote $w")
      ended.copyError should not be empty
      leftNothing(ended)
    finally r.close()
  }

  it should "leave the stream released, the view closed and its allocator empty, " +
    "and the routed reader open" in inTempDir { dir =>
      val routed = new Delegating(TestArrow.readerFor("SELECT i FROM range(0, 3000) t(i)"))
      val reader = new StoppableReader(routed)
      val (outcome, ended) = observed(reader, dir, dir.resolve("export.parquet"))
      outcome.get.rows shouldBe 3000
      ended.movedAtRegistration shouldBe true
      ended.copyError shouldBe None
      leftNothing(ended)
      // The router's close owns the routed reader: the write never closes it.
      routed.wasClosed.get shouldBe false
      reader.close()
      routed.wasClosed.get shouldBe true

      // Past a limit, the export's allocator is just as empty.
      val again                   = TestArrow.readerFor("SELECT i FROM range(0, 5000) t(i)")
      val (limited, limitedEnded) =
        observed(again, dir, dir.resolve("limited.parquet"), maxRows = Some(100))
      limited.failed.get shouldBe a[ExportLimitExceeded]
      leftNothing(limitedEnded)
      again.close()
    }

  it should "refuse a file outside its folder, naming the file" in inTempDir { dir =>
    inTempDir { other =>
      val target = other.resolve("x.parquet")
      val reader = TestArrow.readerFor("SELECT 1 AS x")
      try
        val (outcome, ended) = observed(reader, dir, target)
        val err              = outcome.failed.get
        err shouldBe a[SQLException]
        err.getMessage should include("Permission")
        // The COPY's own target is refused, not some earlier statement.
        err.getMessage should include(target.toString)
        Files.exists(target) shouldBe false
        leftNothing(ended)
      finally reader.close()
    }
  }

  it should "cancel the COPY once the file passes its size limit" in inTempDir { dir =>
    val reader = TestArrow.readerFor("SELECT i, 'x' || i AS s FROM range(0, 200000000) t(i)")
    try
      val started          = System.nanoTime()
      val (outcome, ended) = observed(reader, dir, dir.resolve("big.parquet"), maxBytes = Mib)
      info(
        s"COPY error: ${ended.copyError.map(_.linesIterator.next())}, " +
          s"over the limit after ${ended.overrunAt.map(t => (t - started) / 1000000)} ms, " +
          s"COPY ended after ${(ended.copyEndedAt - started) / 1000000} ms"
      )
      outcome.failed.get match
        case e: ExportLimitExceeded => e.code shouldBe "too_large"
        case other                  => fail(s"not the size limit: $other")
      // The COPY ended because of the cancel, not before it for another reason.
      ended.overrunAt should not be empty
      ended.copyError.get should include("Interrupted")
      (ended.copyEndedAt - ended.overrunAt.get) should be < 5L * 1000 * 1000 * 1000
      (ended.copyEndedAt - started) should be < 60L * 1000 * 1000 * 1000
      leftNothing(ended)
    finally reader.close()
  }

  it should "stop the routed reader too when the size limit passes while a read waits" in
    inTempDir { dir =>
      // A read blocked on the node does not see DuckDB's interrupt: only stopping the routed
      // reader, which has the node interrupt the statement, ends it.
      val node = new WaitsOnNode(
        TestArrow.readerFor("SELECT i, md5(i::VARCHAR) AS h FROM range(0, 3000000) t(i)"),
        fast = 600
      )
      val reader = new StoppableReader(node)
      try
        val (outcome, ended) =
          observed(reader, dir, dir.resolve("export.parquet"), maxBytes = Mib)
        outcome.failed.get match
          case e: ExportLimitExceeded => e.code shouldBe "too_large"
          case other                  => fail(s"not the size limit: $other")
        ended.overrunAt should not be empty
        node.interrupted.getCount shouldBe 0L
        reader.stoppedWith.map(_.getClass) shouldBe Some(classOf[RouterFailure.Cancelled])
        (ended.copyEndedAt - ended.overrunAt.get) should be < 5L * 1000 * 1000 * 1000
        leftNothing(ended)
        node.wasClosed.get shouldBe false
      finally reader.close()
    }

  it should "answer a kill that comes while a read waits on the node, within seconds" in
    inTempDir { dir =>
      val node    = new WaitsOnNode(TestArrow.readerFor("SELECT i FROM range(0, 50000) t(i)"), 3)
      val reader  = new StoppableReader(node)
      val killed  = RouterFailure.Cancelled("killed by an admin")
      val stopped = new AtomicReference[java.lang.Long](null)
      val killer  = new Thread(() => {
        Thread.sleep(500)
        stopped.set(System.nanoTime())
        reader.stop(killed)
        ()
      })
      try
        killer.start()
        val (outcome, ended) = observed(reader, dir, dir.resolve("export.parquet"))
        killer.join(10000)
        outcome.failed.get match
          case e: StatementStopped => e.failure shouldBe theSameInstanceAs(killed)
          case other               => fail(s"not the kill: $other")
        node.interrupted.getCount shouldBe 0L
        ended.overrunAt shouldBe None
        (ended.copyEndedAt - stopped.get) should be < 5L * 1000 * 1000 * 1000
        leftNothing(ended)
      finally reader.close()
    }

  /** Every type the brief names, NULLs included; `kind` is an ENUM. */
  private val Typed =
    """SELECT i::INTEGER AS id,
      |  CASE WHEN i % 7 = 0 THEN NULL ELSE i::HUGEINT * 100000000000000000000000 END AS huge,
      |  ('00000000-0000-4000-8000-' || lpad(i::VARCHAR, 12, '0'))::UUID AS u,
      |  to_months(i % 12) + to_days(i) + to_microseconds(i * 1001) AS iv,
      |  TIME '01:02:03.123456' + to_microseconds(i * 1000003) AS t,
      |  CASE WHEN i % 5 = 0 THEN NULL ELSE ('blob' || i)::BLOB END AS b,
      |  (i * 1.25)::DECIMAL(12,2) AS d12,
      |  (i::DECIMAL(38,10) / 7)::DECIMAL(38,10) AS d38,
      |  TIMESTAMPTZ '2026-01-01 00:00:00.123456+00' + to_microseconds(i * 3600000001) AS ts,
      |  CASE WHEN i % 3 = 0 THEN NULL ELSE [i, i + 1] END AS xs,
      |  {'a': i, 'b': 'x' || i, 'c': [i::DOUBLE]} AS st,
      |  CAST(CASE WHEN i % 2 = 0 THEN 'e0' ELSE 'e1' END AS ENUM('e0', 'e1')) AS kind
      |FROM range(1, 3001) t(i)""".stripMargin

  it should "keep each column's type and values, but for the changes pinned here" in inTempDir {
    dir =>
      val reader = new StoppableReader(TestArrow.readerFor(Typed))
      try
        val w      = ParquetExportFile.write(reader, dir, maxBytes = 64 * Mib, maxRows = None)
        val file   = s"read_parquet(${quoted(w.path)})"
        val source = types(Typed)
        val got    = types(s"SELECT * FROM $file")
        info("source columns: " + source.map(_.mkString(" ")).mkString(", "))
        info("parquet columns: " + got.map(_.mkString(" ")).mkString(", "))
        source shouldBe List(
          List("id", "INTEGER"),
          List("huge", "HUGEINT"),
          List("u", "UUID"),
          List("iv", "INTERVAL"),
          List("t", "TIME"),
          List("b", "BLOB"),
          List("d12", "DECIMAL(12,2)"),
          List("d38", "DECIMAL(38,10)"),
          List("ts", "TIMESTAMP WITH TIME ZONE"),
          List("xs", "BIGINT[]"),
          List("st", "STRUCT(a BIGINT, b VARCHAR, c DOUBLE[])"),
          List("kind", "ENUM('e0', 'e1')")
        )
        got shouldBe source.map {
          // O4: DuckDB's Arrow scan reads the dictionary-encoded ENUM as its values.
          case List("kind", _) => List("kind", "VARCHAR")
          // A node exports HUGEINT as Arrow's Decimal128(38, 0) (Arrow has no 128-bit integer).
          case List("huge", _) => List("huge", "DECIMAL(38,0)")
          // and UUID as text (Arrow's UUID extension type only under arrow_lossless_conversion).
          case List("u", _) => List("u", "VARCHAR")
          case other        => other
        }
        val text = source.map(c => s"${c.head}::VARCHAR AS ${c.head}").mkString(", ")
        // Parquet's INTERVAL holds milliseconds: the microseconds below them are cut off.
        val expected = source
          .map {
            case List("iv", _) => "date_trunc('millisecond', iv)::VARCHAR AS iv"
            case c             => s"${c.head}::VARCHAR AS ${c.head}"
          }
          .mkString(", ")
        // Every row but i = 1000, 2000 and 3000 holds microseconds below its milliseconds.
        rows(s"SELECT count(*) FROM ($Typed) WHERE iv <> date_trunc('millisecond', iv)") shouldBe
          List(List("2997"))
        val back = rows(s"SELECT $text FROM $file ORDER BY id")
        val from = rows(s"SELECT $expected FROM ($Typed) ORDER BY id")
        back should have size 3000
        val differing = source.indices.filter(i => back.map(_(i)) != from.map(_(i))).map { i =>
          val at = back.indices.find(r => back(r)(i) != from(r)(i)).get
          s"${source(i).head}: ${from(at)(i)} became ${back(at)(i)}"
        }
        differing shouldBe Nil
      finally reader.close()
  }

  it should "keep HUGEINT values past 38 digits, and UHUGEINT ones as the answer has them" in
    inTempDir { dir =>
      val sql =
        """SELECT 1 AS id, 170141183460469231731687303715884105727::HUGEINT AS h,
          |  340282366920938463463374607431768211455::UHUGEINT AS u
          |UNION ALL SELECT 2, (-170141183460469231731687303715884105727)::HUGEINT - 1, 0::UHUGEINT
          |UNION ALL SELECT 3, 99999999999999999999999999999999999999::HUGEINT,
          |  99999999999999999999999999999999999999::UHUGEINT
          |ORDER BY id""".stripMargin
      // The routed answer itself carries a UHUGEINT as Arrow's Decimal128(38, 0) of its 128 bits,
      // so one at or past 2^127 already reads negative there, before any file is written.
      val answer = TestArrow.readerFor(sql)
      try
        answer.loadNextBatch() shouldBe true
        answer.getVectorSchemaRoot.getVector("u").getObject(0).toString shouldBe "-1"
      finally answer.close()
      val reader = TestArrow.readerFor(sql)
      try
        val (outcome, ended) = observed(reader, dir, dir.resolve("export.parquet"))
        val file             = s"read_parquet(${quoted(outcome.get.path)})"
        types(s"SELECT * FROM $file") shouldBe
          List(List("id", "INTEGER"), List("h", "DECIMAL(38,0)"), List("u", "DECIMAL(38,0)"))
        // Read as JDBC decimals: DuckDB 2.0.1's own text cast of the HUGEINT minimum fails.
        rows(s"SELECT id, h, u FROM $file ORDER BY id") shouldBe List(
          List("1", "170141183460469231731687303715884105727", "-1"),
          List("2", "-170141183460469231731687303715884105728", "0"),
          List(
            "3",
            "99999999999999999999999999999999999999",
            "99999999999999999999999999999999999999"
          )
        )
        leftNothing(ended)
      finally reader.close()
    }
