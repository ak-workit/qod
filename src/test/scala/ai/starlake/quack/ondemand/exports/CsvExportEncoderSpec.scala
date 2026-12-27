package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.adapter.TestArrow
import ai.starlake.quack.edge.rest.RestResultEncoder
import org.apache.arrow.vector.ipc.{ArrowReader, ArrowStreamReader, ArrowStreamWriter}
import org.apache.arrow.vector.{TimeMicroVector, VarCharVector, VectorSchemaRoot}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.{ByteArrayInputStream, ByteArrayOutputStream}
import java.nio.charset.StandardCharsets.UTF_8
import java.time.DateTimeException
import scala.util.Using

class CsvExportEncoderSpec extends AnyFlatSpec with Matchers:

  private final class Collect extends ExportSink:
    val out                                                       = new ByteArrayOutputStream()
    def write(bytes: Array[Byte], offset: Int, length: Int): Unit = out.write(bytes, offset, length)
    def admit(length: Long): Unit                                 = ()
    def text: String = new String(out.toByteArray, UTF_8)

  private def into(
      sink: ExportSink,
      sql: String,
      spreadsheet: Boolean = false,
      maxRows: Option[Long] = None
  ): Long =
    Using.resource(TestArrow.readerFor(sql)) { reader =>
      new CsvExportEncoder(spreadsheet, maxRows).write(reader, sink)
    }

  private def csv(sql: String, spreadsheet: Boolean = false, maxRows: Option[Long] = None) =
    val sink = new Collect
    val rows = into(sink, sql, spreadsheet, maxRows)
    (rows, sink)

  "CsvExportEncoder" should "write the data edge's form, header first" in {
    val (rows, sink) = csv(
      "SELECT 1 AS id, 'a,b' AS s, NULL::VARCHAR AS n, '' AS e, [1, 2] AS xs, " +
        "'say \"hi\"' AS q UNION ALL SELECT 2, 'plain', 'x', 'y', [], 'z' ORDER BY id"
    )
    rows shouldBe 2
    sink.text shouldBe
      "id,s,n,e,xs,q\r\n" +
      "1,\"a,b\",,\"\",\"[1,2]\",\"say \"\"hi\"\"\"\r\n" +
      "2,plain,x,y,[],z\r\n"
  }

  it should "write the header row for an answer with no rows" in {
    val (rows, sink) = csv("SELECT 1 AS a, 2 AS b WHERE false")
    rows shouldBe 0
    sink.text shouldBe "a,b\r\n"
    val (_, sheet) = csv("SELECT 1 AS a, 2 AS b WHERE false", spreadsheet = true)
    sheet.out.toByteArray.toList shouldBe
      List(0xef.toByte, 0xbb.toByte, 0xbf.toByte) ++ "a,b\r\n".getBytes(UTF_8).toList
  }

  it should "write every batch of a large result" in {
    val (rows, sink) = csv("SELECT i FROM range(0, 5000) t(i)")
    rows shouldBe 5000
    sink.text.split("\r\n").length shouldBe 5001
  }

  it should "keep formula-looking cells as stored unless spreadsheet is asked" in {
    csv("SELECT '=1+1' AS f")._2.text shouldBe "f\r\n=1+1\r\n"
  }

  it should "with spreadsheet, start with a byte order mark and defuse text cells only" in {
    val (_, sink) = csv(
      "SELECT '=1+1' AS a, '+x' AS b, '-y' AS c, '@z' AS d, -5 AS n, 'ok' AS e, '=a,b' AS g",
      spreadsheet = true
    )
    val bytes = sink.out.toByteArray
    bytes.take(3).toList shouldBe List(0xef.toByte, 0xbb.toByte, 0xbf.toByte)
    new String(bytes.drop(3), UTF_8) shouldBe
      "a,b,c,d,n,e,g\r\n'=1+1,'+x,'-y,'@z,-5,ok,\"'=a,b\"\r\n"
  }

  it should "with spreadsheet, keep a number's sign, a HUGEINT's and an integer sum's too" in {
    val sum = "(SELECT sum(x) FROM (VALUES (-40), (-2)) v(x))"
    // The data edge writes the sum, a HUGEINT, as a JSON string: the guard must not go by that.
    val edge =
      Using.resource(TestArrow.readerFor(s"SELECT $sum AS s"))(RestResultEncoder.json(_, 10))
    edge.body shouldBe "[{\"s\":\"-42\"}]"
    val (_, sink) = csv(
      s"SELECT -1::HUGEINT AS h, $sum AS s, -1.50::DECIMAL(4,2) AS d, -5::BIGINT AS b, " +
        "-1.5::DOUBLE AS f, '-infinity'::DOUBLE AS ni, 'infinity'::DOUBLE AS pi, " +
        "'nan'::DOUBLE AS nan",
      spreadsheet = true
    )
    sink.text.drop(1) shouldBe
      "h,s,d,b,f,ni,pi,nan\r\n-1,-42,-1.50,-5,-1.5,'-Infinity,Infinity,NaN\r\n"
  }

  it should "with spreadsheet, defuse an ENUM's text, whose vector holds integer indexes" in {
    csv(
      "SELECT '-x'::ENUM('-x', 'y') AS en, ['=a'::ENUM('=a', 'b')] AS le",
      spreadsheet = true
    )._2.text.drop(1) shouldBe "en,le\r\n'-x,\"[\"\"=a\"\"]\"\r\n"
  }

  it should "with spreadsheet, defuse a header name as a text cell, and only then" in {
    val sql = "SELECT 1 AS \"=x\", 2 AS \"=a,b\", 3 AS ok"
    csv(sql)._2.text shouldBe "=x,\"=a,b\",ok\r\n1,2,3\r\n"
    csv(sql, spreadsheet = true)._2.text.drop(1) shouldBe "'=x,\"'=a,b\",ok\r\n1,2,3\r\n"
  }

  it should "with spreadsheet, defuse a leading tab or carriage return, quoting a CR's field" in {
    // OWASP lists both: a spreadsheet can drop a leading tab or CR and read a formula after it.
    val sql =
      "SELECT chr(9) || '=1+1' AS \"\tt\", chr(13) || '=2' AS \"\rr\", " +
        "chr(9) || 'a,b' AS c, 'x' || chr(9) AS mid"
    csv(sql)._2.text shouldBe
      "\tt,\"\rr\",c,mid\r\n" +
      "\t=1+1,\"\r=2\",\"\ta,b\",x\t\r\n"
    csv(sql, spreadsheet = true)._2.text.drop(1) shouldBe
      "'\tt,\"'\rr\",c,mid\r\n" +
      "'\t=1+1,\"'\r=2\",\"'\ta,b\",x\t\r\n"
  }

  it should "refuse a result past the row limit" in {
    intercept[ExportLimitExceeded](
      csv("SELECT i FROM range(0, 10) t(i)", maxRows = Some(9))
    ).code shouldBe "too_many_rows"
    csv("SELECT i FROM range(0, 10) t(i)", maxRows = Some(10))._1 shouldBe 10
  }

  it should "check the row limit before a batch is written, across batches" in {
    val sql = "SELECT i FROM range(0, 2048) t(i)"
    // The limits below sit at and around a batch boundary only while a batch holds 1024 rows.
    Using.resource(TestArrow.readerFor(sql)) { reader =>
      reader.loadNextBatch() shouldBe true
      reader.getVectorSchemaRoot.getRowCount
    } shouldBe 1024
    csv(sql, maxRows = Some(2048))._1 shouldBe 2048
    for limit <- List(2047L, 1024L, 1023L) do
      val sink = new Collect
      intercept[ExportLimitExceeded](into(sink, sql, maxRows = Some(limit))).code shouldBe
        "too_many_rows"
      val lines = sink.text.split("\r\n").toVector
      lines.head shouldBe "i"
      withClue(s"limit $limit: ")((lines.size - 1).toLong should be <= limit)
    val first = new Collect
    intercept[ExportLimitExceeded](into(first, sql, maxRows = Some(1023L)))
    first.text shouldBe "i\r\n"
  }

  /** One row: a TIME no clock has, which throws once it is decoded, then a text of `length` bytes.
    */
  private def undecodable(length: Int): ArrowReader =
    val at   = new TimeMicroVector("at", TestArrow.sharedAllocator)
    val text = new VarCharVector("s", TestArrow.sharedAllocator)
    at.setSafe(0, -1L)
    text.setSafe(0, Array.fill(length)('x'.toByte))
    val out = new ByteArrayOutputStream()
    Using.resource(VectorSchemaRoot.of(at, text)) { root =>
      root.setRowCount(1)
      Using.resource(new ArrowStreamWriter(root, null, out)) { w =>
        w.start()
        w.writeBatch()
        w.end()
      }
    }
    new ArrowStreamReader(new ByteArrayInputStream(out.toByteArray), TestArrow.sharedAllocator)

  /** What writing [[undecodable]] ends with, and the bytes the sink held by then. */
  private def ending(length: Int, maxBytes: Long): (Throwable, Long) =
    val store = new FakeExportObjectStore
    val id    = store.start("k").getOrElse(fail("no upload"))
    val sink  = new MultipartSink(store, "k", id, maxBytes)
    Using.resource(undecodable(length)) { reader =>
      val t = intercept[RuntimeException](new CsvExportEncoder(false, None).write(reader, sink))
      (t, sink.bytes)
    }

  private val Header = "at,s\r\n".length.toLong

  it should "refuse a row past the file's size limit before it decodes a cell of it" in {
    // The control: a row within the limit is decoded, and its first cell throws.
    ending(94, maxBytes = 100)._1 shouldBe a[DateTimeException]
    val (t, held) = ending(95, maxBytes = 100)
    t should matchPattern { case e: ExportLimitExceeded if e.code == "too_large" => }
    t.getMessage shouldBe ExportLimitExceeded.tooLarge(100).getMessage
    held shouldBe Header
  }

  it should "refuse a row of more than 16 MiB before it decodes a cell of it" in {
    val most = 16 << 20
    ending(most, maxBytes = 1L << 30)._1 shouldBe a[DateTimeException]
    val (t, held) = ending(most + 1, maxBytes = 1L << 30)
    t should matchPattern { case e: ExportLimitExceeded if e.code == "too_large" => }
    t.getMessage shouldBe
      "one row holds more than 16 MiB, the most a CSV export takes; export it as Parquet"
    held shouldBe Header
    // The file's own limit says so first when the row passes both.
    ending(most + 1, maxBytes = 100)._1.getMessage shouldBe
      ExportLimitExceeded.tooLarge(100).getMessage
  }

  it should "write exactly the data edge's CSV" in {
    val sql =
      "SELECT range AS i, 'b'::ENUM('a', 'b') AS en, " +
        "['a'::ENUM('a', 'b'), NULL, 'b'::ENUM('a', 'b')] AS le, " +
        "(-170141183460469231731687303715884105727 + range)::HUGEINT AS h, " +
        "'\\x00\\xFF,'::BLOB AS bl, '2024-01-01 12:00:00+02'::TIMESTAMPTZ AS tz, " +
        "MAP {'k': range, 'z': NULL} AS m, " +
        "CASE WHEN range % 2 = 0 THEN union_value(n := range::INTEGER) " +
        "ELSE union_value(s := 'v,' || range) END::UNION(n INTEGER, s VARCHAR) AS u, " +
        "{'a': [1, NULL], 'b': 'x,y'} AS st, 'say \"hi\"' AS q, NULL::VARCHAR AS nul, " +
        "'' AS e, '=1+1' AS f FROM range(0, 3000)"
    val edge = Using.resource(TestArrow.readerFor(sql))(RestResultEncoder.csv(_, Int.MaxValue))
    edge.rows shouldBe 3000
    edge.more shouldBe false
    val (rows, sink) = csv(sql)
    rows shouldBe 3000
    sink.text shouldBe edge.body
  }
