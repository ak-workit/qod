package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.adapter.TestArrow
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets.UTF_8
import scala.util.Using

class CsvExportEncoderSpec extends AnyFlatSpec with Matchers:

  private final class Collect extends ExportSink:
    val out                                                       = new ByteArrayOutputStream()
    def write(bytes: Array[Byte], offset: Int, length: Int): Unit = out.write(bytes, offset, length)
    def text: String = new String(out.toByteArray, UTF_8)

  private def csv(sql: String, spreadsheet: Boolean = false, maxRows: Option[Long] = None) =
    val sink = new Collect
    val rows = Using.resource(TestArrow.readerFor(sql)) { reader =>
      new CsvExportEncoder(spreadsheet, maxRows).write(reader, sink)
    }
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

  it should "with spreadsheet, defuse a number the data edge writes as text" in {
    csv(
      "SELECT -1::HUGEINT AS h, '-infinity'::DOUBLE AS f, -1.5::DOUBLE AS d",
      spreadsheet = true
    )._2.text.drop(1) shouldBe "h,f,d\r\n'-1,'-Infinity,-1.5\r\n"
  }

  it should "refuse a result past the row limit" in {
    intercept[ExportLimitExceeded](
      csv("SELECT i FROM range(0, 10) t(i)", maxRows = Some(9))
    ).code shouldBe "too_many_rows"
    csv("SELECT i FROM range(0, 10) t(i)", maxRows = Some(10))._1 shouldBe 10
  }
