package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.StoppableReader
import ai.starlake.quack.edge.adapter.TestArrow
import ai.starlake.quack.ondemand.InProcessDuckDb
import org.apache.arrow.vector.VectorSchemaRoot
import org.apache.arrow.vector.dictionary.Dictionary
import org.apache.arrow.vector.ipc.ArrowReader
import org.apache.arrow.vector.types.pojo.Schema
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.{AccessDeniedException, Files, Path}
import java.sql.DriverManager
import java.util.Comparator
import java.util.concurrent.atomic.AtomicInteger
import scala.jdk.CollectionConverters.*
import scala.util.{Try, Using}

class ManagerExportWriterSpec extends AnyFlatSpec with Matchers:

  Class.forName("org.duckdb.DuckDBDriver")

  private val PartBytes = 64 * 1024

  private val Mib = 1L << 20

  private def plan(format: ExportFormat, maxBytes: Long = 16 * Mib, maxRows: Option[Long] = None) =
    ExportWriter.Plan(format, spreadsheet = false, maxBytes = maxBytes, maxRows = maxRows)

  private def posix(p: Path): Boolean = Files.getFileStore(p).supportsFileAttributeView("posix")

  /** Runs `f` on a fresh root for export folders (its real path), removed with everything in it
    * after, any folder a test locked opened again first.
    */
  private def withRoot[A](f: Path => A): A =
    val root = Files.createTempDirectory("qod-export-writer").toRealPath()
    try f(root)
    finally
      val walk = Files.walk(root)
      try
        val all = walk.sorted(Comparator.reverseOrder[Path]()).iterator().asScala.toList
        if posix(root) then
          all
            .filter(Files.isDirectory(_))
            .foreach(d =>
              Files.setPosixFilePermissions(d, PosixFilePermissions.fromString("rwx------"))
            )
        all.foreach(p => Files.deleteIfExists(p))
      finally walk.close()

  /** The names `root` holds, sorted. */
  private def entries(root: Path): List[String] =
    val s = Files.list(root)
    try s.iterator().asScala.map(_.getFileName.toString).toList.sorted
    finally s.close()

  /** The folder the one export under `root` writes in, while it runs. */
  private def exportFolder(root: Path): Path =
    entries(root) match
      case List(name) => root.resolve(name).resolve("files")
      case other      => throw new IllegalStateException(s"export folders under the root: $other")

  /** `reader` written under `root` into `store` through a sink of `plan`'s size limit, then the
    * upload completed: the writer's answer and the object. The reader is closed after, as the
    * runner closes it, whatever the outcome.
    */
  private def upload(
      root: Path,
      plan: ExportWriter.Plan,
      reader: ArrowReader,
      store: FakeExportObjectStore = new FakeExportObjectStore
  ): (ExportWriter.Written, Array[Byte]) =
    val id   = store.start("k").toOption.get
    val sink = new MultipartSink(store, "k", id, plan.maxBytes, partBytes = PartBytes)
    try
      val w = new ManagerExportWriter(ExportWorkspace.open(root)).write(plan, reader, sink)
      store.complete("k", id, w.parts) shouldBe Right(())
      (w, store.completed("k"))
    finally reader.close()

  private def run(root: Path, plan: ExportWriter.Plan, sql: String) =
    upload(root, plan, TestArrow.readerFor(sql))

  /** Whether a folder of mode `r-x------` refuses the removal of what it holds, as it does for any
    * user but root.
    */
  private def refusesRemovals(root: Path): Boolean =
    val dir  = Files.createDirectory(root.resolve("probe"))
    val file = Files.write(dir.resolve("f"), Array[Byte](1))
    Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("r-x------"))
    val refused =
      try
        Files.delete(file)
        false
      catch case _: AccessDeniedException => true
    Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
    Files.deleteIfExists(file)
    Files.delete(dir)
    refused

  /** `inner` with every call delegated, counting the calls to `close`: the routed reader, which its
    * owner closes. With `failAt`, the read of that batch (from 1) runs `beforeFailing`, then throws
    * `failure`, as a node lost mid-answer. `onBatch` runs before each read, with its number.
    */
  private final class Recording(
      inner: ArrowReader,
      failAt: Int = Int.MaxValue,
      failure: Throwable = null,
      beforeFailing: () => Unit = () => (),
      onBatch: Int => Unit = _ => ()
  ) extends ArrowReader(TestArrow.sharedAllocator):
    val closes                                         = new AtomicInteger()
    private val loads                                  = new AtomicInteger()
    override def getVectorSchemaRoot: VectorSchemaRoot = inner.getVectorSchemaRoot
    override def getDictionaryVectors: java.util.Map[java.lang.Long, Dictionary] =
      inner.getDictionaryVectors
    override def lookup(id: Long): Dictionary                    = inner.lookup(id)
    override def getDictionaryIds: java.util.Set[java.lang.Long] = inner.getDictionaryIds
    override def loadNextBatch(): Boolean                        =
      val batch = loads.incrementAndGet()
      onBatch(batch)
      if batch < failAt then inner.loadNextBatch()
      else
        beforeFailing()
        throw failure
    override def bytesRead(): Long                     = inner.bytesRead()
    override def close(): Unit                         = close(true)
    override def close(closeReadSource: Boolean): Unit =
      closes.incrementAndGet()
      inner.close(closeReadSource)
    override protected def closeReadSource(): Unit = ()
    override protected def readSchema(): Schema    = inner.getVectorSchemaRoot.getSchema

  "ManagerExportWriter" should "write CSV through the sink" in withRoot { root =>
    val (w, bytes) = run(root, plan(ExportFormat.Csv), "SELECT i FROM range(0, 3) t(i)")
    (w.rows, w.bytes) shouldBe (3L, bytes.length.toLong)
    new String(bytes, UTF_8) shouldBe "i\r\n0\r\n1\r\n2\r\n"
    // The spreadsheet form, as the plan asks: a byte order mark, then a guarded text cell.
    val (s, sheet) = run(
      root,
      plan(ExportFormat.Csv).copy(spreadsheet = true),
      "SELECT '=1+1' AS f"
    )
    s.rows shouldBe 1L
    sheet.take(3).toList shouldBe List(0xef.toByte, 0xbb.toByte, 0xbf.toByte)
    new String(sheet.drop(3), UTF_8) shouldBe "f\r\n'=1+1\r\n"
    entries(root) shouldBe Nil
  }

  it should "write Parquet through the sink and leave no temporary file" in withRoot { root =>
    val (w, bytes) = run(
      root,
      plan(ExportFormat.Parquet),
      "SELECT i, md5(i::VARCHAR) AS h FROM range(0, 100000) t(i)"
    )
    w.rows shouldBe 100000L
    w.bytes shouldBe bytes.length.toLong
    w.parts.size should be > 1
    val file = Files.createTempFile("qod-export-check", ".parquet")
    try
      Files.write(file, bytes)
      val c = DriverManager.getConnection("jdbc:duckdb:", InProcessDuckDb.properties)
      try
        val rs = c
          .createStatement()
          .executeQuery(
            s"SELECT count(*), sum(i), count(DISTINCT h) FROM read_parquet('$file')"
          )
        rs.next()
        (rs.getLong(1), rs.getLong(2), rs.getLong(3)) shouldBe
          (100000L, (0L until 100000L).sum, 100000L)
      finally c.close()
    finally Files.deleteIfExists(file)
    entries(root) shouldBe Nil
  }

  it should "remove its temporary folder when the Parquet write fails" in withRoot { root =>
    intercept[ExportLimitExceeded] {
      run(root, plan(ExportFormat.Parquet, maxRows = Some(10)), "SELECT i FROM range(0, 100) t(i)")
    }.code shouldBe "too_many_rows"
    entries(root) shouldBe Nil
  }

  it should "let the CSV encoder's row limit through, with nothing finished" in withRoot { root =>
    val store = new FakeExportObjectStore
    intercept[ExportLimitExceeded] {
      upload(
        root,
        plan(ExportFormat.Csv, maxRows = Some(10)),
        TestArrow.readerFor("SELECT i FROM range(0, 100) t(i)"),
        store
      )
    }.code shouldBe "too_many_rows"
    // A finish would have uploaded what the sink holds as the last part.
    store.calls.toList shouldBe List("start")
    store.completed shouldBe empty
    entries(root) shouldBe Nil
  }

  it should "stop a Parquet write past its size limit and remove its folder" in withRoot { root =>
    val store  = new FakeExportObjectStore
    val reader = new StoppableReader(
      TestArrow.readerFor("SELECT i, md5(i::VARCHAR) AS h FROM range(0, 3000000) t(i)")
    )
    intercept[ExportLimitExceeded] {
      upload(root, plan(ExportFormat.Parquet, maxBytes = Mib), reader, store)
    }.code shouldBe "too_large"
    store.calls.toList shouldBe List("start")
    entries(root) shouldBe Nil
  }

  it should "answer the reader's own failure of a Parquet write and remove its folder, " +
    "spills included" in withRoot { root =>
      val lost   = new RuntimeException("the node went away")
      val store  = new FakeExportObjectStore
      val reader = new Recording(
        TestArrow.readerFor("SELECT i FROM range(0, 5000) t(i)"),
        failAt = 3,
        failure = lost,
        beforeFailing = () =>
          val spill = Files.createDirectories(
            exportFolder(root).resolve(ParquetExportFile.SpillFolder).resolve("a")
          )
          Files.write(spill.resolve("duckdb_temp_block-1.block"), new Array[Byte](4096))
      )
      val e = intercept[RuntimeException] {
        upload(root, plan(ExportFormat.Parquet), reader, store)
      }
      e shouldBe theSameInstanceAs(lost)
      store.calls.toList shouldBe List("start")
      entries(root) shouldBe Nil
    }

  it should "answer a part the store refused during the Parquet copy and remove its folder" in
    withRoot { root =>
      val store = new FakeExportObjectStore
      store.failPart = Some(StoreFailure(Some(403), transient = false))
      val e = intercept[ExportStoreFailed] {
        upload(
          root,
          plan(ExportFormat.Parquet),
          TestArrow.readerFor("SELECT i, md5(i::VARCHAR) AS h FROM range(0, 100000) t(i)"),
          store
        )
      }
      e.failure shouldBe StoreFailure(Some(403), transient = false)
      // The first part refused, nothing more sent: no other part and no finish.
      store.calls.toList shouldBe List("start", "part")
      entries(root) shouldBe Nil
    }

  it should "answer a failed write's own failure when its folder cannot be removed" in withRoot {
    root =>
      assume(posix(root), "POSIX permissions only")
      val refuses = refusesRemovals(root)
      val lost    = new RuntimeException("the node went away")
      val reader  = new Recording(
        TestArrow.readerFor("SELECT i FROM range(0, 5000) t(i)"),
        failAt = 2,
        failure = lost,
        beforeFailing = () =>
          val locked = Files.createDirectory(exportFolder(root).resolve("locked"))
          Files.write(locked.resolve("f"), Array[Byte](1))
          Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("r-x------"))
      )
      val e = intercept[RuntimeException](upload(root, plan(ExportFormat.Parquet), reader))
      e shouldBe theSameInstanceAs(lost)
      // The removal failed (for any user but root, who removes it all), which is only a warning.
      if refuses then entries(root).size shouldBe 1
  }

  it should "write Parquet after everything under its temporary folder was removed" in withRoot {
    root =>
      val writer        = new ManagerExportWriter(ExportWorkspace.open(root))
      def write(): Long =
        val store = new FakeExportObjectStore
        val id    = store.start("k").toOption.get
        val sink  = new MultipartSink(store, "k", id, 16 * Mib, partBytes = PartBytes)
        Using.resource(TestArrow.readerFor("SELECT i FROM range(0, 100) t(i)"))(
          writer.write(plan(ExportFormat.Parquet), _, sink).rows
        )
      write() shouldBe 100L
      // As an operating system's cleaner does to a folder nobody touched for days.
      entries(root).foreach { name =>
        Using.resource(Files.walk(root.resolve(name)))(
          _.sorted(Comparator.reverseOrder[Path]()).forEach(p => Files.delete(p))
        )
      }
      write() shouldBe 100L
  }

  it should "leave nothing of a Parquet write that the workspace's close cuts" in withRoot { root =>
    val workspace = ExportWorkspace.open(root)
    val store     = new FakeExportObjectStore
    val id        = store.start("k").toOption.get
    val sink      = new MultipartSink(store, "k", id, 16 * Mib, partBytes = PartBytes)
    var running   = 0
    val reader    = new Recording(
      TestArrow.readerFor("SELECT i FROM range(0, 100000) t(i)"),
      onBatch = n =>
        if n == 2 then
          running = entries(root).size
          workspace.close()
          entries(root) shouldBe Nil
    )
    // The rows go on coming, as they do for a run that outlasts its stop.
    val cut = Using.resource(reader)(r =>
      Try(new ManagerExportWriter(workspace).write(plan(ExportFormat.Parquet), r, sink))
    )
    running shouldBe 1
    cut.isFailure shouldBe true
    store.calls.toList shouldBe List("start")
    entries(root) shouldBe Nil
  }

  it should "never close the routed reader, whatever the outcome" in withRoot { root =>
    val cases = for
      format  <- List(ExportFormat.Csv, ExportFormat.Parquet)
      maxRows <- List(None, Some(10L))
    yield (format, maxRows)
    cases.foreach { (format, maxRows) =>
      val reader = new Recording(TestArrow.readerFor("SELECT i FROM range(0, 3000) t(i)"))
      try
        val store   = new FakeExportObjectStore
        val id      = store.start("k").toOption.get
        val sink    = new MultipartSink(store, "k", id, 16 * Mib, partBytes = PartBytes)
        val outcome = Try(
          new ManagerExportWriter(ExportWorkspace.open(root))
            .write(plan(format, maxRows = maxRows), reader, sink)
        )
        withClue(s"$format with the row limit $maxRows: ") {
          outcome.isSuccess shouldBe maxRows.isEmpty
          reader.closes.get shouldBe 0
        }
      finally reader.close()
    }
    entries(root) shouldBe Nil
  }
