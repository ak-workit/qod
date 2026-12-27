package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.{RouterFailure, StatementStopped, StoppableReader}
import ai.starlake.quack.ondemand.InProcessDuckDb
import org.apache.arrow.c.{ArrowArrayStream, Data}
import org.apache.arrow.memory.{BufferAllocator, RootAllocator}
import org.apache.arrow.vector.VectorSchemaRoot
import org.apache.arrow.vector.dictionary.Dictionary
import org.apache.arrow.vector.ipc.ArrowReader
import org.apache.arrow.vector.types.pojo.{ArrowType, Field, Schema}
import org.duckdb.DuckDBConnection

import java.nio.file.{Files, Path}
import java.sql.{DriverManager, SQLException, Statement}
import java.util.concurrent.atomic.{AtomicBoolean, AtomicReference}
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.jdk.CollectionConverters.*
import scala.util.{Failure, Success, Try}

/** An Arrow result to a Parquet file of the manager's (issue 495, decision 12), through an
  * in-process DuckDB: `registerArrowStream`, then `COPY ... (FORMAT parquet)` into `dir`, with
  * `dir` the one folder allowed and external access off, set in that order before the registration.
  * The stream's name and the path are the manager's; of the caller's text only column names reach a
  * statement, each as a quoted identifier with every `"` doubled. Each write opens its own
  * `jdbc:duckdb:` instance, so one write's settings never reach another's.
  *
  * Memory and spills, set before the lock-down as named constants (no setting of the operator's):
  *   - [[MemoryLimit]] (256 MB), DuckDB's own bound, in native memory outside the JVM heap. Its
  *     default is 80% of the host (or of the container's cgroup limit on Linux): one wide export
  *     reached 752 MB of resident memory there. The Arrow input is read where it lies, in the
  *     routed reader's own allocator, so the bound holds what the writer buffers: measured on this
  *     path, a 32 MB row group needed at most about 140 MB (rows of 50 KB to 200 KB, compressible
  *     or not, and 200 narrow columns, in batches of 1024 or 2048 rows), and 128 MB was too little
  *     for compressible wide rows; 256 MB leaves that much again. Four exports at once
  *     (`QOD_EXPORT_MAX_CONCURRENT`'s default) take at most 1 GiB of native memory as DuckDB counts
  *     it, and 64 (its maximum) 16 GiB.
  *   - [[RowGroupBytes]] (`ROW_GROUP_SIZE_BYTES '32MB'`): without it the writer buffers a whole
  *     122880-row group before it writes any, which for rows of 2 KB already passes 256 MB. A
  *     memory limit alone therefore breaks wide exports; the two go together. Narrow rows still
  *     reach the 122880 rows first.
  *   - [[Threads]] (1): one worker, which keeps the rows in the answer's order and the instance at
  *     one thread (as [[InProcessDuckDb.properties]] does; set again here, as the order depends on
  *     it).
  *   - [[SpillFolder]] under `dir` as `temp_directory`: DuckDB's default is `.tmp` under the
  *     manager's working directory, which every instance shares (one closing deletes the others'
  *     `duckdb_temp_*` files) and which may be read-only in the image. Under `dir` it lies inside
  *     the one folder allowed and goes with it.
  *
  * `USE_TMP_FILE false`: DuckDB writes the path itself, never a file beside it it renames at the
  * end, so the watcher reads the size of what is being written.
  *
  * The COPY reads every column as DuckDB names it (its scan renames a repeated name), each column
  * whose type holds an INTERVAL anywhere (at the top, or in a list, struct, map or union) cast to
  * VARCHAR under its own name, in its place (owner ruling): Parquet's INTERVAL holds no
  * microseconds, its text keeps them. Which columns is read from the answer's Arrow schema, their
  * names from DuckDB's description of the stream, matched by position; an answer with no such
  * column is read as `*`.
  *
  * Limits (decisions 14 and 15): a watcher cancels the COPY once the file passes `maxBytes`, and
  * stops the routed reader too when it is a [[StoppableReader]], since DuckDB checks its interrupt
  * only between batches and a read blocked on the node would otherwise hold the COPY until the
  * node's next batch; past `maxRows` rows the reader view throws. Either is answered with
  * [[ExportLimitExceeded]]. A failure of the reader's own (a kill or time limit's
  * [[StatementStopped]], a lost node's transport error) is answered as itself, never as the COPY's
  * `SQLException`, which only wraps it.
  *
  * The stream is exported with a child allocator of the root that owns the reader's buffers (in
  * production Main's `arrowAllocator`): the export loads each batch's buffers into a vector of its
  * own, and Arrow refuses to associate a buffer with an allocator of another root. DuckDB releases
  * the stream once the COPY consumed it or its connection closes; the release closes the view it
  * read, never the routed reader, which its owner closes. The child must hold nothing after that: a
  * leak fails a write that otherwise succeeded, and is only logged (by Arrow, at ERROR) under the
  * failure of one that did not.
  *
  * Types: a column is written with the type DuckDB reads from its Arrow form, which is its own type
  * but for these, each pinned by `ParquetExportFileSpec`: an ENUM is written as VARCHAR with its
  * values (the dictionary-encoded column is read as its values; owner ruling O4); a column holding
  * an INTERVAL, as VARCHAR (above), its values as DuckDB writes them, to the microsecond; a
  * HUGEINT, which a node exports as Decimal128(38, 0), as DECIMAL(38,0), every value kept as DuckDB
  * reads it back, though one of magnitude 10^38 or more sits past the column's declared precision,
  * which another Parquet reader may refuse; a UHUGEINT likewise, one at or past 2^127 already
  * negative in the routed answer; a UUID, which a node exports as text, as VARCHAR. A column whose
  * name repeats an earlier one, ignoring case, is written as `<name>_1` (DuckDB's scan renames it),
  * its values kept.
  */
object ParquetExportFile:

  final case class Written(path: Path, bytes: Long, rows: Long)

  /** The file's name in its folder. */
  val FileName = "export.parquet"

  /** What a write left behind once it ended, whatever its outcome: `movedAtRegistration`, DuckDB
    * took the exported stream; `released`, the stream was released by the end; `viewClosed`, the
    * release closed the view DuckDB read; `leftAllocated`, the bytes the export's allocator held
    * once the connection and the stream were closed; `copyError`, the COPY's own error; `overrunAt`
    * and `copyEndedAt`, `System.nanoTime` when the file passed `maxBytes` and when the COPY ended;
    * `settings`, `memory_limit`, `threads` and `temp_directory` as the instance read them once set.
    * Read by tests.
    */
  private[exports] final case class Ended(
      movedAtRegistration: Boolean,
      released: Boolean,
      viewClosed: Boolean,
      leftAllocated: Long,
      copyError: Option[String],
      overrunAt: Option[Long],
      copyEndedAt: Long,
      settings: Map[String, String]
  )

  private val StreamName = "qod_export_src"

  /** How often the watcher reads the file's size. */
  private val WatchEveryMs = 100L

  /** DuckDB's memory bound for one export (see the class doc for why this value). */
  private[exports] val MemoryLimit = "256MB"

  /** The writer's row group bound in bytes, which keeps a wide export under [[MemoryLimit]]. */
  private[exports] val RowGroupBytes = "32MB"

  /** One worker: the rows keep the answer's order. */
  private[exports] val Threads = 1

  /** The folder under the write's own where DuckDB spills. */
  private[exports] val SpillFolder = "spill"

  /** The settings [[Ended.settings]] reports. */
  private val ReportedSettings = List("memory_limit", "threads", "temp_directory")

  private def literal(s: String): String = "'" + s.replace("'", "''") + "'"

  /** Writes every row of `reader` to [[FileName]] under `dir`, which must exist and hold nothing
    * else of anyone's.
    */
  def write(reader: ArrowReader, dir: Path, maxBytes: Long, maxRows: Option[Long]): Written =
    val folder = dir.toRealPath()
    writeTo(reader, folder, folder.resolve(FileName), maxBytes, maxRows, _ => ())

  /** [[write]] to `path`, with `allowed` the one folder the COPY may write in, telling `ended` what
    * it left behind. A `path` outside `allowed` is refused by DuckDB.
    */
  private[exports] def writeTo(
      reader: ArrowReader,
      allowed: Path,
      path: Path,
      maxBytes: Long,
      maxRows: Option[Long],
      ended: Ended => Unit
  ): Written =
    Class.forName("org.duckdb.DuckDBDriver")
    val allocator = exportAllocator(reader)
    val view      = new CountingReader(reader, maxRows)
    // The stop the watcher gives the routed reader: a failure of its own, never the reader's.
    val sizeStop  = RouterFailure.Cancelled(ExportLimitExceeded.tooLarge(maxBytes).getMessage)
    val overrunAt = new AtomicReference[java.lang.Long](null)
    val copyError = new AtomicReference[String](null)
    val copyEnd   = new AtomicReference[java.lang.Long](null)
    val moved     = new AtomicBoolean(false)
    val released  = new AtomicBoolean(false)
    val settings  = new AtomicReference[Map[String, String]](Map.empty)

    /** The failure a COPY that failed with `e` answers. */
    def failureOf(e: SQLException): Throwable =
      val own = view.failure.filterNot(t => StatementStopped.in(t).exists(_.failure eq sizeStop))
      own
        .orElse(Option.when(overrunAt.get != null)(ExportLimitExceeded.tooLarge(maxBytes)))
        .getOrElse(e)

    def copy(st: Statement, select: String): Unit =
      val finished = new CountDownLatch(1)
      val watcher  = new Thread(
        () => {
          var over = false
          while !over && !finished.await(WatchEveryMs, TimeUnit.MILLISECONDS) do
            over = Try(Files.size(path)).getOrElse(0L) > maxBytes
          if over then
            overrunAt.set(System.nanoTime())
            Try(st.cancel())
            reader match
              case s: StoppableReader => Try(s.stop(sizeStop))
              case _                  => ()
        },
        "qod-export-parquet-size"
      )
      watcher.setDaemon(true)
      watcher.start()
      try
        st.execute(
          s"COPY (SELECT $select FROM $StreamName) TO ${literal(path.toString)} (FORMAT parquet, " +
            s"COMPRESSION zstd, ROW_GROUP_SIZE_BYTES ${literal(RowGroupBytes)}, USE_TMP_FILE false)"
        )
      catch
        case e: SQLException =>
          copyError.set(e.getMessage)
          throw failureOf(e)
      finally
        copyEnd.set(System.nanoTime())
        finished.countDown()
        // Never replaces the COPY's outcome: an interrupt of this thread is kept for its caller.
        try watcher.join(5000)
        catch case _: InterruptedException => Thread.currentThread().interrupt()

    val outcome = Try {
      val stream = ArrowArrayStream.allocateNew(allocator)
      try
        val conn = DriverManager
          .getConnection("jdbc:duckdb:", InProcessDuckDb.properties)
          .asInstanceOf[DuckDBConnection]
        try
          val st = conn.createStatement()
          try
            st.execute(s"SET threads = $Threads")
            st.execute(s"SET memory_limit = ${literal(MemoryLimit)}")
            st.execute(s"SET temp_directory = ${literal(allowed.resolve(SpillFolder).toString)}")
            settings.set(read(st, ReportedSettings))
            st.execute(s"SET allowed_directories = [${literal(allowed.toString + "/")}]")
            st.execute("SET enable_external_access = false")
            Data.exportArrayStream(allocator, view, stream)
            conn.registerArrowStream(StreamName, stream)
            moved.set(stream.snapshot().release == 0L)
            copy(st, projection(columnNames(st), view.getVectorSchemaRoot.getSchema))
          finally st.close()
        finally conn.close()
      finally
        // Exported but never taken by DuckDB: released here, which closes the view.
        if stream.snapshot().release != 0L then Try(stream.release())
        released.set(stream.snapshot().release == 0L)
        stream.close()
    }
    val left    = allocator.getAllocatedMemory
    val closing = Try(allocator.close())
    ended(
      Ended(
        moved.get,
        released.get,
        view.closed,
        left,
        Option(copyError.get),
        Option(overrunAt.get).map(_.longValue),
        Option(copyEnd.get).fold(System.nanoTime())(_.longValue),
        settings.get
      )
    )
    outcome match
      case Failure(t)  => throw t
      case Success(()) =>
        closing.get
        val size = Files.size(path)
        if size > maxBytes || overrunAt.get != null then
          throw ExportLimitExceeded.tooLarge(maxBytes)
        Written(path, size, view.rows)

  /** The registered stream's columns as DuckDB names them, in order. */
  private def columnNames(st: Statement): List[String] =
    val rs = st.executeQuery(s"DESCRIBE SELECT * FROM $StreamName")
    try Iterator.continually(rs.next()).takeWhile(identity).map(_ => rs.getString(1)).toList
    finally rs.close()

  /** The COPY's projection over columns DuckDB names `names`, whose Arrow fields are `schema`'s:
    * `*` when no column holds an INTERVAL, else each column in its place, one that holds an
    * INTERVAL cast to VARCHAR under its own name.
    */
  private[exports] def projection(names: List[String], schema: Schema): String =
    val fields = schema.getFields.asScala.toList
    if fields.size != names.size then
      throw new IllegalStateException(
        s"the answer has ${fields.size} columns and DuckDB reads ${names.size}"
      )
    if !fields.exists(holdsInterval) then "*"
    else
      names
        .zip(fields)
        .map { (name, field) =>
          val id = identifier(name)
          if holdsInterval(field) then s"CAST($id AS VARCHAR) AS $id" else id
        }
        .mkString(", ")

  /** Whether `field`, or any field within it, is an INTERVAL. */
  private def holdsInterval(field: Field): Boolean =
    field.getType.isInstanceOf[ArrowType.Interval] ||
      field.getChildren.asScala.exists(holdsInterval)

  private def identifier(name: String): String = "\"" + name.replace("\"", "\"\"") + "\""

  /** Each of `names` as `current_setting` reads it. */
  private def read(st: Statement, names: List[String]): Map[String, String] =
    val rs = st.executeQuery(
      names.map(n => s"current_setting(${literal(n)})::VARCHAR").mkString("SELECT ", ", ", "")
    )
    try
      rs.next()
      names.zipWithIndex.map((n, i) => n -> rs.getString(i + 1)).toMap
    finally rs.close()

  /** A child of the root that owns `reader`'s buffers, read from its vectors: the stream must be
    * exported under that root.
    */
  private def exportAllocator(reader: ArrowReader): BufferAllocator =
    reader.getVectorSchemaRoot.getFieldVectors.asScala.headOption match
      case Some(vector) =>
        vector.getAllocator.getRoot.newChildAllocator("qod-export-parquet", 0, Long.MaxValue)
      case None =>
        throw new IllegalArgumentException("an answer with no column cannot be written to Parquet")

/** The view of a routed answer DuckDB reads: every call goes to `underlying` but `close`, which the
  * router's own close owns (DuckDB's release of the stream only marks the view closed). It counts
  * rows against `maxRows` and keeps the first failure, so the COPY's `SQLException` can be answered
  * with what really stopped it (a kill, a time limit, a lost node).
  */
private[exports] final class CountingReader(underlying: ArrowReader, maxRows: Option[Long])
    extends ArrowReader(CountingReader.NoAllocation):

  @volatile private var seen                     = 0L
  @volatile private var first: Option[Throwable] = None
  @volatile private var wasClosed                = false

  def rows: Long                 = seen
  def failure: Option[Throwable] = first
  def closed: Boolean            = wasClosed

  override def loadNextBatch(): Boolean =
    try
      val more = underlying.loadNextBatch()
      if more then
        seen += underlying.getVectorSchemaRoot.getRowCount
        maxRows.foreach(m => if seen > m then throw ExportLimitExceeded.tooManyRows(m))
      more
    catch
      case t: Throwable =>
        if first.isEmpty then first = Some(t)
        throw t

  override def getVectorSchemaRoot: VectorSchemaRoot = underlying.getVectorSchemaRoot

  override def getDictionaryVectors: java.util.Map[java.lang.Long, Dictionary] =
    underlying.getDictionaryVectors

  // The base class answers these only once it initialized itself, which this delegate never does.
  override def lookup(id: Long): Dictionary = underlying.lookup(id)

  override def getDictionaryIds: java.util.Set[java.lang.Long] = underlying.getDictionaryIds

  override def bytesRead(): Long = underlying.bytesRead()

  override def close(closeReadSource: Boolean): Unit = wasClosed = true

  override protected def readSchema(): Schema =
    underlying.getVectorSchemaRoot.getSchema

  override protected def closeReadSource(): Unit = ()

private[exports] object CountingReader:
  /** The parent class's allocator, which a delegating reader never uses: a limit of 0 bytes. */
  private val NoAllocation: BufferAllocator = new RootAllocator(0L)
