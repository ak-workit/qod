package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.{RouterFailure, StatementStopped, StoppableReader}
import ai.starlake.quack.ondemand.InProcessDuckDb
import org.apache.arrow.c.{ArrowArrayStream, Data}
import org.apache.arrow.memory.{BufferAllocator, RootAllocator}
import org.apache.arrow.vector.VectorSchemaRoot
import org.apache.arrow.vector.dictionary.Dictionary
import org.apache.arrow.vector.ipc.ArrowReader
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
  * No caller text reaches its statements: the stream's name and the path are the manager's.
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
  * values (the dictionary-encoded column is read as its values; owner ruling O4); a HUGEINT, which
  * a node exports as Decimal128(38, 0), as DECIMAL(38,0), every value kept; a UHUGEINT likewise,
  * one at or past 2^127 already negative in the routed answer; a UUID, which a node exports as
  * text, as VARCHAR; an INTERVAL to the millisecond, Parquet's INTERVAL holding no microseconds.
  */
object ParquetExportFile:

  final case class Written(path: Path, bytes: Long, rows: Long)

  /** The file's name in its folder. */
  val FileName = "export.parquet"

  /** What a write left behind once it ended, whatever its outcome: `movedAtRegistration`, DuckDB
    * took the exported stream; `released`, the stream was released by the end; `viewClosed`, the
    * release closed the view DuckDB read; `leftAllocated`, the bytes the export's allocator held
    * once the connection and the stream were closed; `copyError`, the COPY's own error; `overrunAt`
    * and `copyEndedAt`, `System.nanoTime` when the file passed `maxBytes` and when the COPY ended.
    * Read by tests.
    */
  private[exports] final case class Ended(
      movedAtRegistration: Boolean,
      released: Boolean,
      viewClosed: Boolean,
      leftAllocated: Long,
      copyError: Option[String],
      overrunAt: Option[Long],
      copyEndedAt: Long
  )

  private val StreamName = "qod_export_src"

  /** How often the watcher reads the file's size. */
  private val WatchEveryMs = 100L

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

    /** The failure a COPY that failed with `e` answers. */
    def failureOf(e: SQLException): Throwable =
      val own = view.failure.filterNot(t => StatementStopped.in(t).exists(_.failure eq sizeStop))
      own
        .orElse(Option.when(overrunAt.get != null)(ExportLimitExceeded.tooLarge(maxBytes)))
        .getOrElse(e)

    def copy(st: Statement): Unit =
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
          s"COPY (SELECT * FROM $StreamName) TO ${literal(path.toString)} " +
            "(FORMAT parquet, COMPRESSION zstd)"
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
            st.execute(s"SET allowed_directories = [${literal(allowed.toString + "/")}]")
            st.execute("SET enable_external_access = false")
            Data.exportArrayStream(allocator, view, stream)
            conn.registerArrowStream(StreamName, stream)
            moved.set(stream.snapshot().release == 0L)
            copy(st)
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
        Option(copyEnd.get).fold(System.nanoTime())(_.longValue)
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

  override protected def readSchema(): org.apache.arrow.vector.types.pojo.Schema =
    underlying.getVectorSchemaRoot.getSchema

  override protected def closeReadSource(): Unit = ()

private[exports] object CountingReader:
  /** The parent class's allocator, which a delegating reader never uses: a limit of 0 bytes. */
  private val NoAllocation: BufferAllocator = new RootAllocator(0L)
