package ai.starlake.quack.edge.adapter

import ai.starlake.quack.edge.policy.StatementExcerpt
import org.apache.arrow.memory.{BufferAllocator, RootAllocator}
import org.apache.arrow.vector.VectorSchemaRoot
import org.apache.arrow.vector.dictionary.Dictionary
import org.apache.arrow.vector.ipc.ArrowReader

/** The reader of an answer the system principal's statement, or an engine run's final stage, gave
  * on a door (the final stage's text is the writer's, any other system send's the manager's;
  * decision 29): a node's error past the first byte reaches the caller without DuckDB's excerpt of
  * the statement ([[StatementExcerpt.strip]]), whoever the caller; every batch as the node sent it.
  * Delegation mirrors [[StampedCommitArrowReader]]: the parent class's `ensureInitialized`
  * machinery is never engaged, so its allocator never allocates. A stamped write it wraps is still
  * disarmed through it ([[CommitOnClose]]), so a caller abandoning the answer after a timeout
  * (`QueryResults.abandon`) rolls the write back.
  */
final class ExcerptWithheldReader(underlying: ArrowReader)
    extends ArrowReader(ExcerptWithheldReader.NoAllocation)
    with CommitOnClose
    with InterruptsNode:

  def disarm(): Unit = underlying match
    case c: CommitOnClose => c.disarm()
    case _                => ()

  override def tryDisarm(): Boolean = underlying match
    case c: CommitOnClose => c.tryDisarm()
    case _                => true

  override def committedAtEnd: Boolean = underlying match
    case c: CommitOnClose => c.committedAtEnd
    case _                => false

  def interruptNode(): Unit = underlying match
    case i: InterruptsNode => i.interruptNode()
    case _                 => ()

  override def loadNextBatch(): Boolean =
    try underlying.loadNextBatch()
    catch
      case QuackWireError.Permanent(m) =>
        throw QuackWireError.Permanent(StatementExcerpt.shownTo(true, m))
      case QuackWireError.Transient(m) =>
        throw QuackWireError.Transient(StatementExcerpt.shownTo(true, m))

  override def getVectorSchemaRoot: VectorSchemaRoot = underlying.getVectorSchemaRoot

  override def getDictionaryVectors: java.util.Map[java.lang.Long, Dictionary] =
    underlying.getDictionaryVectors

  // The base class answers these only once it initialized itself, which this delegate never does.
  override def lookup(id: Long): Dictionary = underlying.lookup(id)

  override def getDictionaryIds: java.util.Set[java.lang.Long] = underlying.getDictionaryIds

  override def bytesRead(): Long = underlying.bytesRead()

  override def close(closeReadSource: Boolean): Unit = underlying.close(closeReadSource)

  override protected def readSchema(): org.apache.arrow.vector.types.pojo.Schema =
    underlying.getVectorSchemaRoot.getSchema

  override protected def closeReadSource(): Unit = ()

object ExcerptWithheldReader:

  /** The parent class's allocator, which a delegating reader never uses: a limit of 0 bytes. */
  private val NoAllocation: BufferAllocator = new RootAllocator(0L)
