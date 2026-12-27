package ai.starlake.quack.edge.adapter

import java.util.concurrent.CountDownLatch

/** The stack a node's answer is decoded on.
  *
  * libquackwire reads an answer, exports its rows to Arrow and frees them by recursion, a few calls
  * for each level a type nests, on the thread that calls it. So an answer whose types may nest past
  * [[InPlace]] levels is decoded, its rows read and what it holds freed on a thread with
  * [[StackBytes]] of stack, whatever thread asks.
  *
  * A type can nest inside the rows alone: a VARIANT column's type is always the same, and the node
  * may send its values under the types they were made from.
  */
object NestedTypes:

  /** The nested types an answer may declare and still be decoded on the caller's thread. */
  private val InPlace = 256

  /** Memory is taken only as the stack is used. */
  private val StackBytes = 64L << 20

  /** `decode`, which decodes `messages` (a PREPARE_RESPONSE, and the FETCH_RESPONSEs that follow it
    * when it reads them all) and closes what it does not return: on this thread, or on one of its
    * own when their types may nest deeply. It answers or throws the same either way.
    */
  def decoding[A](messages: Array[Byte]*)(decode: => A): A =
    on(nested(messages*))(decode)

  /** Whether the types of `messages` may nest past [[InPlace]] levels. */
  def nested(messages: Array[Byte]*): Boolean = messages.exists(nestsPast(InPlace, _))

  /** `work` on an answer, as [[decoding]] runs it; `deep` is what [[nested]] said of the answer. */
  def on[A](deep: Boolean)(work: => A): A = if deep then onStackOf(StackBytes)(work) else work

  /** `work` on a thread with `bytes` of stack. */
  private[adapter] def onStackOf[A](bytes: Long)(work: => A): A =
    @volatile var outcome: Either[Throwable, A] = Left(new IllegalStateException("not decoded"))
    val done                                    = new CountDownLatch(1)
    val decoder                                 = new Thread(
      null,
      () =>
        try outcome = Right(work)
        catch case t: Throwable => outcome = Left(t)
        finally done.countDown(),
      "qod-decode-nested",
      bytes
    )
    decoder.setDaemon(true)
    // What the JVM throws when the system gives it no thread: the statement fails, not the manager.
    try decoder.start()
    catch
      case _: OutOfMemoryError =>
        throw QuackWireError.Permanent("the manager has no thread to read the node's answer on")
    // Not left on an interrupt: the answer it is about to give holds native memory to close.
    var interrupted = false
    var waiting     = true
    while waiting do
      try
        done.await()
        waiting = false
      catch case _: InterruptedException => interrupted = true
    if interrupted then Thread.currentThread.interrupt()
    outcome.fold(t => throw t, identity)

  /** Whether `message` holds more than `most` of the five bytes DuckDB's serializer opens a type's
    * parameters with (field 101, present, then its field 100), one for each list, struct, map,
    * array or union a type nests. Other bytes may read so too, which costs a thread and no more.
    */
  private def nestsPast(most: Int, message: Array[Byte]): Boolean =
    var found = 0
    var i     = 4 // the byte under the pattern's last, skipping ahead by what that byte can be
    while i < message.length && found <= most do
      message(i) match
        case 0x00 =>
          if message(i - 1) == 0x64 && message(i - 2) == 0x01 && message(i - 3) == 0x00 &&
            message(i - 4) == 0x65
          then
            found += 1
            i += 5
          else i += 3
        case 0x64 => i += 1
        case 0x01 => i += 2
        case 0x65 => i += 4
        case _    => i += 5
    found > most
