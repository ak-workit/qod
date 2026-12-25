package ai.starlake.quack.edge.adapter

/** Why a node call failed. The message is DuckDB's (or the transport's) whole text, which can quote
  * the statement: answer the client with it, never log it for a client's statement
  * ([[QuackResponse]]).
  */
enum QuackError:

  /** Retryable (5xx, connect refused, timeout). `notSent`: the statement certainly never reached
    * the node (no connection, a refused session handle, a draining node, a node that answered the
    * connection with its database closed), so another node may run it. False means it may have run
    * before its answer was lost: only a statement that is safe to repeat may be sent again. False
    * is the default, the side that never repeats a write.
    */
  case Transient(message: String, notSent: Boolean = false)
  case Permanent(message: String) // not retryable (4xx, auth, parse error)

object QuackError:

  /** `t`, raised by a node call or by reading its answer. `notSent` is a [[Transient]]'s; it has no
    * default, which would either repeat a write that may have run or never retry one that never
    * left.
    */
  def of(t: Throwable, notSent: Boolean): QuackError = t match
    case e: QuackWireError.Transient      => Transient(e.msg, notSent)
    case e: QuackWireError.Permanent      => Permanent(e.msg)
    case e: QuackHttpClient.HandleRefused => Transient(e.getMessage, notSent)
    case other => Permanent(Option(other.getMessage).getOrElse(other.toString))

/** Where a list of statements stopped ([[QuackHttpClient.queryAll]]) and why. `entry`: the index of
  * the statement it was at, None when it stopped before its first (no connection). A
  * [[QuackError.Transient]]'s `notSent` speaks of that entry: true when its statement never went
  * out, the failure being its session handle's, whatever earlier entries did.
  */
final case class ListFailure(entry: Option[Int], error: QuackError)
