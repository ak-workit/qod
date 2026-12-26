package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.adapter.QuackWireError
import ai.starlake.quack.edge.policy.StatementExcerpt
import ai.starlake.quack.edge.{FlightSqlRouter, RouterFailure, StatementStopped}

/** How one try of an export ended. */
enum TryOutcome:
  case Published(rows: Long, bytes: Long)

  /** A failure that may not repeat (decision 19): the whole export runs once more. */
  case Retry(reason: String)

  case Ended(outcome: ExportOutcome)

/** What a failure means for an export (decision 19): only a node or store failure that may not
  * repeat is retried; a refusal, a limit, a timeout, a kill, a cancel or a failed check never is.
  * Texts are the router's, without any statement excerpt, or fixed ones: never a store's, nor what
  * the writer threw, which can name a local path.
  *
  * Every failure classed here came before the upload was asked to complete, or is a completion's
  * that the store then showed to have made no object, so "nothing was published" is true of it. An
  * end the store does not settle is the runner's own [[PublishUnknown]].
  */
object ExportFailures:

  val TimedOut: ExportOutcome = ExportOutcome.failed(
    "timeout",
    "the export passed its statement time limit; nothing was published"
  )

  /** The store confirmed neither the upload's completion nor that no object came of it: the file
    * may be there or not, so the text says neither, and the export is not run again.
    */
  val PublishUnknown: ExportOutcome = ExportOutcome.failed(
    "publish_unknown",
    "the object store did not confirm the export's last step; the file may be at its destination"
  )

  /** A failure of the writer that none of the classes explains (a full disk, a value the file
    * cannot hold): its own text can hold a local path or a value, so the runner logs it.
    */
  val Unexplained: TryOutcome =
    TryOutcome.Ended(ExportOutcome.failed("failed", "the export failed while reading the result"))

  /** The node's own error after the first rows. Its text can hold a value of the data, so it is
    * neither answered nor logged here: the router recorded it on the statement's row
    * (`Routed.failed`), under the rules of that row.
    */
  val NodeFailed: TryOutcome =
    TryOutcome.Ended(
      ExportOutcome.failed(
        "failed",
        "the query failed on its node while its rows were read; the statement's row in history " +
          "has the reason"
      )
    )

  /** How the router's text starts when the tenant's OPA could not decide. It is not a node's
    * failure, so it is not retried.
    */
  private val OpaOutage = "authorization service unavailable"

  def ofRouter(f: RouterFailure): TryOutcome = f match
    case RouterFailure.TimedOut(_) => TryOutcome.Ended(TimedOut)
    case RouterFailure.AccessDenied(r, _) if r == FlightSqlRouter.KilledReason =>
      TryOutcome.Ended(ExportOutcome.Killed)
    case RouterFailure.AccessDenied(r, _) =>
      TryOutcome.Ended(ExportOutcome.failed("refused", said(r)))
    case RouterFailure.Unavailable(r) if r.startsWith(OpaOutage) =>
      TryOutcome.Ended(ExportOutcome.failed("unavailable", said(r)))
    case RouterFailure.Unavailable(r) => TryOutcome.Retry(said(r))
    case other => TryOutcome.Ended(ExportOutcome.failed("failed", said(other.reason)))

  def ofStore(f: StoreFailure): TryOutcome =
    if f.transient then TryOutcome.Retry(f.text)
    else TryOutcome.Ended(ExportOutcome.failed("store_failed", f.text))

  /** What the writer threw. A limit is classed by itself, first: the Parquet writer stops the
    * answer for one, so what follows can read as a stop.
    */
  def ofThrown(t: Throwable): TryOutcome = t match
    case e: ExportLimitExceeded => TryOutcome.Ended(ExportOutcome.failed(e.code, e.getMessage))
    case e: ExportStoreFailed   => ofStore(e.failure)
    case _                      =>
      StatementStopped.in(t) match
        case Some(s) => ofRouter(s.failure)
        case None    =>
          causes(t).collectFirst { case e: QuackWireError => e } match
            case Some(_: QuackWireError.Transient) =>
              TryOutcome.Retry("the node's answer was cut short")
            case Some(_) => NodeFailed
            case None    => Unexplained

  /** The router's text as the job's row keeps it. It can quote a value of the statement's own, and
    * Postgres stores no NUL: a text holding one would keep the job's end from being recorded.
    */
  private def said(reason: String): String =
    StatementExcerpt.strip(reason).filterNot(_ == '\u0000')

  private def causes(t: Throwable): Iterator[Throwable] =
    Iterator.iterate(t)(_.getCause).takeWhile(_ != null).take(16)
