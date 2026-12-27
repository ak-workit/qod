package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.edge.adapter.QuackWireError
import ai.starlake.quack.edge.policy.StatementExcerpt
import ai.starlake.quack.edge.{FlightSqlRouter, RouterFailure, StatementStopped}

/** How one try of an export ended. */
enum TryOutcome:
  case Published(rows: Long, bytes: Long)

  /** A failure that may not repeat (decision 19): the whole export runs once more. `reason` is as
    * in [[Failed]].
    */
  case Retry(reason: String)

  /** A failure in the router's own words, whole: what the job's row keeps of them is decided when
    * the export ends ([[ExportFailures.kept]]).
    */
  case Failed(code: String, reason: String)

  case Ended(outcome: ExportOutcome)

/** What a failure means for an export (decision 19): only a node or store failure that may not
  * repeat is retried; a refusal, a limit, a timeout, a kill, a cancel or a failed check never is.
  * Texts are the router's, as [[kept]] leaves them, or fixed ones: never a store's, nor what the
  * writer threw, which can name a local path.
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
      TryOutcome.Failed("refused", r)
    case RouterFailure.Unavailable(r) if r.startsWith(OpaOutage) =>
      TryOutcome.Failed("unavailable", r)
    case RouterFailure.Unavailable(r) => TryOutcome.Retry(r)
    case other                        => TryOutcome.Failed("failed", other.reason)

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

  /** The most characters of a reason that [[kept]] judges: past the end of what a row keeps, so
    * that a name lying across that end is seen whole.
    */
  private val MaxJudged = 4000

  /** What the job's row keeps of a failure's `reason`, and the reason itself when that is not it.
    *
    * Everyone reads the row as it is, so what a tenant's user may not read is decided here, once:
    * `shownToTenant` answers the text it is given, or another in its place. It is given the reason
    * with each run of blanks as one, so that blanks hide no name; a reason it lets through is kept
    * as it was, without the statement's excerpt. Postgres stores no NUL: a text holding one would
    * keep the job's end from being recorded.
    */
  def kept(reason: String, shownToTenant: String => String): (String, Option[String]) =
    val said   = reason.take(MaxJudged).filterNot(_ == '\u0000')
    val judged = said.replaceAll("\\s+", " ")
    val shown  = shownToTenant(judged)
    if shown == judged then (StatementExcerpt.strip(said.take(ExportOutcome.MaxError)), None)
    else (shown, Some(said))

  private def causes(t: Throwable): Iterator[Throwable] =
    Iterator.iterate(t)(_.getCause).takeWhile(_ != null).take(16)
