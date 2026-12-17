package ai.starlake.quack.edge

import ai.starlake.quack.ondemand.auth.{PatLifetime, PatRecheck}
import com.typesafe.scalalogging.LazyLogging

import java.time.Instant
import java.util.concurrent.atomic.AtomicReference
import scala.util.control.NonFatal

/** A Flight SQL session's hold on the personal access token that opened it: when it last read the
  * token's state, and the deadline that read left, the earlier of the session's handshake bound and
  * the token's effective expiry. Before a statement, [[check]] reads the token again
  * (`PatStore.recheck`, one read-only statement) only when the last read is at least
  * [[PatLifetime.RecheckSec]] old; the handshake counts as a read. Between reads the session keeps
  * the deadline of its last read, so a token reaching its effective expiry still ends on time, and
  * once that deadline has passed the session ends without another read. A read that fails leaves
  * the lease as it was, so the next statement reads again; a read that throws counts as one that
  * could not be made (Unavailable), so the session stays and the statement is retryable.
  */
final class PatLease(
    val patId: String,
    read: String => PatRecheck,
    handshakeBound: Instant,
    readAt: Instant,
    clock: () => Instant
) extends LazyLogging:
  /** (last read, deadline) */
  private val state = new AtomicReference[(Instant, Instant)]((readAt, handshakeBound))

  def deadline: Instant = state.get()._2

  /** Live (with the session's deadline), Stopped (revoked, past its effective expiry, or past the
    * deadline of its last read) or Unavailable (the token could not be read).
    */
  def check(): PatRecheck =
    val now          = clock()
    val (last, held) = state.get()
    if !now.isBefore(held) then PatRecheck.Stopped
    else if now.isBefore(last.plusSeconds(PatLifetime.RecheckSec)) then PatRecheck.Live(Some(held))
    else
      val answer =
        try read(patId)
        catch
          case NonFatal(e) =>
            logger.warn(s"cannot read personal access token $patId again: ${e.getMessage}")
            PatRecheck.Unavailable
      answer match
        case PatRecheck.Live(effective) =>
          val next = effective.filter(_.isBefore(handshakeBound)).getOrElse(handshakeBound)
          // Two statements of one session may read at once: the later read wins.
          state.updateAndGet(cur => if cur._1.isAfter(now) then cur else (now, next))
          if now.isBefore(next) then PatRecheck.Live(Some(next)) else PatRecheck.Stopped
        case other => other
