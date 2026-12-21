package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.ondemand.state.OAuthGrantStore
import cats.effect.{FiberIO, IO}
import com.typesafe.scalalogging.LazyLogging

import scala.concurrent.duration.*

/** The sweep of OAuth on MCP (issue #496), run by the HA leader: spent codes and tokens deleted,
  * grants past their cap or unused for 30 days marked revoked and audited. Every read checks every
  * expiry itself, so the interval bounds only how long a spent row is kept and how soon a lapsed
  * grant reads as revoked.
  */
object McpOAuthSweep extends LazyLogging:

  val Interval: FiniteDuration = 10.minutes

  /** One pass, on the leader only; a failure (a deadlock abort a user delete's cascade can cause
    * among them) is logged and the next pass runs as usual. The pass holds no token, and the store
    * keeps only hashes, so its error text carries no token value.
    */
  def once(
      isLeader: () => Boolean,
      sweep: () => OAuthGrantStore.Swept,
      revocations: McpOAuthRevocations
  ): IO[Unit] =
    IO.blocking {
      if isLeader() then
        val swept = sweep()
        revocations.revoked(swept.revoked, by = "sweep", kill = false)
    }.handleErrorWith(e =>
      IO(
        logger.error(
          s"mcp oauth sweep failed, retried next pass: ${e.getClass.getSimpleName}: ${e.getMessage}"
        )
      )
    )

  /** [[once]] every [[Interval]], on a fiber of its own. */
  def loop(
      isLeader: () => Boolean,
      sweep: () => OAuthGrantStore.Swept,
      revocations: McpOAuthRevocations
  ): IO[FiberIO[Unit]] =
    (once(isLeader, sweep, revocations) *> IO.sleep(Interval)).foreverM.void.start
