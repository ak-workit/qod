package ai.starlake.quack.ondemand.auth

import java.time.Instant
import java.time.temporal.ChronoUnit

/** A personal access token as the response headers read it: its id, creation and effective expiry.
  */
final case class PatTokenLife(id: String, createdAt: Instant, expiresAt: Option[Instant])

/** The headers every answer to a token-authenticated request carries on `/api` and `/data/v1`, so a
  * client (the CLI, an agent) learns that its token is ending. The holder has the token, so its id
  * discloses nothing. `/mcp` carries none: the protocol has no place for it.
  */
object PatTokenHeaders:
  val Id: String       = "X-QoD-Token-Id"
  val Expires: String  = "X-QoD-Token-Expires"
  val Expiring: String = "X-QoD-Token-Expiring"

  /** The headers for `t` at `now`: the id, the effective expiry (ISO-8601 UTC, whole seconds) when
    * it has one, and the expiring mark once [[PatLifetime.expiring]] holds.
    */
  def of(t: PatTokenLife, now: Instant): List[(String, String)] =
    val life     = PatLife(t.createdAt, t.expiresAt, t.expiresAt, None, None, revoked = false)
    val expires  = t.expiresAt.map(e => Expires -> e.truncatedTo(ChronoUnit.SECONDS).toString)
    val expiring = Option.when(PatLifetime.expiring(life, now))(Expiring -> "1")
    (Id -> t.id) :: expires.toList ++ expiring.toList
