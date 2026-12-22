package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.ondemand.state.OAuthGrantStore
import ai.starlake.quack.ondemand.telemetry.AuditRecorder
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import scala.collection.mutable.ListBuffer
import scala.concurrent.duration.*

/** The sweep of OAuth on MCP (issue #496): leader only, each grant it revokes audited as the
  * sweep's, and a failing pass never ends the loop.
  */
class McpOAuthSweepSpec extends AnyFlatSpec with Matchers:

  private val Lapsed = OAuthGrantStore.Grant(
    id = "oag-" + "1" * 32,
    userId = "u-1",
    username = "alice",
    tenant = "acme",
    clientId = "https://claude.ai/oauth/mcp-oauth-client-metadata",
    clientHost = "claude.ai",
    clientName = None,
    redirectUri = "https://claude.ai/api/mcp/auth_callback",
    resource = "https://qod.example.com/mcp/t/acme",
    verbCeiling = "RO",
    createdAt = Instant.EPOCH,
    lastUsedAt = None,
    capAt = None,
    revokedAt = Some(Instant.EPOCH),
    revokedReason = Some("idle"),
    live = false
  )

  private val Capped = Lapsed.copy(
    id = "oag-" + "2" * 32,
    username = "bob",
    tenant = "globex",
    verbCeiling = "RW",
    capAt = Some(Instant.EPOCH),
    revokedReason = Some("cap")
  )

  private final class Fx:
    val kills    = ListBuffer.empty[Set[String]]
    val recorded = new RecordingTelemetryStore
    val revs     =
      new McpOAuthRevocations(ids => kills += ids, new AuditRecorder(recorded, _ => None))

  "a pass" should "sweep nothing on a follower" in {
    val fx    = new Fx
    val calls = new AtomicInteger
    McpOAuthSweep
      .once(() => false, () => { calls.incrementAndGet(); OAuthGrantStore.Swept(Nil, 0) }, fx.revs)
      .unsafeRunSync()
    calls.get shouldBe 0
    fx.recorded.events shouldBe empty
  }

  it should "audit each grant it revoked as the sweep's, and end no statement" in {
    val fx = new Fx
    McpOAuthSweep
      .once(() => true, () => OAuthGrantStore.Swept(List(Lapsed), 3), fx.revs)
      .unsafeRunSync()
    fx.kills shouldBe empty
    fx.recorded.events.map(e =>
      (e.action, e.target, e.detail.get("by"), e.detail.get("reason"))
    ) shouldBe
      List(("auth.oauth.revoke", Some(Lapsed.id), Some("sweep"), Some("idle")))
  }

  it should "write one row per grant revoked past its cap or idle, naming its owner" in {
    val fx = new Fx
    McpOAuthSweep
      .once(() => true, () => OAuthGrantStore.Swept(List(Capped, Lapsed), 0), fx.revs)
      .unsafeRunSync()
    fx.kills shouldBe empty
    fx.recorded.events.map(e =>
      (
        e.actor,
        e.tenant,
        e.target,
        e.patId,
        e.detail
      )
    ) shouldBe List(
      (
        "bob",
        Some("globex"),
        Some(Capped.id),
        Some(Capped.id),
        Map(
          "clientId" -> Capped.clientId,
          "access"   -> "RW",
          "by"       -> "sweep",
          "reason"   -> "cap"
        )
      ),
      (
        "alice",
        Some("acme"),
        Some(Lapsed.id),
        Some(Lapsed.id),
        Map(
          "clientId" -> Lapsed.clientId,
          "access"   -> "RO",
          "by"       -> "sweep",
          "reason"   -> "idle"
        )
      )
    )
  }

  it should "outlive a failing pass" in {
    val fx = new Fx
    noException should be thrownBy
      McpOAuthSweep
        .once(() => true, () => throw new RuntimeException("database down"), fx.revs)
        .unsafeRunSync()
  }

  it should "sweep as usual on the pass after a deadlock abort" in {
    val fx    = new Fx
    val calls = new AtomicInteger
    val sweep = () =>
      if calls.incrementAndGet() == 1 then
        throw new java.sql.SQLException("deadlock detected", "40P01")
      else OAuthGrantStore.Swept(List(Lapsed), 0)
    McpOAuthSweep.once(() => true, sweep, fx.revs).unsafeRunSync()
    fx.recorded.events shouldBe empty
    McpOAuthSweep.once(() => true, sweep, fx.revs).unsafeRunSync()
    calls.get shouldBe 2
    fx.recorded.events.map(_.target) shouldBe List(Some(Lapsed.id))
  }

  "the loop" should "run its first pass at once and keep running past a failing one" in {
    val fx      = new Fx
    val calls   = new AtomicInteger
    val outcome = (for
      fiber <- McpOAuthSweep.loop(
        () => true,
        () => { calls.incrementAndGet(); throw new RuntimeException("database down") },
        fx.revs
      )
      _ <- (IO.sleep(10.millis) *> IO(calls.get)).iterateUntil(_ >= 1).timeout(10.seconds)
      _ <- fiber.cancel
      o <- fiber.join
    yield o).unsafeRunSync()
    calls.get shouldBe 1
    outcome.isCanceled shouldBe true
  }
