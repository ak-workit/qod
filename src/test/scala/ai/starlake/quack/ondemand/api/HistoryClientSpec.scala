package ai.starlake.quack.ondemand.api

import ai.starlake.quack.ondemand.auth.SessionScope
import ai.starlake.quack.ondemand.telemetry.{StatementEvent, StatementRow}
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

/** History names the chat client of a statement run through an OAuth grant (issue #496, Q19). */
class HistoryClientSpec extends AnyFlatSpec with Matchers:

  private val Grant = "oag-" + "a1" * 16

  private def row(id: Long, patId: Option[String]) =
    StatementRow(
      id,
      StatementEvent(
        Instant.EPOCH,
        "alice",
        "acme",
        "bi",
        "n1",
        "SELECT 1",
        1L,
        None,
        "ok",
        None,
        patId = patId
      )
    )

  "clientsFor" should "look up the grants of the page only, in one call" in {
    val asked = scala.collection.mutable.ListBuffer.empty[Set[String]]
    val rows  = List(row(1, Some(Grant)), row(2, Some("pat-1")), row(3, None), row(4, Some(Grant)))
    HistoryHandlers.clientsFor(rows, ids => { asked += ids; Map(Grant -> "claude.ai") }) shouldBe
      Map(Grant -> "claude.ai")
    asked.toList shouldBe List(Set(Grant))
  }

  it should "ask nothing for a page without grants, and answer nothing when the lookup fails" in {
    HistoryHandlers.clientsFor(List(row(1, Some("pat-1"))), _ => fail("asked")) shouldBe Map.empty
    HistoryHandlers.clientsFor(
      List(row(1, Some(Grant))),
      _ => throw new RuntimeException("down")
    ) shouldBe
      Map.empty
  }

  "rowEntry" should "carry the client of its grant, and none for a PAT or a grant gone" in {
    val clients = Map(Grant -> "claude.ai")
    HistoryHandlers.rowEntry(row(1, Some(Grant)), clients).client shouldBe Some("claude.ai")
    HistoryHandlers.rowEntry(row(2, Some("pat-1")), clients).client shouldBe None
    HistoryHandlers.rowEntry(row(3, Some(Grant)), Map.empty).client shouldBe None
    HistoryHandlers.rowEntry(row(3, Some(Grant)), Map.empty).patId shouldBe Some(Grant)
  }

  // `clientsFor` reads the lookup under `Try`, so a `fail` inside it would be swallowed: count.
  "clientsFor" should "never call the lookup for a page whose rows no grant ran" in {
    var calls = 0
    HistoryHandlers.clientsFor(
      List(row(1, Some("pat-1")), row(2, None), row(3, Some("oag-short"))),
      _ => { calls += 1; Map.empty }
    ) shouldBe Map.empty
    calls shouldBe 0
  }

  "the history statement list" should "name each grant's client from one lookup per page, and " +
    "answer the page without it when the lookup fails" in {
      val store = new RecordingTelemetryStore
      store.appendStatements(
        List(row(1, Some(Grant)), row(2, Some("pat-1")), row(3, Some(Grant))).map(_.event)
      )
      val asked = scala.collection.mutable.ListBuffer.empty[Set[String]]
      def list(clientsOf: Set[String] => Map[String, String]) =
        new HistoryHandlers(store, clientsOf)
          .statements(None, None, None, None, None, None, None, None, None, Some("token"))(_ =>
            SessionScope.Superuser
          )
          .unsafeRunSync()
          .getOrElse(fail("expected a page"))
          .statements
      val named = list { ids => asked += ids; Map(Grant -> "claude.ai") }
      asked.toList shouldBe List(Set(Grant))
      named.map(e => e.patId -> e.client).toSet shouldBe
        Set(Some(Grant) -> Some("claude.ai"), Some("pat-1") -> None)
      named should have size 3
      val down = list(_ => throw new RuntimeException("down"))
      down should have size 3
      down.flatMap(_.client) shouldBe empty
      new HistoryHandlers(store)
        .statements(None, None, None, None, None, None, None, None, None, Some("token"))(_ =>
          SessionScope.Superuser
        )
        .unsafeRunSync()
        .getOrElse(fail("expected a page"))
        .statements
        .flatMap(_.client) shouldBe empty
    }
