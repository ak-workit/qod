package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.{QueryResult, RouterFailure, StoppableReader}
import ai.starlake.quack.edge.adapter.{QuackError, QuackWireError, TestArrow}
import org.apache.arrow.vector.ipc.ArrowReader
import org.apache.arrow.vector.types.pojo.Schema
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** What a failed drain says of the node: a restore and an undrop read an absent commit as a refusal
  * only when the node itself refused.
  */
class WriteResultsSpec extends AnyFlatSpec with Matchers {

  private def failingWith(error: Throwable): StoppableReader = new StoppableReader(
    new ArrowReader(TestArrow.sharedAllocator) {
      override def loadNextBatch(): Boolean          = throw error
      override def bytesRead(): Long                 = 0L
      override protected def closeReadSource(): Unit = ()
      override protected def readSchema(): Schema    = new Schema(java.util.List.of())
    }
  )

  private def drained(reader: StoppableReader): Either[WriteResults.Failed, Unit] =
    WriteResults.drain(QueryResult(reader, () => reader.close(), "n-1", 1L))

  "a node's refusal the router named" should "still be the node's" in {
    val reader = failingWith(QuackWireError.Permanent("Permission Error: QoD: no"))
    reader.onFailure {
      case QuackError.Permanent(m) => Some(RouterFailure.AccessDenied(s"access denied: $m"))
      case _                       => None
    }
    drained(reader) shouldBe
      Left(WriteResults.Failed("access denied: Permission Error: QoD: no", nodeRefused = true))
  }

  "a kill" should "not be, whatever the node answers it" in {
    val reader = failingWith(QuackWireError.Permanent("INTERRUPT Error: Interrupted!"))
    reader.stop(RouterFailure.AccessDenied("killed"))
    drained(reader) shouldBe Left(WriteResults.Failed("killed", nodeRefused = false))
  }

  "an answer lost in transport" should "not be either" in {
    drained(failingWith(QuackWireError.Transient("gone"))) shouldBe
      Left(WriteResults.Failed("gone", nodeRefused = false))
  }
}
