package ai.starlake.quack.edge.adapter

import ai.starlake.quack.edge.quack.{QuackNodeLink, QuackWire}
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.apache.arrow.memory.{AllocationListener, RootAllocator}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.ByteArrayInputStream
import java.net.URI
import java.util.{Base64, HexFormat}
import java.util.zip.InflaterInputStream
import scala.jdk.CollectionConverters.*

/** What a node's answer is decoded on, by how deep its types may nest. The answers are a qod-node's
  * own bytes, their nested part repeated.
  */
class NestedTypesSpec extends AnyFlatSpec with Matchers:
  import NestedTypesSpec.*

  private def inPlace(messages: Array[Byte]*): Boolean =
    NestedTypes.decoding(messages*)(Thread.currentThread) eq Thread.currentThread

  /** Cancels a test whose answer would be decoded in place. */
  private def onItsOwnThread(): Unit =
    List(ListOf, StructOf).foreach(kind =>
      assume(!inPlace(answer(kind, Deep)), "a deep answer is decoded on this thread")
    )

  "an answer whose types may nest deeply" should "be decoded on a thread of its own" in {
    inPlace(answer(ListOf, Deep)) shouldBe false
    inPlace(answer(StructOf, Deep)) shouldBe false
    // wherever it is in what one decode reads
    inPlace(answer(ListOf, 1), answer(ListOf, Deep)) shouldBe false
  }

  "any other answer" should "be decoded on the caller's thread" in {
    inPlace(answer(ListOf, 1)) shouldBe true
    inPlace(answer(StructOf, 64)) shouldBe true
    inPlace(QuackTestFixtures.serializeSampleErrorResponse("boom")) shouldBe true
    inPlace(Array.fill[Byte](1 << 20)(0x65)) shouldBe true
    inPlace(Array.emptyByteArray) shouldBe true
    inPlace() shouldBe true
  }

  "a decode on a thread of its own" should "answer and fail as one on the caller's does" in {
    val deep = answer(ListOf, Deep)
    NestedTypes.decoding(deep)(42) shouldBe 42
    val boom = new IllegalStateException("boom")
    the[IllegalStateException] thrownBy NestedTypes.decoding(deep)(
      throw boom
    ) should be theSameInstanceAs boom
    // a caller interrupted meanwhile gets the answer and stays interrupted
    Thread.currentThread.interrupt()
    val answered = NestedTypes.decoding(deep)(43)
    Thread.interrupted() shouldBe true
    answered shouldBe 43
  }

  "a result nested deeper than Arrow imports" should "be refused, whatever its depth" in {
    onItsOwnThread()
    List(ListOf, StructOf).foreach { kind =>
      List(100, Deep).foreach { levels =>
        val allocator = new RootAllocator()
        val wire      = new QuackTransport:
          private val answers = Iterator(
            QuackTestFixtures.serializeSampleConnectionResponse("c"),
            answer(kind, levels)
          )
          def post(uri: URI, body: Array[Byte]): IO[Array[Byte]] = IO(answers.next())
        try
          val run = new QuackProtocol(wire, allocator)
            .open("quack:127.0.0.1:1", "t")
            .flatMap(_.execute("SELECT 1"))
          val failed = run.attempt.unsafeRunSync().left.map(_.getMessage)
          withClue(s"$levels levels: ")(
            failed shouldBe Left("Recursion level in ArrowSchema struct exceeded")
          )
          allocator.getAllocatedMemory shouldBe 0L
        finally allocator.close()
      }
    }
  }

  /** Reads the whole result of a statement answered with `answers`: its rows, the threads its Arrow
    * memory was taken on, and what is left of that memory once it is closed. `read = false` closes
    * it unread.
    */
  private def result(read: Boolean, answers: Array[Byte]*): (Long, Set[String], Long) =
    val threads   = java.util.concurrent.ConcurrentHashMap.newKeySet[String]()
    val allocator = new RootAllocator(
      new AllocationListener:
        override def onAllocation(size: Long): Unit =
          val _ = threads.add(Thread.currentThread.getName)
      ,
      Long.MaxValue
    )
    val wire = new QuackTransport:
      private val left =
        (QuackTestFixtures.serializeSampleConnectionResponse("c") +: answers).iterator
      def post(uri: URI, body: Array[Byte]): IO[Array[Byte]] =
        IO(if left.hasNext then left.next() else Array.emptyByteArray)
    try
      val reader = new QuackProtocol(wire, allocator)
        .open("quack:127.0.0.1:1", "t")
        .flatMap(_.execute("SELECT 1"))
        .unsafeRunSync()
      threads.clear() // the empty root the reader starts with
      var rows = 0L
      try while read && reader.loadNextBatch() do rows += reader.getVectorSchemaRoot.getRowCount
      finally reader.close(false)
      (rows, threads.asScala.toSet, allocator.getAllocatedMemory)
    finally allocator.close()

  "a later answer of a result" should "be read on a thread of its own when it nests deeply" in {
    val shallow = Variant.prepare(3, more = true)
    result(read = true, shallow, Variant.fetch(3), Variant.End) shouldBe
      (4096L, Set(Thread.currentThread.getName), 0L)
    result(read = true, shallow, Variant.fetch(200), Variant.End) shouldBe
      (4096L, Set(Thread.currentThread.getName, "qod-decode-nested"), 0L)
    // the first answer's rows too
    result(read = true, Variant.prepare(200, more = true), Variant.fetch(200), Variant.End) shouldBe
      (4096L, Set("qod-decode-nested"), 0L)
  }

  it should "be read and freed whatever its depth" in {
    onItsOwnThread()
    assume(
      result(read = true, Variant.prepare(200, more = false))._2 == Set("qod-decode-nested"),
      "the rows of a deep answer are read on this thread"
    )
    val deep = Variant.fetch(Deep)
    result(read = true, Variant.prepare(3, more = true), deep, deep, Variant.End) shouldBe
      (6144L, Set(Thread.currentThread.getName, "qod-decode-nested"), 0L)
    result(read = false, Variant.prepare(Deep, more = false)) shouldBe (0L, Set.empty, 0L)
    // a list nested past what Arrow imports, after an answer that is not
    the[RuntimeException] thrownBy
      result(read = true, Variant.prepare(3, more = true), fetch(ListOf, 1000)) should have message
      "Recursion level in ArrowSchema struct exceeded"
  }

  it should "be refused in the node's words when it is an error" in {
    the[QuackWireError.Permanent] thrownBy result(
      read = true,
      Variant.prepare(3, more = true),
      QuackTestFixtures.serializeSampleErrorResponse("boom")
    ) should have message "Invalid Input Error: boom"
  }

  "a decode the system has no thread for" should "fail as the statement's error" in {
    // more stack than an address space holds
    the[QuackWireError.Permanent] thrownBy NestedTypes.onStackOf(1L << 62)(42) should have message
      "the manager has no thread to read the node's answer on"
  }

  "the front door" should "read the same of an answer, whatever the depth of its types" in {
    onItsOwnThread()
    val uuid = QuackNodeLink.nativeResultUuid(answer(ListOf, 1))
    uuid should not be empty
    List(ListOf, StructOf).foreach { kind =>
      QuackNodeLink.nativeNeedsMore(answer(kind, Deep)) shouldBe Some(false)
      QuackNodeLink.nativeResultUuid(answer(kind, Deep)) shouldBe uuid
      QuackWire.messageType(answer(kind, Deep)) shouldBe QuackWire.Type.PrepareResponse
    }
  }

object NestedTypesSpec:

  /** A level of nesting as DuckDB serializes it: what opens it and what ends it. */
  final case class Level(open: String, end: String)
  val ListOf: Level   = Level("640065" + "650001" + "640004" + "c800", "ffff" * 2)
  val StructOf: Level =
    Level("640064" + "650001" + "640005" + "c80001" + "000001" + "61" + "0100", "ffff" * 3)

  val Deep = 20000

  private val FetchHeader = "0100080300" + "ff" * 9 + "01ffff"

  /** A FETCH_RESPONSE with one chunk of no row, its column as [[answer]]'s. */
  def fetch(kind: Level, levels: Int): Array[Byte] =
    HexFormat.of.parseHex(
      FetchHeader + "010001030001ffff" + "6400006500" + "01" + kind.open * levels + "64000dffff" +
        kind.end * levels + "660000" + "ffff"
    )

  /** The answers of a VARIANT column whose 2048 values are read from structs nested in structs:
    * what a node answered three levels to, a level's bytes repeated at the four places it adds
    * some.
    */
  object Variant:
    private val Three: Array[Byte] =
      val packed = Base64.getDecoder.decode(
        "eNrtmj1Ow0AQhd8aByJ+JFoQ4gQcgnMEJMuw48QkDihxUNK5o6HkAhwgFQXiBmkouAAVEuIAaTG7GyzAsoiQ" +
          "oEB5I39re3bm7ezI2soK/hLywpS5oDQSsWNtAh/w2zLqK2iIc/oT87hVJAD141bc0T3plkJ0IeEBq1YiiLta" +
          "hjZqd5a5fh52BlL2fxiwPIv4RnklHZ1JEGsbsjNLWjsapRKcRlFf0kpVX4dpaGe2C58HpYa+GfaMcLYpC9iC" +
          "CKqB2kG56kG33+qJ1uLk9WL1xO2jcv/K6NkldOBKKc+p8K+jN/If2KFJQBNeA56GEtRf3yeaZtNfHC0gtktB" +
          "YA6FE5vXBjpAAndIzI1u2iUQ2ffi/nt5rhTz6X0qxySqYjShmYcFN3aCnWAn2Il5FiHbN7eMEEIIIYQQQggh" +
          "hBBCCCGEEEIIIf+b6r/Fari+eLm6ub97SB7H0/zp+fJ2rPL8DY9IC5s="
      )
      new InflaterInputStream(new ByteArrayInputStream(packed)).readAllBytes()

    private val ChunkAt = 0x110
    private val TailAt  = 10770 // the result's uuid

    private def level(from: Int, until: Int, add: Int, levels: Int): Array[Byte] =
      val added = Three.slice(until - add, until)
      Three.slice(from, until) ++ Array.fill(levels - 3)(added).flatten

    private def chunk(levels: Int): Array[Byte] =
      level(ChunkAt, 951, 46, levels) ++ level(951, 996, 12, levels) ++
        level(996, 2552, 532, levels) ++ level(2552, TailAt - 2, 4, levels)

    def prepare(levels: Int, more: Boolean): Array[Byte] =
      val names = Three.indexOfSlice(HexFormat.of.parseHex("04000101")) // the chunks' field
      Three.take(names) ++ (if more then Array[Byte](3, 0, 1) else Array.emptyByteArray) ++
        Three.slice(names, ChunkAt) ++ chunk(levels) ++ Three.drop(TailAt - 2)

    def fetch(levels: Int): Array[Byte] =
      HexFormat.of.parseHex(FetchHeader + "010001030001ffff") ++ chunk(levels)

    /** What a node answers once the result was read. */
    val End: Array[Byte] = QuackTestFixtures.serializeSampleFetchResponse(false)

  /** A PREPARE_RESPONSE with one column, an INTEGER held in `levels` nested types, and no row. */
  def answer(kind: Level, levels: Int): Array[Byte] =
    HexFormat.of.parseHex(
      "0100040300" + "ff" * 9 + "01ffff010001" + kind.open * levels + "64000dffff" +
        kind.end * levels + "02000101780500c49cadd3a1ed92e8e500a2a19291f2f7eac6a901ffff"
    )
