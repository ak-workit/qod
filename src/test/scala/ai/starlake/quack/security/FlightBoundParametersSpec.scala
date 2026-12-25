package ai.starlake.quack.security

import ai.starlake.quack.edge.FlightSqlRouter
import ai.starlake.quack.edge.adapter.{QuackError, QuackResponse, QuackWireError, TestArrow}
import ai.starlake.quack.edge.meta.MetadataFilterRewriter
import ai.starlake.quack.edge.policy.ProtectedWriteGuard
import org.apache.arrow.flight.auth2.{ClientBearerHeaderHandler, ClientIncomingAuthHeaderMiddleware}
import org.apache.arrow.flight.sql.FlightSqlClient
import org.apache.arrow.flight.{
  FlightCallHeaders,
  FlightClient,
  FlightRuntimeException,
  FlightStatusCode,
  HeaderCallOption,
  Location
}
import org.apache.arrow.memory.RootAllocator
import org.apache.arrow.vector.*
import org.apache.arrow.vector.complex.ListVector
import org.apache.arrow.vector.types.pojo.{ArrowType, Field, FieldType}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.charset.StandardCharsets
import java.sql.DriverManager
import java.util.{Base64, Properties}
import java.util.concurrent.ConcurrentLinkedQueue
import scala.jdk.CollectionConverters.*

/** Bound parameters over a real FlightSQL client and edge, against a stub node: what the node is
  * sent, what the caller is answered and what history keeps.
  */
class FlightBoundParametersSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll:

  private val sent             = new ConcurrentLinkedQueue[String]()
  @volatile private var reject = Option.empty[String]
  // What the node ends its answer with, after a first batch.
  @volatile private var lateError = Option.empty[String]

  private var h: FlightEdgeHarness.Harness                = null
  private var allocator: RootAllocator                    = null
  private var client: FlightClient                        = null
  private var sql: FlightSqlClient                        = null
  private var session: org.apache.arrow.flight.CallOption = null

  override def beforeAll(): Unit =
    h = FlightEdgeHarness.boot(
      SecurityFixtures.freshStore().store,
      wiring = FlightEdgeHarness.RouterWiring(
        nodeQuery = statement =>
          sent.add(statement)
          reject
            .map(why => QuackResponse.Failed(QuackError.Permanent(why), 1L))
            .orElse(lateError.map(why => QuackResponse.Ok(endingWith(why), 1L, () => ())))
            .getOrElse(TestArrow.okResponse())
        ,
        spawnNodes = true,
        metadataFilterRewriter = new MetadataFilterRewriter(enabled = true),
        protectedWriteGuard = ProtectedWriteGuard.disabled
      )
    )
    allocator = new RootAllocator()
    val auth = new ClientIncomingAuthHeaderMiddleware.Factory(new ClientBearerHeaderHandler())
    client = FlightClient
      .builder(allocator, Location.forGrpcInsecure(h.host, h.port))
      .intercept(auth)
      .build()
    val headers = new FlightCallHeaders()
    headers.insert("tenant", SecurityFixtures.TenantId)
    headers.insert("pool", SecurityFixtures.PoolName)
    val basic = s"${SecurityFixtures.AliceUsername}:${SecurityFixtures.AlicePassword}"
    headers.insert(
      "authorization",
      "Basic " + Base64.getEncoder.encodeToString(basic.getBytes(StandardCharsets.UTF_8))
    )
    client.handshake(new HeaderCallOption(headers))
    session = auth.getCredentialCallOption
    sql = new FlightSqlClient(client)

  override def afterAll(): Unit =
    if client != null then client.close()
    if allocator != null then allocator.close()
    if h != null then h.shutdown()

  private def endingWith(why: String): org.apache.arrow.vector.ipc.ArrowReader =
    new org.apache.arrow.vector.ipc.ArrowReader(TestArrow.sharedAllocator):
      private var answered                  = false
      override def loadNextBatch(): Boolean =
        if answered then throw QuackWireError.Permanent(why)
        answered = true
        true
      override def bytesRead(): Long                                                 = 0L
      override protected def closeReadSource(): Unit                                 = ()
      override protected def readSchema(): org.apache.arrow.vector.types.pojo.Schema =
        new org.apache.arrow.vector.types.pojo.Schema(java.util.List.of())

  // ---- one parameter column each ----

  private def text(v: String): FieldVector =
    val c = new VarCharVector("p", allocator)
    c.allocateNew()
    if v == null then c.setNull(0) else c.setSafe(0, v.getBytes(StandardCharsets.UTF_8))
    c

  private def int(v: Long): FieldVector =
    val c = new BigIntVector("p", allocator)
    c.allocateNew()
    c.setSafe(0, v)
    c

  private def date(v: String): FieldVector =
    val c = new DateDayVector("p", allocator)
    c.allocateNew()
    c.setSafe(0, java.time.LocalDate.parse(v).toEpochDay.toInt)
    c

  private def timestamp(v: String): FieldVector =
    val c = new TimeStampMicroVector("p", allocator)
    c.allocateNew()
    val at = java.time.LocalDateTime.parse(v).toInstant(java.time.ZoneOffset.UTC)
    c.setSafe(0, at.getEpochSecond * 1000000L + at.getNano / 1000L)
    c

  private def double(v: Double): FieldVector =
    val c = new Float8Vector("p", allocator)
    c.allocateNew()
    c.setSafe(0, v)
    c

  private def binary(v: String): FieldVector =
    val c = new VarBinaryVector("p", allocator)
    c.allocateNew()
    c.setSafe(0, v.getBytes(StandardCharsets.UTF_8))
    c

  private def ints(values: Long*): FieldVector =
    val list = ListVector.empty("p", allocator)
    list.addOrGetVector[BigIntVector](FieldType.nullable(new ArrowType.Int(64, true)))
    list.allocateNew()
    val data = list.getDataVector.asInstanceOf[BigIntVector]
    list.startNewValue(0)
    values.zipWithIndex.foreach((v, i) => data.setSafe(i, v))
    list.endValue(0, values.size)
    list

  private def batch(rows: Int, columns: FieldVector*): VectorSchemaRoot =
    columns.foreach(_.setValueCount(rows))
    val root = new VectorSchemaRoot(columns.asJava)
    root.setRowCount(rows)
    root

  private def run(ps: FlightSqlClient.PreparedStatement): Unit =
    val info   = ps.execute(session)
    val stream = sql.getStream(info.getEndpoints.get(0).getTicket, session)
    try while stream.next() do ()
    finally stream.close()

  private def prepared[A](statement: String)(f: FlightSqlClient.PreparedStatement => A): A =
    val ps = sql.prepare(statement, session)
    try f(ps)
    finally ps.close(session)

  /** Binds one row and reads the answer; the statement the node was sent. */
  private def bound(statement: String, columns: FieldVector*): String =
    prepared(statement) { ps =>
      val root = batch(1, columns*)
      try
        ps.setParameters(root)
        sent.clear()
        run(ps)
        sent.asScala.last
      finally root.close()
    }

  private def refusalOf(f: => Any): String =
    val e = intercept[Exception](f)
    Iterator.iterate[Throwable](e)(_.getCause).takeWhile(_ != null).map(_.getMessage).mkString(" ")

  "A SELECT with ?" should "prepare, reading its schema with every ? NULL" in {
    sent.clear()
    prepared("SELECT a FROM t WHERE a = ? AND b = ?") { ps =>
      ps.getParameterSchema.getFields.asScala.map(_.getType) shouldBe
        List(new ArrowType.Utf8, new ArrowType.Utf8)
      sent.asScala.last should include("a =  (NULL)  AND b =  (NULL)")
    }
  }

  it should "prepare as a query when it cannot be read with every ? NULL" in {
    reject = Some("Binder Error: Could not choose a best candidate function")
    val ps =
      try sql.prepare("SELECT contains(a, ?) FROM t", session)
      finally reject = None
    try
      ps.getResultSetSchema.getFields.asScala.map(_.getType) shouldBe List(new ArrowType.Utf8)
      val root = batch(1, text("x"))
      try
        ps.setParameters(root)
        // The made-up column stays in Prepare's answer: the stream has the real ones.
        ps.execute(session).getSchemaOptional.isPresent shouldBe false
      finally root.close()
    finally ps.close(session)
  }

  "Bound values" should "be written into the statement the node runs" in {
    val got = bound(
      "SELECT ? AS a, ? AS b, ? AS c, ? AS d, ? AS e",
      text("o'k"),
      int(-5),
      date("2026-01-02"),
      timestamp("2026-01-02T10:11:12.000013"),
      text(null)
    )
    got should include("('o''k')")
    got should include("(CAST('-5' AS INTEGER))")
    got should include("(CAST('2026-01-02' AS DATE))")
    got should include("(CAST('2026-01-02 10:11:12.000013' AS TIMESTAMP))")
    got should include("(NULL)")
  }

  it should "keep a fraction a DOUBLE" in {
    bound("SELECT a FROM t WHERE a > ?", double(1.5)) should include("(CAST('1.5' AS DOUBLE))")
  }

  it should "take a list for IN, with or without parentheses" in {
    bound("SELECT a FROM t WHERE a IN ?", ints(1, 2)) should include(
      "IN  ((CAST('1' AS INTEGER)), (CAST('2' AS INTEGER)))"
    )
    bound("SELECT a FROM t WHERE a NOT IN (?)", ints(1, 2)) should include(
      "NOT IN ( (CAST('1' AS INTEGER)), (CAST('2' AS INTEGER)) )"
    )
  }

  it should "stay out of history, which keeps the ?" in {
    val statement = "SELECT a FROM t WHERE b = ?"
    bound(statement, text("hidden-value-1"))
    val rows = h.router.history.snapshot(1)
    rows.head.sql shouldBe statement
    rows.head.status shouldBe "ok"
  }

  it should "reach the caller in an error but not history" in {
    val statement = "SELECT a FROM t WHERE b = ? AND a > 0"
    prepared(statement) { ps =>
      val root = batch(1, text("hidden-value-2"))
      try
        ps.setParameters(root)
        reject = Some(
          "Conversion Error: Could not convert string 'hidden-value-2' to INT32\n\n" +
            "LINE 1: ...WHERE b = ('hidden-value-2') AND a > 0"
        )
        try refusalOf(run(ps)) should include("hidden-value-2")
        finally reject = None
      finally root.close()
    }
    val row = h.router.history.snapshot(1).head
    row.sql shouldBe statement
    row.error.get should startWith("Conversion Error: details hidden")
    row.toString should not include "hidden-value-2"
  }

  /** Runs a bound read whose answer the node ends with `why`; the client's status, and the row. */
  private def endedBy(why: String) =
    prepared("SELECT a FROM t WHERE b = ? AND a > 1") { ps =>
      val root = batch(1, text("hidden-value-3"))
      try
        ps.setParameters(root)
        lateError = Some(why)
        val raised =
          try intercept[FlightRuntimeException](run(ps))
          finally lateError = None
        raised.status.code -> h.router.history.snapshot(1).head
      finally root.close()
    }

  it should "stay out of the row of an error that ends the answer part way" in {
    val (code, row) = endedBy("Conversion Error: Could not convert string 'hidden-value-3'")
    code shouldBe FlightStatusCode.INTERNAL
    row.status shouldBe "permanent"
    row.error.get should startWith("Conversion Error: details hidden")
    row.toString should not include "hidden-value-3"
  }

  it should "not turn a refusal that ends the answer part way into an internal error" in {
    val (code, row) =
      endedBy("Permission Error: QoD: user:alice lacks grants on lake.main.secret:read")
    code shouldBe FlightStatusCode.UNAUTHORIZED
    row.status shouldBe "denied"
    row.error.get should include("user:alice lacks grants on lake.main.secret:read")
  }

  it should "leave a refusal by name in history, but not one by file, when the run is refused" in {
    def refusedBy(why: String) =
      prepared("SELECT a FROM t WHERE b = ? AND a > 2") { ps =>
        val root = batch(1, text("hidden-value-4"))
        try
          ps.setParameters(root)
          reject = Some(why)
          try refusalOf(run(ps)) should include(why)
          finally reject = None
          h.router.history.snapshot(1).head
        finally root.close()
      }
    val byName =
      refusedBy("Permission Error: QoD: user:alice lacks grants on lake.main.secret:read")
    byName.status shouldBe "denied"
    byName.error.get should include("user:alice lacks grants on lake.main.secret:read")
    val byFile = refusedBy(
      "Permission Error: QoD: /data/hidden-value-4.csv is outside the tenant's authorized locations"
    )
    byFile.status shouldBe "denied"
    byFile.error.get should include("details hidden")
    byFile.toString should not include "hidden-value-4"
  }

  it should "stay out of the row of a refusal that can quote it" in {
    for why <- List(
        "Permission Error: QoD: /data/hidden-value-3.csv is outside the tenant's authorized locations",
        "Permission Error: QoD: hidden-value-3.csv is a relative path",
        "Permission Error: QoD: user:alice denied by policy on lake.main.t: hidden-value-3",
        // What a user's error() can spell.
        "Invalid Input Error: Authorization callback failed: Permission Error: QoD: " +
          "function hidden-value-3 is superuser-only",
        "Invalid Input Error: user:alice lacks grants on hidden-value-3"
      )
    do
      val (_, row) = endedBy(why)
      withClue(why) {
        row.error.get should include("details hidden")
        row.toString should not include "hidden-value-3"
      }
  }

  it should "leave the reason of a stop and of a refusal by name in history" in {
    def kept(error: String, status: String) = FlightSqlRouter.quotesNothing(error, status)
    import scala.concurrent.duration.DurationInt
    kept(FlightSqlRouter.KilledReason, "denied") shouldBe true
    kept(FlightSqlRouter.timedOutReason(Some(30.seconds)), "permanent") shouldBe true
    kept(FlightSqlRouter.timedOutReason(None), "permanent") shouldBe true
    for text <- List(
        "function getenv is superuser-only",
        "function nope is not classified",
        "table function read_blob is not available to non-superusers",
        "setting threads is superuser-only",
        "catalog lake is read-only"
      )
    do
      withClue(text) {
        kept(s"Permission Error: QoD: $text", "denied") shouldBe true
        kept(s"Permission Error: QoD: $text\nLINE 1: SELECT 'x'", "denied") shouldBe false
        kept(s"Permission Error: QoD: $text", "permanent") shouldBe false
        kept(text, "denied") shouldBe false
      }
  }

  "A statement with ?" should "not run while nothing is bound" in
    prepared("SELECT a FROM t WHERE a = ?") { ps =>
      sent.clear()
      refusalOf(run(ps)) should include("takes 1 parameters, none are bound")
      sent.asScala shouldBe empty
    }

  "A refused bind" should "say why and leave nothing bound" in {
    prepared("SELECT a FROM t WHERE a = ?") { ps =>
      def bind(rows: Int, column: FieldVector): String =
        val root = batch(rows, column)
        try
          ps.setParameters(root)
          refusalOf(run(ps))
        finally root.close()
      // Reads the handle's answer with the ticket alone, sending no values.
      def read(info: org.apache.arrow.flight.FlightInfo): Unit =
        val stream = sql.getStream(info.getEndpoints.get(0).getTicket, session)
        try while stream.next() do ()
        finally stream.close()
      val good = batch(1, int(1))
      val info =
        try
          ps.setParameters(good)
          ps.execute(session)
        finally good.close()
      read(info)
      withClue("binary: ")(bind(1, binary("x")) should include("are not supported"))
      sent.clear()
      refusalOf(read(info)) should include("takes 1 parameters, none are bound")
      bind(2, int(1)) should include("one row of values is supported, got 2")
      bind(1, ints(1)) should include("a list is only supported")
      sent.asScala shouldBe empty
    }
    prepared("SELECT a FROM t WHERE a IN ?") { ps =>
      val root = batch(1, ints())
      try
        ps.setParameters(root)
        refusalOf(run(ps)) should include("an empty list cannot be bound")
      finally root.close()
    }
    prepared("SELECT a FROM t WHERE a = ?") { ps =>
      val root = batch(1, int(1), int(2))
      try
        ps.setParameters(root)
        refusalOf(run(ps)) should include("takes 1 parameters, 2 were bound")
      finally root.close()
    }
  }

  it should "count the columns before reading any" in
    prepared("SELECT a FROM t WHERE a = ?") { ps =>
      val root = batch(1, binary("x"), binary("y"))
      try
        ps.setParameters(root)
        refusalOf(run(ps)) should include("takes 1 parameters, 2 were bound")
      finally root.close()
    }

  it should "cover anything but one SELECT" in {
    for statement <- List("SHOW TABLES LIKE ?", "SELECT ?; SELECT 1", "SELECT count ? FROM t") do
      refusalOf(prepared(statement) { ps =>
        val root = batch(1, text("x"))
        try
          ps.setParameters(root)
          run(ps)
        finally root.close()
      }) should include("bound parameters")
  }

  "Values sent with an update" should "be refused, and the update not run" in {
    for statement <- List("INSERT INTO t VALUES (?)", "DELETE FROM t") do
      prepared(statement) { ps =>
        val root = batch(1, int(1))
        try
          ps.setParameters(root)
          sent.clear()
          refusalOf(ps.executeUpdate(session)) should include("values cannot be bound to an update")
          sent.asScala shouldBe empty
        finally root.close()
      }
  }

  "An update without values" should "run as before" in {
    sent.clear()
    prepared("DELETE FROM t")(_.executeUpdate(session))
    sent.asScala.last should include("DELETE FROM t")
  }

  "The JDBC driver" should "bind text" in {
    Class.forName("org.apache.arrow.driver.jdbc.ArrowFlightJdbcDriver")
    val props = new Properties()
    props.setProperty("user", SecurityFixtures.AliceUsername)
    props.setProperty("password", SecurityFixtures.AlicePassword)
    val c = DriverManager.getConnection(
      s"jdbc:arrow-flight-sql://${h.host}:${h.port}/?useEncryption=false" +
        s"&tenant=${SecurityFixtures.TenantId}&pool=${SecurityFixtures.PoolName}",
      props
    )
    try
      val s = c.prepareStatement("SELECT a FROM t WHERE b = ?")
      s.setString(1, "jdbc-value")
      sent.clear()
      val rs = s.executeQuery()
      while rs.next() do ()
      sent.asScala.last should include("('jdbc-value')")
      s.close()
    finally c.close()
  }
