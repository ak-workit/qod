package ai.starlake.quack.ondemand.exports

import ai.starlake.quack.ExportConfig
import ai.starlake.quack.edge.adapter.TestArrow
import ai.starlake.quack.edge.{QueryResult, RouterFailure, StoppableReader}
import ai.starlake.quack.model.PoolKey
import ai.starlake.quack.ondemand.api.ExecCaller
import ai.starlake.quack.ondemand.auth.TokenRestriction
import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import ai.starlake.quack.ondemand.state.RbacUser
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.Files
import java.sql.SQLException
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.{ConcurrentLinkedQueue, CountDownLatch, TimeUnit}
import scala.concurrent.duration.*
import scala.jdk.CollectionConverters.*

class ExportServiceSpec extends AnyFlatSpec with Matchers:

  private val alice   = RbacUser("u-alice", Some("acme"), "alice", "user")
  private val bob     = RbacUser("u-bob", Some("acme"), "bob", "user")
  private val mallory = RbacUser("u-m", Some("acme"), "mallory", "user")
  private val olga    = RbacUser("u-olga", Some("acme"), "olga", "user")
  private val root    = RbacUser("u-root", None, "admin", "admin")

  private val Now = Instant.parse("2026-12-26T10:00:00Z")

  private def requester(u: RbacUser, r: TokenRestriction = TokenRestriction.Unrestricted) =
    byToken(u, "pat-" + u.username, r)

  private def byToken(
      u: RbacUser,
      token: String,
      r: TokenRestriction = TokenRestriction.Unrestricted
  ) = ExportRequester(u, ExportCredential.ofTokenId(token), r, Some(token))

  private def bySession(u: RbacUser) =
    ExportRequester(u, ExportCredential.Session("jwt"), TokenRestriction.Unrestricted, None)

  private def viewer(u: RbacUser, onlyToken: Option[String] = None) =
    ExportViewer(Some(u.id), superuser = false, _ => false, onlyToken)
  private val tenantAdmin =
    ExportViewer(Some("u-carol"), superuser = false, _ == "acme", onlyToken = None)
  private val anySuperuser =
    ExportViewer(None, superuser = true, _ => false, onlyToken = None)
  private val actor = ExportActor("carol", "tenant", None)

  private def input(name: String = "finance", location: String = "s3://exports/finance/") =
    ExportDestinationRules.Input(name, location, "AKIAEXAMPLE", "s3cr3t")

  /** `sql`'s answer, from an in-process DuckDB. */
  private def rowsOf(sql: String): IO[Either[RouterFailure, QueryResult]] =
    IO(Right(QueryResult(new StoppableReader(TestArrow.readerFor(sql)), () => (), "n1", 1L)))

  private def ended[A](io: IO[A], within: FiniteDuration = 60.seconds): A =
    io.unsafeRunTimed(within).getOrElse(fail(s"it did not end within $within"))

  private def await(latch: CountDownLatch, what: String): Unit =
    if !latch.await(20, TimeUnit.SECONDS) then throw new IllegalStateException(s"$what: no signal")

  /** Whether `cond` held within `within`. */
  private def eventually(within: FiniteDuration = 20.seconds)(cond: => Boolean): Boolean =
    val until = System.nanoTime() + within.toNanos
    var held  = cond
    while !held && System.nanoTime() < until do
      Thread.sleep(5)
      held = cond
    held

  private final class World(
      cfg: ExportConfig = ExportConfig(enabled = true),
      answer: String => IO[Either[RouterFailure, QueryResult]] = rowsOf,
      folders: Either[String, List[String]] = Right(List("s3://lake/acme_sales/"))
  ):
    val store                           = new InMemoryExportStore
    val faults                          = new FaultyStore(store)
    val objects                         = new FakeExportObjectStore
    val parsed                          = new AtomicInteger(0)
    private val recorded                = new ConcurrentLinkedQueue[ExportAudit.Event]()
    val audit                           = new ExportAudit(e => { recorded.add(e); () })
    def events: List[ExportAudit.Event] = recorded.asScala.toList
    def denials: List[(String, String)] =
      events.filter(_.outcome != "ok").map(e => (e.outcome, e.detail.getOrElse("reason", "")))
    private def admits(c: ExecCaller): Boolean =
      if c.identity == "olga" then
        throw new IllegalStateException("OPA unreachable at opa.internal")
      else c.identity != "mallory"
    // The runner writes to the store itself: `faults` fails or holds the service's calls alone.
    private val runner = new ExportRunner(
      store,
      (_, _, sql) => answer(sql),
      _ => objects,
      new ManagerExportWriter(Files.createTempDirectory("qod-service")),
      new ExportRecheck(_ => true, _ => Some(true), _ => true, _ => true, store.destinationById),
      audit,
      (c, _) => admits(c),
      heartbeat = 50.millis,
      retryPause = 10.millis
    )
    val service = new ExportService(
      cfg,
      faults,
      runner,
      ExportService.Deps(
        isLoneRead = sql => {
          parsed.incrementAndGet()
          sql.trim.toUpperCase.startsWith("SELECT")
        },
        pickPool = (t, db, p) =>
          if db == "sales" && p.forall(_ == "bi") then Right(PoolKey(t, db, "bi"))
          else Left(ExportError(ExportError.Kind.NotFound, "pool_not_found", "no such pool")),
        poolAdmits = (c, _) => admits(c),
        limitFor = (_, _) => Some(60.seconds),
        dataFolders = () => folders,
        objectStore = _ => objects,
        limits =
          ExportDestinationRules.Limits(Nil, cfg.maxBytes, cfg.maxLinkSec, Some("qod-managed")),
        audit = audit,
        now = () => Now
      )
    )
    def add(): ExportDestination =
      ended(service.addDestination(actor, "acme", input())).toOption.get
    def request(sql: String = "SELECT 1 AS x", destination: String = "finance") =
      ExportRequest("sales", None, sql, destination, "csv", spreadsheet = false)
    def submit(
        u: RbacUser,
        sql: String = "SELECT 1 AS x",
        destination: String = "finance"
    ): Either[ExportError, ExportJob] =
      ended(service.submit(requester(u), request(sql, destination)))
    def submitted(r: ExportRequester, sql: String = "SELECT 1 AS x"): ExportJob =
      ended(service.submit(r, request(sql))).fold(e => fail(e.toString), identity)
    def awaitEnd(id: String): ExportJob =
      if !eventually()(store.job(id).get.status != ExportStatus.Running) then
        fail(s"export $id did not end")
      store.job(id).get

    /** An export of `r` that was published. */
    def published(r: ExportRequester): ExportJob =
      val done = awaitEnd(submitted(r).id)
      done.status shouldBe ExportStatus.Succeeded
      done

    /** Every call the service makes on the control plane fails from now on. */
    def down(): Unit =
      faults.before = _ => throw new SQLException("connection to pg.internal refused", "08006")

  private def code[A](r: Either[ExportError, A]) = r.left.toOption.map(_.code)

  "submit" should "refuse while exports are off" in {
    val w = new World(cfg = ExportConfig())
    w.service.enabled shouldBe false
    code(w.submit(alice)) shouldBe Some("export_disabled")
  }

  it should "refuse a superuser, a write, an unknown destination and a token that does not reach" in {
    val w = new World()
    w.add()
    code(w.submit(root)) shouldBe Some("tenant_user_required")
    List("DELETE FROM t", "SELECT 'a\u0000b'").foreach(sql =>
      code(w.submit(alice, sql = sql)) shouldBe Some("select_required")
    )
    // A name no destination can hold is looked up nowhere (Postgres refuses the NUL).
    List("other", "o\u0000ther").foreach(n =>
      code(w.submit(alice, destination = n)) shouldBe Some("destination_not_found")
    )
    code(ended(w.service.submit(requester(alice), w.request().copy(format = "xlsx")))) shouldBe
      Some("invalid_format")
    val none = TokenRestriction.Unrestricted
    List(
      none.copy(databases = Some(Set("hr"))),
      none.copy(pools = Some(Set("etl"))),
      none.copy(tools = Some(Set("run_sql")))
    ).foreach(r =>
      code(ended(w.service.submit(requester(alice, r), w.request()))) shouldBe Some("not_permitted")
    )
    val pool = w.request().copy(pool = Some("etl"))
    code(ended(w.service.submit(requester(alice), pool))) shouldBe Some("pool_not_found")
    code(w.submit(mallory)) shouldBe Some("no_pool_access")
    w.store.listJobs(None, None, None, 10) shouldBe Nil
  }

  it should "say that a pool decision is unavailable, never that the pool is refused" in {
    val w = new World()
    w.add()
    val refused = w.submit(olga)
    refused.left.toOption.map(e => (e.kind, e.code)) shouldBe
      Some((ExportError.Kind.Unavailable, "authz_unavailable"))
    refused.left.toOption.get.message should not include "opa.internal"
    w.store.listJobs(None, None, None, 10) shouldBe Nil
  }

  it should "refuse a statement past its limit before it parses it" in {
    val w     = new World()
    val limit = ExportService.MaxSqlChars
    w.add()
    val long = "SELECT 1 AS x".padTo(limit + 1, ' ')
    val r    = w.submit(alice, sql = long)
    code(r) shouldBe Some("sql_too_long")
    r.left.toOption.get.message should include("100000")
    w.parsed.get shouldBe 0
    val job = w.submitted(requester(alice), long.dropRight(1))
    w.awaitEnd(job.id).status shouldBe ExportStatus.Succeeded
  }

  it should "run an export to its end and record it" in {
    val w = new World()
    w.add()
    val job = w.submitted(requester(alice), "SELECT 7 AS x")
    job.location shouldBe s"s3://exports/finance/alice/20261226T100000Z-${job.id.drop(4).take(8)}.csv"
    val done = w.awaitEnd(job.id)
    (done.status, done.rowCount, done.patId) shouldBe
      (ExportStatus.Succeeded, Some(1L), Some("pat-alice"))
    w.objects.text(done.key) shouldBe "x\r\n7\r\n"
    eventually()(w.events.exists(_.action == "export.finish")) shouldBe true
    w.events.map(_.action).filter(_.startsWith("export.")) shouldBe
      List("export.start", "export.finish")
  }

  it should "hold one running export per user and its replica's slots" in {
    val w = new World(cfg = ExportConfig(enabled = true, maxConcurrent = 1), answer = _ => IO.never)
    w.add()
    val first = w.submitted(requester(alice))
    code(w.submit(bob)) shouldBe Some("too_many_exports")
    ended(w.service.cancel(viewer(alice), first.id)).map(_.cancelRequested) shouldBe Right(true)
    w.awaitEnd(first.id).status shouldBe ExportStatus.Cancelled
    val w2 = new World(answer = _ => IO.never)
    w2.add()
    val a = w2.submitted(requester(alice))
    code(w2.submit(alice)) shouldBe Some("export_running")
    val b = w2.submitted(requester(bob))
    ended(w2.service.stopAll(20.seconds))
    List(a, b).map(j => w2.store.job(j.id).flatMap(_.errorCode)) shouldBe
      List.fill(2)(Some("manager_stopped"))
  }

  // Of a refused export, of one whose row the store would not write, and of one that ended.
  it should "give its slot back" in {
    val w = new World(cfg = ExportConfig(enabled = true, maxConcurrent = 1))
    w.add()
    w.store.insertJob(w.published(requester(bob)).copy(id = ExportJob.newId()))
    eventually()(code(w.submit(bob)).contains("export_running")) shouldBe true
    w.faults.before = n => if n == "insertJob" then throw new SQLException("gone", "08006")
    code(w.submit(alice)) shouldBe Some("store_unavailable")
    w.faults.before = _ => ()
    w.awaitEnd(w.submitted(requester(alice)).id).status shouldBe ExportStatus.Succeeded
  }

  it should "run a job to its end though its request went away while it was written" in {
    // No signal says that a cancel reached a fiber: a request whose own end shows that it came too
    // late is run again, its insert held longer.
    val job = Iterator
      .iterate(50.millis)(_ * 4L)
      .take(5)
      .map { held =>
        val w         = new World(cfg = ExportConfig(enabled = true, maxConcurrent = 1))
        val inserting = new CountDownLatch(1)
        val go        = new CountDownLatch(1)
        w.add()
        w.faults.before = n =>
          if n == "insertJob" then
            inserting.countDown()
            await(go, "the insert")
        val out = ended(
          for
            request <- w.service.submit(requester(alice), w.request()).start
            _       <- IO.blocking(await(inserting, "the job's insert"))
            gone    <- request.cancel.start
            _       <- (IO.sleep(held) >> IO(go.countDown())).start
            out     <- request.join
            _       <- gone.joinWithNever
          yield out
        )
        Option.when(out.isCanceled) {
          val rows = w.store.listJobs(None, None, None, 10)
          rows.size shouldBe 1
          w.awaitEnd(rows.head.id).status shouldBe ExportStatus.Succeeded
          // Its slot is free again.
          eventually()(w.submit(bob).isRight) shouldBe true
        }
      }
      .collectFirst { case Some(checked) => checked }
    job.isDefined shouldBe true
  }

  it should "answer a job that runs though its row cannot be read back" in {
    val w = new World()
    w.add()
    w.faults.before = n => if n == "job" then throw new SQLException("gone", "08006")
    val job = w.submitted(requester(alice))
    (job.status, job.createdAt) shouldBe (ExportStatus.Running, Now.toEpochMilli)
    w.awaitEnd(job.id).status shouldBe ExportStatus.Succeeded
  }

  it should "hold the file to the least of the manager's limit and the destination's" in {
    val w = new World(cfg = ExportConfig(enabled = true, maxBytes = 64))
    val d = w.add()
    // Saved while the manager allowed more.
    w.store.updateDestination(d.copy(maxBytes = Some(1L << 30)))
    val sql  = "SELECT i FROM range(0, 100) t(i)"
    val over = w.awaitEnd(w.submitted(requester(alice), sql).id)
    (over.errorCode, over.error.exists(_.contains("64"))) shouldBe (Some("too_large"), true)
    w.store.updateDestination(d.copy(maxBytes = Some(3)))
    w.awaitEnd(w.submitted(requester(alice)).id).error.exists(_.contains("3 bytes")) shouldBe true
  }

  "stopAll" should "let no export start once it began" in {
    val w = new World()
    w.add()
    ended(w.service.stopAll(20.seconds))
    val r = w.submit(alice)
    r.left.toOption.map(e => (e.kind, e.code)) shouldBe
      Some((ExportError.Kind.Unavailable, "manager_stopping"))
    w.store.listJobs(None, None, None, 10) shouldBe Nil
  }

  it should "end the export whose submit it raced, and wait for it" in {
    val w         = new World(answer = _ => IO.never)
    val inserting = new CountDownLatch(1)
    val go        = new CountDownLatch(1)
    w.add()
    w.faults.before = n =>
      if n == "insertJob" then
        inserting.countDown()
        await(go, "the insert")
    val job = ended(
      for
        request <- w.service.submit(requester(alice), w.request()).start
        _       <- IO.blocking(await(inserting, "the job's insert"))
        stop    <- w.service.stopAll(10.seconds).start
        // A submit that never gets as far as a slot says when the stop began.
        begun <- IO.blocking(
          eventually()(code(w.submit(bob, destination = "none")).contains("manager_stopping"))
        )
        _   <- IO(go.countDown())
        r   <- request.joinWithNever
        _   <- stop.joinWithNever
        row <- IO(r.toOption.flatMap(j => w.store.job(j.id)))
      yield row.filter(_ => begun)
    )
    job.map(j => (j.status, j.errorCode)) shouldBe
      Some((ExportStatus.Failed, Some("manager_stopped")))
  }

  "get and list" should "show a job to its owner, the tenant's admins and superusers only" in {
    val w = new World()
    w.add()
    val job = w.published(requester(alice))
    List(viewer(alice), tenantAdmin, anySuperuser).foreach(v =>
      ended(w.service.get(v, job.id)).map(_.id) shouldBe Right(job.id)
    )
    List(job.id -> viewer(bob), "exp-1" -> anySuperuser, ExportJob.newId() -> anySuperuser)
      .foreach((id, v) => code(ended(w.service.get(v, id))) shouldBe Some("export_not_found"))
    def listed(v: ExportViewer, tenant: Option[String] = None) =
      ended(w.service.list(v, tenant, 50)).map(_.map(_.id))
    listed(viewer(alice)) shouldBe Right(List(job.id))
    listed(viewer(bob)) shouldBe Right(Nil)
    // A credential with no row of its own has no exports of its own.
    listed(anySuperuser) shouldBe Right(Nil)
    listed(tenantAdmin, Some("acme")) shouldBe Right(List(job.id))
    listed(anySuperuser, Some("acme")) shouldBe Right(List(job.id))
    code(listed(viewer(bob), Some("acme"))) shouldBe Some("tenant_forbidden")
  }

  "list" should "answer at most MaxList jobs, each with the start of its statement" in {
    val w = new World()
    w.add()
    val sql = "SELECT 1 AS x".padTo(ExportJob.ListedSqlChars + 1, ' ')
    val job = w.awaitEnd(w.submitted(requester(alice), sql).id)
    ended(w.service.list(viewer(alice), None, 0)).map(_.map(j => (j.sql.length, j.sqlCut))) shouldBe
      Right(List((ExportJob.ListedSqlChars, true)))
    ended(w.service.get(viewer(alice), job.id)).map(j => (j.sql, j.sqlCut)) shouldBe
      Right((sql, false))
    var asked = 0
    w.faults.limits = n => asked = n
    ended(w.service.list(viewer(alice), None, 100000))
    asked shouldBe ExportService.MaxList
  }

  "a narrowed token" should "reach only the exports it made" in {
    val w = new World()
    w.add()
    val narrow                          = viewer(alice, onlyToken = Some("pat-narrow"))
    val own                             = w.published(byToken(alice, "pat-narrow"))
    val session                         = w.published(bySession(alice))
    val another                         = w.published(byToken(alice, "oag-" + "c" * 32))
    def listed(v: ExportViewer, n: Int) = ended(w.service.list(v, None, n)).map(_.map(_.id).toSet)
    // The filter comes before the limit: its export is older than the others.
    listed(narrow, 1) shouldBe Right(Set(own.id))
    listed(viewer(alice), 50) shouldBe Right(Set(own.id, session.id, another.id))
    ended(w.service.get(narrow, own.id)).isRight shouldBe true
    ended(w.service.link(narrow, own.id)).isRight shouldBe true
    code(ended(w.service.cancel(narrow, own.id))) shouldBe Some("export_finished")
    List(session, another).foreach { j =>
      code(ended(w.service.get(narrow, j.id))) shouldBe Some("export_not_found")
      code(ended(w.service.link(narrow, j.id))) shouldBe Some("export_not_found")
      code(ended(w.service.cancel(narrow, j.id))) shouldBe Some("export_not_found")
      ended(w.service.link(viewer(alice), j.id)).isRight shouldBe true
    }
    // One that keeps its owner's admin standing (limited on `tools`, over MCP) reads the record of
    // every job of the tenant, and links none it did not make.
    val admin = narrow.copy(manages = _ == "acme")
    ended(w.service.get(admin, session.id)).isRight shouldBe true
    code(ended(w.service.link(admin, session.id))) shouldBe Some("owner_only")
    code(ended(w.service.cancel(admin, session.id))) shouldBe Some("owner_only")
  }

  it should "be one restricted on an axis that narrows what it reads" in {
    val none                      = TokenRestriction.Unrestricted
    def only(r: TokenRestriction) = ExportViewer.onlyTokenOf(r, "pat-1")
    List(
      none.copy(roles = Some(Set("analyst"))),
      none.copy(databases = Some(Set("sales"))),
      none.copy(databases = Some(Set.empty)),
      none.copy(pools = Some(Set("bi"))),
      none.copy(tools = Some(Set("export_query", "get_export"))),
      none.copy(maxRows = Some(10)),
      none.copy(branchOnly = true)
    ).foreach(r => withClue(r)(only(r) shouldBe Some("pat-1")))
    List(
      none,
      none.copy(verbCeiling = Some("RO")),
      none.copy(dropAdmin = true),
      none.copy(stmtTimeoutMs = Some(1000)),
      none.copy(expiresAt = Some(Now))
    ).foreach(r => withClue(r)(only(r) shouldBe None))
  }

  "cancel" should "be the owner's only and refuse an ended job" in {
    val w = new World(answer = _ => IO.never)
    w.add()
    val job = w.submitted(requester(alice))
    code(ended(w.service.cancel(tenantAdmin, job.id))) shouldBe Some("owner_only")
    code(ended(w.service.cancel(viewer(bob), job.id))) shouldBe Some("export_not_found")
    ended(w.service.cancel(viewer(alice), job.id)).isRight shouldBe true
    w.awaitEnd(job.id).status shouldBe ExportStatus.Cancelled
    code(ended(w.service.cancel(viewer(alice), job.id))) shouldBe Some("export_finished")
  }

  it should "say that a job ended while it was asked for, and mark one another replica runs" in {
    val w = new World()
    w.add()
    // Neither job runs here: this replica holds no signal for them.
    def elsewhere(): String =
      val j = w.published(requester(alice)).copy(id = ExportJob.newId())
      w.store.insertJob(j) shouldBe true
      j.id
    val ending = elsewhere()
    w.faults.before =
      n => if n == "requestCancel" then w.store.finishJob(ending, ExportOutcome.published(1, 1))
    code(ended(w.service.cancel(viewer(alice), ending))) shouldBe Some("export_finished")
    w.faults.before = _ => ()
    val running = elsewhere()
    ended(w.service.cancel(viewer(alice), running)).map(j => (j.status, j.cancelRequested)) shouldBe
      Right((ExportStatus.Running, true))
    w.store.heartbeat(running) shouldBe ExportStore.Beat.Running(true)
  }

  "link" should "be minted for the owner of a published export, within the destination's life" in {
    val w = new World()
    w.add()
    val job = w.published(requester(alice))
    val l   = ended(w.service.link(viewer(alice), job.id)).toOption.get
    l.url should include("expires=900")
    l.expiresAt shouldBe Now.plusSeconds(900)
    l.toString should not include l.url
    code(ended(w.service.link(tenantAdmin, job.id))) shouldBe Some("owner_only")
    ended(
      w.service
        .updateDestination(actor, "acme", "finance", ExportDestinationPatch(linkSeconds = Some(0)))
    ).isRight shouldBe true
    code(ended(w.service.link(viewer(alice), job.id))) shouldBe Some("links_off")
    ended(w.service.removeDestination(actor, "acme", "finance")).isRight shouldBe true
    code(ended(w.service.link(viewer(alice), job.id))) shouldBe Some("destination_changed")
  }

  it should "outlive a rotated key and not a moved destination" in {
    val w = new World()
    w.add()
    val job                               = w.published(requester(alice))
    def update(p: ExportDestinationPatch) =
      ended(w.service.updateDestination(actor, "acme", "finance", p)).isRight shouldBe true
    update(
      ExportDestinationPatch(accessKeyId = Some("AKIAROTATED"), secretAccessKey = Some("n3w"))
    )
    ended(w.service.link(viewer(alice), job.id)).isRight shouldBe true
    update(
      ExportDestinationPatch(
        location = Some("s3://exports/other/"),
        secretAccessKey = Some("n3w")
      )
    )
    code(ended(w.service.link(viewer(alice), job.id))) shouldBe Some("destination_changed")
  }

  it should "refuse an export that published nothing" in {
    val w = new World(answer = _ => IO(Left(RouterFailure.BadRequest("no such table"))))
    w.add()
    val job = w.awaitEnd(w.submitted(requester(alice)).id)
    code(ended(w.service.link(viewer(alice), job.id))) shouldBe Some("export_not_published")
  }

  "addDestination" should "check the rules, the data folders and the keys" in {
    val w                                     = new World()
    def add(in: ExportDestinationRules.Input) = ended(w.service.addDestination(actor, "acme", in))
    code(add(input(location = "s3://lake/acme_sales/out/"))) shouldBe Some("data_path_taken")
    code(add(input(location = "s3://lake/"))) shouldBe Some("invalid_location")
    code(add(input(location = "s3://qod-managed/x/"))) shouldBe Some("managed_bucket")
    w.objects.failStart = Some(StoreFailure(Some(403), transient = false))
    val refused = add(input())
    code(refused) shouldBe Some("destination_unreachable")
    refused.left.toOption.get.message should include("the object store answered HTTP 403")
    w.objects.failStart = None
    w.store.listDestinations("acme") shouldBe Nil
    val added = add(input(name = " Finance ")).toOption.get
    (added.name, added.createdBy) shouldBe ("finance", Some("carol"))
    code(add(input())) shouldBe Some("destination_exists")
    w.events.map(e => (e.action, e.outcome, e.tenant, e.target, e.realm)).distinct shouldBe
      List("denied", "ok").map(("tenant.export-destination.add", _, "acme", "finance", "tenant"))
    w.denials shouldBe List(
      "data_path_taken",
      "invalid_location",
      "managed_bucket",
      "destination_unreachable",
      "destination_exists"
    ).map(("denied", _))
  }

  it should "hold a tenant to its number of destinations" in {
    val w = new World()
    (1 to ExportDestination.MaxPerTenant).foreach(i =>
      ended(w.service.addDestination(actor, "acme", input(name = s"d$i"))).isRight shouldBe true
    )
    code(ended(w.service.addDestination(actor, "acme", input()))) shouldBe
      Some("too_many_destinations")
  }

  it should "refuse when the data folders cannot be read" in {
    val w = new World(folders = Left("down"))
    code(ended(w.service.addDestination(actor, "acme", input()))) shouldBe
      Some("deny_set_unavailable")
    w.denials shouldBe List(("error", "deny_set_unavailable"))
  }

  it should "say that the tenant does not exist" in {
    val w = new World()
    val r = ended(w.service.addDestination(actor, "nowhere", input()))
    r.left.toOption.map(e => (e.kind, e.code)) shouldBe
      Some((ExportError.Kind.NotFound, "tenant_not_found"))
    w.denials shouldBe List(("denied", "tenant_not_found"))
  }

  it should "record a superuser's write in the superuser's realm" in {
    val w = new World()
    ended(w.service.addDestination(ExportActor("root", "system", None), "acme", input()))
    w.published(requester(alice))
    eventually()(w.events.size == 3) shouldBe true
    w.events.map(e => (e.actor, e.realm)) shouldBe
      List(("root", "system"), ("alice", "tenant"), ("alice", "tenant"))
  }

  it should "audit a write whose request went away" in {
    // As for a submit: a cancel that came too late runs again, the insert held longer.
    val audited = Iterator
      .iterate(50.millis)(_ * 4L)
      .take(5)
      .map { held =>
        val w         = new World()
        val inserting = new CountDownLatch(1)
        val go        = new CountDownLatch(1)
        w.faults.before = n =>
          if n == "insertDestination" then
            inserting.countDown()
            await(go, "the insert")
        val out = ended(
          for
            // As in a request, a step follows the write: it is where the cancel shows.
            request <- (w.service.addDestination(actor, "acme", input()) <* IO.cede).start
            _       <- IO.blocking(await(inserting, "the destination's insert"))
            gone    <- request.cancel.start
            _       <- (IO.sleep(held) >> IO(go.countDown())).start
            out     <- request.join
            _       <- gone.joinWithNever
          yield out
        )
        Option.when(out.isCanceled)(w.events.map(e => (e.action, e.outcome)))
      }
      .collectFirst { case Some(events) => events }
    audited.getOrElse(Nil) shouldBe List(("tenant.export-destination.add", "ok"))
  }

  "updateDestination" should "ask for the secret again when the keys would move" in {
    val w                                                           = new World()
    val d                                                           = w.add()
    def update(p: ExportDestinationPatch, name: String = "finance") =
      ended(w.service.updateDestination(actor, "acme", name, p))
    val move = ExportDestinationPatch(location = Some("s3://exports/other/"))
    List(
      move,
      ExportDestinationPatch(region = Some("eu-west-1")),
      ExportDestinationPatch(urlStyle = Some("path")),
      ExportDestinationPatch(accessKeyId = Some("AKIAOTHER"))
    ).foreach(p => code(update(p)) shouldBe Some("secret_required"))
    // The stored value written another way moves nothing.
    val same = ExportDestinationPatch(
      location = Some("s3://exports/finance"),
      region = Some(" "),
      accessKeyId = Some(" AKIAEXAMPLE ")
    )
    update(same).map(n => (n.location, n.region)) shouldBe Right(("s3://exports/finance/", None))
    update(move.copy(secretAccessKey = Some("another-secret"))).map(_.location) shouldBe
      Right("s3://exports/other/")
    val limited = update(ExportDestinationPatch(maxBytes = Some(1024))).toOption.get
    (limited.maxBytes, limited.secretAccessKey == "another-secret") shouldBe (Some(1024L), true)
    code(update(ExportDestinationPatch(maxBytes = Some(-1)))) shouldBe Some("invalid_max_bytes")
    update(ExportDestinationPatch(maxBytes = Some(0))).map(_.maxBytes) shouldBe Right(None)
    // Every write moves it, within one millisecond too: an export's last check compares it.
    val stamps = List.fill(2)(update(ExportDestinationPatch()).toOption.get.updatedAt)
    (d.updatedAt < stamps.head, stamps.head < stamps.last) shouldBe (true, true)
    code(update(ExportDestinationPatch(), "nope")) shouldBe Some("destination_not_found")
    code(update(ExportDestinationPatch(), "no\u0000pe")) shouldBe Some("destination_not_found")
  }

  it should "try the keys only when they or their place change" in {
    val w = new World()
    w.add()
    w.objects.failStart = Some(StoreFailure(Some(403), transient = false))
    def update(p: ExportDestinationPatch) =
      ended(w.service.updateDestination(actor, "acme", "finance", p))
    update(ExportDestinationPatch(linkSeconds = Some(60))).map(_.linkSeconds) shouldBe Right(60)
    code(update(ExportDestinationPatch(secretAccessKey = Some("n3w")))) shouldBe
      Some("destination_unreachable")
    w.store.destination("acme", "finance").map(_.secretAccessKey == "s3cr3t") shouldBe Some(true)
  }

  "removeDestination" should "answer what it removed, once" in {
    val w = new World()
    w.add()
    def remove() = ended(w.service.removeDestination(actor, "acme", " FINANCE "))
    remove().map(_.name) shouldBe Right("finance")
    code(remove()) shouldBe Some("destination_not_found")
    ended(w.service.destinations("acme")) shouldBe Right(Nil)
    w.events.map(e => (e.action, e.outcome)).drop(1) shouldBe
      List("ok", "denied").map(("tenant.export-destination.remove", _))
  }

  "ExportService" should "answer a control plane that fails as unavailable, naming its class only" in {
    val w = new World()
    w.add()
    val job = w.published(requester(alice))
    w.down()
    val s                                                   = w.service
    val calls: List[(String, IO[Either[ExportError, Any]])] = List(
      "submit"            -> s.submit(requester(alice), w.request()),
      "get"               -> s.get(viewer(alice), job.id),
      "list"              -> s.list(viewer(alice), None, 10),
      "cancel"            -> s.cancel(viewer(alice), job.id),
      "link"              -> s.link(viewer(alice), job.id),
      "destinations"      -> s.destinations("acme"),
      "addDestination"    -> s.addDestination(actor, "acme", input(name = "two")),
      "updateDestination" -> s
        .updateDestination(actor, "acme", "finance", ExportDestinationPatch()),
      "removeDestination" -> s.removeDestination(actor, "acme", "finance")
    )
    val (answers, lines) = LogCapture.logged(classOf[ExportService].getName)(
      calls.map((what, io) => what -> ended(io).left.toOption.map(e => (e.kind, e.code)))
    )
    answers shouldBe calls.map((what, _) =>
      what -> Some((ExportError.Kind.Unavailable, "store_unavailable"))
    )
    lines.size shouldBe calls.size
    all(lines.map(_.getFormattedMessage)) should (include("java.sql.SQLException") and
      not include "pg.internal")
    lines.exists(_.getThrowableProxy != null) shouldBe false
    w.denials shouldBe List.fill(3)(("error", "store_unavailable"))
  }

/** `inner`, `before` run ahead of each call the service makes, with the call's name: one that
  * throws is the control plane failing the call. `limits` hears each listing's limit.
  */
private final class FaultyStore(inner: InMemoryExportStore) extends ExportStore:
  export inner.{finishJob, heartbeat, nextTry, purgeFinished, reapSilent, startUpload}
  @volatile var before: String => Unit = _ => ()
  @volatile var limits: Int => Unit    = _ => ()

  private def call[A](name: String)(f: => A): A =
    before(name)
    f

  def insertDestination(d: ExportDestination): ExportStore.Insert =
    call("insertDestination")(inner.insertDestination(d))
  def updateDestination(d: ExportDestination): Option[ExportDestination] =
    call("updateDestination")(inner.updateDestination(d))
  def deleteDestination(tenantId: String, name: String): Option[ExportDestination] =
    call("deleteDestination")(inner.deleteDestination(tenantId, name))
  def listDestinations(tenantId: String): List[ExportDestination] =
    call("listDestinations")(inner.listDestinations(tenantId))
  // As Postgres, which takes no NUL in a text parameter.
  def destination(tenantId: String, name: String): Option[ExportDestination] =
    call("destination") {
      if name.indexOf('\u0000') >= 0 then throw new SQLException("invalid byte sequence", "22021")
      inner.destination(tenantId, name)
    }
  def destinationById(id: String): Option[ExportDestination] =
    call("destinationById")(inner.destinationById(id))
  def insertJob(j: ExportJob): Boolean   = call("insertJob")(inner.insertJob(j))
  def job(id: String): Option[ExportJob] = call("job")(inner.job(id))
  def listJobs(
      tenantId: Option[String],
      userId: Option[String],
      tokenId: Option[String],
      limit: Int
  ): List[ExportJob] =
    call("listJobs") {
      limits(limit)
      inner.listJobs(tenantId, userId, tokenId, limit)
    }
  def requestCancel(id: String): Boolean = call("requestCancel")(inner.requestCancel(id))
