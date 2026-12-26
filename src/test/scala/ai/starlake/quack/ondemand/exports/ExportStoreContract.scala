package ai.starlake.quack.ondemand.exports

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** What both stores must do alike: [[PostgresExportStoreSpec]] and [[InMemoryExportStoreSpec]] run
  * it, so the in-memory store the other specs use behaves as the real one.
  */
trait ExportStoreContract extends AnyFlatSpec with Matchers:

  /** A fresh store holding tenants `acme` and `globex` and users `u-alice` (acme), `u-bob` (acme)
    * and `u-carol` (globex).
    */
  def withStore(test: ExportStore => Unit): Unit

  def dest(name: String, tenant: String = "acme", id: String = ExportDestination.newId()) =
    ExportDestination(
      id = id,
      tenantId = tenant,
      name = name,
      location = s"s3://exports/$tenant/$name/",
      endpoint = Some("http://127.0.0.1:9000"),
      region = Some("us-east-1"),
      urlStyle = Some("path"),
      accessKeyId = "AKIAEXAMPLE",
      secretAccessKey = "s3cr3t",
      maxBytes = None,
      linkSeconds = 900,
      createdAt = 1766700000000L,
      updatedAt = 1766700000000L,
      createdBy = Some("admin")
    )

  def job(user: String = "u-alice", tenant: String = "acme", d: Option[ExportDestination] = None) =
    val id = ExportJob.newId()
    ExportJob(
      id = id,
      tenantId = tenant,
      userId = user,
      username = user.stripPrefix("u-"),
      patId = Some("pat-" + "a" * 32),
      destinationId = d.map(_.id),
      destinationName = d.fold("out")(_.name),
      tenantDb = "sales",
      pool = "bi",
      sql = "SELECT 1",
      format = ExportFormat.Csv,
      spreadsheet = false,
      status = ExportStatus.Running,
      tries = 1,
      location = s"s3://exports/$tenant/out/x/$id.csv",
      uploadId = None,
      rowCount = None,
      byteCount = None,
      errorCode = None,
      error = None,
      cancelRequested = false,
      createdAt = 0L,
      heartbeatAt = 0L,
      finishedAt = None
    )

  "insertDestination" should "store a destination, once per name and tenant" in withStore { s =>
    val d = dest("finance")
    d.toString should not include "s3cr3t"
    s.insertDestination(d) shouldBe ExportStore.Insert.Inserted
    s.insertDestination(dest("finance")) shouldBe ExportStore.Insert.NameTaken
    s.insertDestination(dest("finance", tenant = "globex")) shouldBe ExportStore.Insert.Inserted
    s.destination("acme", "finance").map(_.secretAccessKey) shouldBe Some("s3cr3t")
    s.destinationById(d.id).map(_.name) shouldBe Some("finance")
    s.listDestinations("acme").map(_.name) shouldBe List("finance")
  }

  it should "hold at most 16 destinations per tenant" in withStore { s =>
    (1 to 16).foreach(i =>
      s.insertDestination(dest(f"d$i%02d")) shouldBe ExportStore.Insert.Inserted
    )
    s.insertDestination(dest("d17")) shouldBe ExportStore.Insert.TooMany
    s.insertDestination(dest("d01")) shouldBe ExportStore.Insert.TooMany
    s.insertDestination(dest("d17", tenant = "globex")) shouldBe ExportStore.Insert.Inserted
  }

  it should "store a name lowercase and find it by name in any case" in withStore { s =>
    val d = dest("Finance")
    s.insertDestination(d) shouldBe ExportStore.Insert.Inserted
    s.insertDestination(dest("FINANCE")) shouldBe ExportStore.Insert.NameTaken
    s.destinationById(d.id).map(_.name) shouldBe Some("finance")
    s.listDestinations("acme").map(_.name) shouldBe List("finance")
    s.destination("acme", "fInAnCe").map(_.id) shouldBe Some(d.id)
    s.deleteDestination("acme", "FINANCE").map(_.id) shouldBe Some(d.id)
    s.destination("acme", "finance") shouldBe None
  }

  "listDestinations" should "list by name in code point order, as both stores sort" in withStore {
    s =>
      List("a_1", "a1", "a-2").foreach(n => s.insertDestination(dest(n)))
      s.listDestinations("acme").map(_.name) shouldBe List("a-2", "a1", "a_1")
  }

  "updateDestination" should "replace a destination of its own tenant only" in withStore { s =>
    val d = dest("finance")
    s.insertDestination(d)
    val moved = d.copy(location = "s3://exports/acme/other/", updatedAt = d.updatedAt + 1)
    s.updateDestination(moved).map(_.location) shouldBe Some("s3://exports/acme/other/")
    s.updateDestination(moved.copy(tenantId = "globex")) shouldBe None
    s.destination("acme", "finance").map(_.updatedAt) shouldBe Some(d.updatedAt + 1)
  }

  it should "keep the name, the creation time and the creator" in withStore { s =>
    val d = dest("finance")
    s.insertDestination(d)
    val other = d.copy(name = "renamed", createdAt = 1L, createdBy = None, linkSeconds = 60)
    s.updateDestination(other).map(r => (r.name, r.createdAt, r.createdBy, r.linkSeconds)) shouldBe
      Some(("finance", d.createdAt, d.createdBy, 60))
    s.destination("acme", "renamed") shouldBe None
  }

  "deleteDestination" should "delete by name within the tenant and keep the jobs" in withStore {
    s =>
      val d = dest("finance")
      s.insertDestination(d)
      val j = job(d = Some(d))
      s.insertJob(j) shouldBe true
      s.deleteDestination("globex", "finance") shouldBe None
      s.deleteDestination("acme", "finance").map(_.id) shouldBe Some(d.id)
      s.job(j.id).map(_.destinationId) shouldBe Some(None)
      s.job(j.id).map(_.destinationName) shouldBe Some("finance")
  }

  "insertJob" should "allow one running job per user" in withStore { s =>
    val first = job()
    s.insertJob(first) shouldBe true
    s.insertJob(job()) shouldBe false
    s.insertJob(job(user = "u-bob")) shouldBe true
    s.finishJob(first.id, ExportOutcome.published(3, 10)) shouldBe true
    s.insertJob(job()) shouldBe true
  }

  it should "refuse a job naming a destination the store does not hold" in withStore { s =>
    an[Exception] should be thrownBy s.insertJob(job(d = Some(dest("gone"))))
    s.listJobs(None, Some("u-alice"), 10) shouldBe Nil
    s.insertJob(job()) shouldBe true
  }

  "finishJob" should "end a running job once" in withStore { s =>
    val j = job()
    s.insertJob(j)
    s.startUpload(j.id, "up-1") shouldBe true
    s.finishJob(j.id, ExportOutcome.published(3, 10)) shouldBe true
    s.finishJob(j.id, ExportOutcome.Cancelled) shouldBe false
    val done = s.job(j.id).get
    (done.status, done.rowCount, done.byteCount, done.uploadId) shouldBe
      (ExportStatus.Succeeded, Some(3L), Some(10L), None)
    done.finishedAt.isDefined shouldBe true
    s.startUpload(j.id, "up-2") shouldBe false
  }

  "nextTry" should "count a try and forget the upload" in withStore { s =>
    val j = job()
    s.insertJob(j)
    s.startUpload(j.id, "up-1")
    s.nextTry(j.id) shouldBe true
    s.job(j.id).map(x => (x.tries, x.uploadId)) shouldBe Some((2, None))
  }

  "heartbeat" should "read the cancel flag of a running job and Gone after its end" in withStore {
    s =>
      val j = job()
      s.insertJob(j)
      s.heartbeat(j.id) shouldBe ExportStore.Beat.Running(false)
      s.requestCancel(j.id) shouldBe true
      s.heartbeat(j.id) shouldBe ExportStore.Beat.Running(true)
      s.finishJob(j.id, ExportOutcome.Cancelled)
      s.heartbeat(j.id) shouldBe ExportStore.Beat.Gone
      s.requestCancel(j.id) shouldBe false
      s.heartbeat(ExportJob.newId()) shouldBe ExportStore.Beat.Gone
  }

  it should "keep a running job alive past the silence the sweep reaps" in withStore { s =>
    val j = job()
    s.insertJob(j)
    Thread.sleep(1100)
    s.heartbeat(j.id) shouldBe ExportStore.Beat.Running(false)
    s.reapSilent(1) shouldBe Nil
    s.job(j.id).map(_.status) shouldBe Some(ExportStatus.Running)
  }

  "listJobs" should "filter by tenant and user, newest first" in withStore { s =>
    val a1 = job()
    s.insertJob(a1)
    s.finishJob(a1.id, ExportOutcome.Cancelled)
    Thread.sleep(5)
    val a2 = job()
    s.insertJob(a2)
    val b = job(user = "u-bob")
    s.insertJob(b)
    val c = job(user = "u-carol", tenant = "globex")
    s.insertJob(c)
    s.listJobs(None, Some("u-alice"), 10).map(_.id) shouldBe List(a2.id, a1.id)
    s.listJobs(Some("acme"), None, 10).map(_.id).toSet shouldBe Set(a1.id, a2.id, b.id)
    val all = s.listJobs(Some("acme"), None, 10)
    val top = s.listJobs(Some("acme"), None, 1)
    top.map(_.id) shouldBe all.take(1).map(_.id)
    top.map(_.createdAt) shouldBe List(all.map(_.createdAt).max)
    s.listJobs(Some("globex"), Some("u-alice"), 10) shouldBe Nil
  }

  "reapSilent" should "fail silent running jobs and answer their uploads" in withStore { s =>
    val j = job()
    s.insertJob(j)
    s.startUpload(j.id, "up-1")
    s.reapSilent(3600) shouldBe Nil
    Thread.sleep(1100)
    s.reapSilent(1).map(r => (r.id, r.uploadId)) shouldBe List((j.id, Some("up-1")))
    val reaped = s.job(j.id).get
    (reaped.status, reaped.errorCode) shouldBe (ExportStatus.Failed, Some(ExportStore.ReplicaLost))
    // The replica may have died after the upload's completion: the text claims neither.
    reaped.error shouldBe Some(
      "the manager replica running the export stopped answering before it recorded the export's " +
        "end; the file may be at its destination"
    )
    s.reapSilent(1) shouldBe Nil
  }

  "purgeFinished" should "delete ended jobs past their keep, never a running one" in withStore {
    s =>
      val ended = job()
      s.insertJob(ended)
      s.finishJob(ended.id, ExportOutcome.Cancelled)
      val running = job(user = "u-bob")
      s.insertJob(running)
      s.purgeFinished(30) shouldBe 0
      Thread.sleep(5)
      s.purgeFinished(0) shouldBe 1
      s.job(ended.id) shouldBe None
      s.job(running.id).isDefined shouldBe true
  }
