package ai.starlake.quack.ondemand.state

import ai.starlake.quack.ondemand.auth.{PatLifetime, PatLimit, TokenRestriction}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import java.time.Instant
import java.time.temporal.ChronoUnit

/** The token rows the expiry email reads and claims, and the scheduled-run row. */
class PatWarningStoreSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodpatwarn")

  private val Day = 86400L

  private final class Fixture(val url: String, val users: UserStore):
    private val opened = scala.collection.mutable.ListBuffer.empty[PatStore]

    /** A store on the fixture's database, closed when the test ends. */
    def store(ceilingSec: Long = 0L): PatStore =
      val s = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, ceilingSec)
      opened += s
      s

    def closeStores(): Unit = opened.foreach(_.close())

    def sql(statement: String): Unit =
      val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        val st = c.createStatement()
        try st.execute(statement)
        finally st.close()
      finally c.close()

    def tenantSec(v: Option[Long]): Unit =
      sql(
        s"UPDATE qodstate_tenant SET pat_max_ttl_sec = ${v.fold("NULL")(_.toString)} WHERE id = 'acme'"
      )

    /** Moves a token's creation, and its chain's, `days` into the past. */
    def age(patId: String, days: Int): Unit =
      sql(
        s"UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '$days days', " +
          s"chain_created_at = NOW() - INTERVAL '$days days' WHERE id = '$patId'"
      )

    val alice: String =
      users.upsertUser(Some("acme"), "alice", "pw", "user")
      val id = users.userIdOf(Some("acme"), "alice").get
      sql(s"UPDATE qodstate_user SET email = 'alice@example.com' WHERE id = '$id'")
      id

    /** A user with no email. */
    val bob: String =
      users.upsertUser(Some("acme"), "bob", "pw", "user")
      users.userIdOf(Some("acme"), "bob").get

  private def withFixture(test: Fixture => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodpatwarn_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        val f = Fixture(url, users)
        try
          f.sql("INSERT INTO qodstate_tenant (id, display_name) VALUES ('acme', 'acme')")
          test(f)
        finally f.closeStores()
      finally users.close()
    finally TestPostgres.dropDatabase(dbName)

  "warningCandidates" should "return live, recently used, unwarned tokens with their owner" in
    withFixture { f =>
      val store    = f.store()
      val (rec, _) = store.mint(
        f.alice,
        "app",
        TokenRestriction.Unrestricted.copy(expiresAt = Some(Instant.now().plusSeconds(2 * Day))),
        None,
        0
      )
      f.sql(s"UPDATE qodstate_pat SET last_used_at = NOW() WHERE id = '${rec.id}'")
      val now = Instant.now()
      val c   = store.warningCandidates(now, now.plusSeconds(Day))
      c.map(_.record.id) shouldBe List(rec.id)
      c.head.username shouldBe "alice"
      c.head.email shouldBe Some("alice@example.com")
      c.head.tenant shouldBe Some("acme")
      c.head.warnedFor shouldBe None
      c.head.record.storedExpiresAt shouldBe rec.expiresAt
    }

  it should "leave out a token made from a token and the tokens of a disabled user" in
    withFixture { f =>
      val store = f.store()
      val soon  =
        TokenRestriction.Unrestricted.copy(expiresAt = Some(Instant.now().plusSeconds(2 * Day)))
      val (root, _) = store.mint(f.alice, "root", soon, None, 0)
      store.mint(f.alice, "child", soon, Some(root.id), 1)
      store.mint(f.bob, "bobs", soon, None, 0)
      f.sql("UPDATE qodstate_pat SET last_used_at = NOW()")
      f.sql(s"UPDATE qodstate_user SET enabled = false WHERE id = '${f.bob}'")
      val now = Instant.now()
      store.warningCandidates(now, now.plusSeconds(Day)).map(_.record.id) shouldBe List(root.id)
    }

  it should "leave out revoked, unused, far and already warned tokens" in withFixture { f =>
    val store                           = f.store()
    def mint(days: Long, used: Boolean) =
      val (r, _) = store.mint(
        f.alice,
        "t",
        TokenRestriction.Unrestricted.copy(expiresAt = Some(Instant.now().plusSeconds(days * Day))),
        None,
        0
      )
      if used then f.sql(s"UPDATE qodstate_pat SET last_used_at = NOW() WHERE id = '${r.id}'")
      r
    val revoked = mint(2, used = true)
    store.revoke(f.alice, revoked.id)
    mint(2, used = false)
    mint(60, used = true)
    val warned = mint(2, used = true)
    val eff    = store.findById(f.alice, warned.id).get.expiresAt.get
    store.claimWarning(warned.id, None, eff) shouldBe true
    val now = Instant.now()
    store.warningCandidates(now, now.plusSeconds(Day)) shouldBe Nil
  }

  "a token a maximum stopped" should "read back its stored expiry beside the effective one" in
    withFixture { f =>
      val store    = f.store()
      val stored   = Instant.now().plusSeconds(90 * Day).truncatedTo(ChronoUnit.MICROS)
      val (rec, _) = store.mint(
        f.alice,
        "app",
        TokenRestriction.Unrestricted.copy(expiresAt = Some(stored)),
        None,
        0
      )
      rec.storedExpiresAt shouldBe Some(stored)
      rec.expiresAt shouldBe Some(stored)
      f.age(rec.id, 9)
      f.tenantSec(Some(7 * Day))
      val r   = store.findById(f.alice, rec.id).get
      val now = Instant.now()
      r.storedExpiresAt shouldBe Some(stored)
      r.expiresAt shouldBe Some(r.createdAt.plusSeconds(7 * Day))
      r.expiresAt.get.isBefore(now) shouldBe true
      r.limitedBy shouldBe Some(PatLimit.Tenant)
      PatLifetime.stoppedByMaximum(r.life, now) shouldBe true
    }

  "claimWarning" should "move the mark only from the value read" in withFixture { f =>
    val store  = f.store()
    val (r, _) = store.mint(
      f.alice,
      "t",
      TokenRestriction.Unrestricted.copy(expiresAt = Some(Instant.now().plusSeconds(Day))),
      None,
      0
    )
    val e = store.findById(f.alice, r.id).get.expiresAt.get
    store.claimWarning(r.id, None, e) shouldBe true
    store.claimWarning(r.id, None, e) shouldBe false
    store.releaseWarning(r.id, e, None)
    store.claimWarning(r.id, None, e) shouldBe true
  }

  "a token warned for its stored expiry" should "be offered again, and claimed from the old mark, " +
    "once a lowered maximum stops it" in withFixture { f =>
      val store    = f.store()
      val stored   = Instant.now().plusSeconds(3 * Day).truncatedTo(ChronoUnit.MICROS)
      val (rec, _) = store.mint(
        f.alice,
        "app",
        TokenRestriction.Unrestricted.copy(expiresAt = Some(stored)),
        None,
        0
      )
      f.sql(
        s"UPDATE qodstate_pat SET last_used_at = NOW() - INTERVAL '3 days' WHERE id = '${rec.id}'"
      )
      // Warned for the expiry it had then, its stored one: nothing more to say.
      store.claimWarning(rec.id, None, stored) shouldBe true
      val before = Instant.now()
      store.warningCandidates(before, before.plusSeconds(Day)) shouldBe Nil

      // A maximum lowered after the warning: the effective expiry falls before the one warned for,
      // in the past, so the token has stopped.
      f.age(rec.id, 9)
      f.tenantSec(Some(7 * Day))
      val now        = Instant.now()
      val candidates = store.warningCandidates(now, now.plusSeconds(Day))
      candidates.map(_.record.id) shouldBe List(rec.id)
      val c         = candidates.head
      val effective = c.record.expiresAt.get
      c.record.storedExpiresAt shouldBe Some(stored)
      c.warnedFor shouldBe Some(stored)
      effective.isBefore(stored) shouldBe true
      effective.isBefore(now) shouldBe true

      // The claim moves the mark from the old value only, never from none.
      store.claimWarning(rec.id, None, effective) shouldBe false
      store.claimWarning(rec.id, c.warnedFor, effective) shouldBe true
      store.claimWarning(rec.id, c.warnedFor, effective) shouldBe false
      store.warningCandidates(now, now.plusSeconds(Day)) shouldBe Nil

      // A send that failed puts the old mark back, so the next run offers the token again.
      store.releaseWarning(rec.id, effective, c.warnedFor)
      val again = store.warningCandidates(now, now.plusSeconds(Day))
      again.map(_.record.id) shouldBe List(rec.id)
      again.head.warnedFor shouldBe Some(stored)
      store.claimWarning(rec.id, Some(stored), effective) shouldBe true
    }

  "ScheduledRunStore" should "start a row once and claim a slot once" in withFixture { f =>
    val runs = new ScheduledRunStore(f.url, TestPostgres.pgUser, TestPostgres.pgPass)
    val t0   = Instant.now().truncatedTo(ChronoUnit.MICROS)
    runs.lastRun("pat-expiry-mail") shouldBe None
    runs.start("pat-expiry-mail", t0)
    runs.start("pat-expiry-mail", t0.plusSeconds(60))
    runs.lastRun("pat-expiry-mail") shouldBe Some(t0)
    val t1 = t0.plusSeconds(3600)
    runs.claim("pat-expiry-mail", t0, t1) shouldBe true
    runs.claim("pat-expiry-mail", t0, t1.plusSeconds(1)) shouldBe false
    runs.lastRun("pat-expiry-mail") shouldBe Some(t1)
  }
