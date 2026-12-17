package ai.starlake.quack.ondemand.state

import ai.starlake.quack.ondemand.auth.{
  PatLifetime,
  PatLimit,
  PatMaximum,
  PatRecheck,
  TokenRestriction
}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import java.time.Instant
import java.time.temporal.ChronoUnit

/** The owner's maximum M and the effective expiry, as every [[PatStore]] read computes them. */
class PatStoreLifetimeSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodpatlife")

  private val Day = 86400L

  private final class Fixture(val url: String, val users: UserStore):
    def store(ceilingSec: Long = 0L): PatStore =
      new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, ceilingSec)

    def sql(statement: String): Unit =
      val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        val st = c.createStatement()
        try st.execute(statement)
        finally st.close()
      finally c.close()

    def string(query: String): Option[String] =
      val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        val st = c.createStatement()
        try
          val rs = st.executeQuery(query)
          try if rs.next() then Option(rs.getString(1)) else None
          finally rs.close()
        finally st.close()
      finally c.close()

    def tenantSec(v: Option[Long]): Unit =
      sql(
        s"UPDATE qodstate_tenant SET pat_max_ttl_sec = ${v.fold("NULL")(_.toString)} WHERE id = 'acme'"
      )

    def userSec(userId: String, v: Option[Long]): Unit =
      sql(
        s"UPDATE qodstate_user SET pat_max_ttl_sec = ${v.fold("NULL")(_.toString)} WHERE id = '$userId'"
      )

    /** Moves a token's creation, and its chain's, `days` into the past. */
    def age(patId: String, days: Int): Unit =
      sql(
        s"UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '$days days', " +
          s"chain_created_at = NOW() - INTERVAL '$days days' WHERE id = '$patId'"
      )

    val alice: String =
      users.upsertUser(Some("acme"), "alice", "pw", "user")
      users.userIdOf(Some("acme"), "alice").get

    val bob: String =
      users.upsertUser(Some("acme"), "bob", "pw", "user")
      users.userIdOf(Some("acme"), "bob").get

    val root: String =
      users.upsertUser(None, "root", "pw", "admin")
      users.userIdOf(None, "root").get

  private def withFixture(test: Fixture => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodpatlife_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        val f = Fixture(url, users)
        f.sql("INSERT INTO qodstate_tenant (id, display_name) VALUES ('acme', 'acme')")
        test(f)
      finally users.close()
    finally TestPostgres.dropDatabase(dbName)

  private def mintRoot(
      pats: PatStore,
      userId: String,
      expiresAt: Option[Instant] = None
  ): (PatRecord, String) =
    pats.mint(
      userId,
      "t",
      TokenRestriction.Unrestricted.copy(expiresAt = expiresAt),
      parentId = None,
      depth = 0
    )

  "verify" should "refuse a token past its chain's creation plus M, and accept it again once M is raised" in
    withFixture { f =>
      val pats = f.store()
      try
        val (rec, raw) = mintRoot(pats, f.alice)
        f.age(rec.id, 8)
        f.tenantSec(Some(7 * Day))
        pats.verify(raw) shouldBe None
        f.tenantSec(Some(30 * Day))
        val back = pats.verify(raw).get
        back.limitedBy shouldBe Some(PatLimit.Tenant)
        back.expiresAt shouldBe Some(back.chainStart.plusSeconds(30 * Day))
        back.restriction.expiresAt shouldBe back.expiresAt
      finally pats.close()
    }

  it should "keep a token's stored expiry when the maximum is raised" in withFixture { f =>
    val pats = f.store()
    try
      val stored     = Instant.now().plus(2, ChronoUnit.DAYS).truncatedTo(ChronoUnit.MICROS)
      val (rec, raw) = mintRoot(pats, f.alice, Some(stored))
      f.tenantSec(Some(7 * Day))
      pats.verify(raw).map(r => (r.expiresAt, r.limitedBy)) shouldBe
        Some((Some(stored), Some(PatLimit.Token)))
      f.tenantSec(Some(Day))
      val bounded = pats.verify(raw).get
      bounded.limitedBy shouldBe Some(PatLimit.Tenant)
      bounded.expiresAt shouldBe Some(bounded.chainStart.plusSeconds(Day))
      f.tenantSec(Some(30 * Day))
      pats.verify(raw).map(r => (r.expiresAt, r.limitedBy)) shouldBe
        Some((Some(stored), Some(PatLimit.Token)))
      pats.findById(f.alice, rec.id).flatMap(_.expiresAt) shouldBe Some(stored)
    finally pats.close()
  }

  it should "stop a whole chain at its root's creation plus M (parent day 0, child day 6, M set day 8)" in
    withFixture { f =>
      val pats = f.store()
      try
        val (parent, parentRaw) = mintRoot(pats, f.alice)
        f.age(parent.id, 8)
        val (child, childRaw) =
          pats.mint(f.alice, "child", TokenRestriction.Unrestricted, Some(parent.id), 1)
        f.sql(
          s"UPDATE qodstate_pat SET created_at = NOW() - INTERVAL '2 days' WHERE id = '${child.id}'"
        )
        child.chainCreatedAt shouldBe pats.findById(f.alice, parent.id).flatMap(_.chainCreatedAt)
        f.tenantSec(Some(7 * Day))
        pats.verify(parentRaw) shouldBe None
        pats.verify(childRaw) shouldBe None
      finally pats.close()
    }

  it should "let a user's value replace the tenant's, and the ceiling cap both" in withFixture {
    f =>
      val (rec, raw) =
        val p = f.store()
        try mintRoot(p, f.alice)
        finally p.close()
      f.age(rec.id, 8)
      f.tenantSec(Some(7 * Day))
      f.userSec(f.alice, Some(90 * Day))
      val open = f.store()
      try open.verify(raw).flatMap(_.limitedBy) shouldBe Some(PatLimit.User)
      finally open.close()
      val capped = f.store(ceilingSec = 5 * Day)
      try capped.verify(raw) shouldBe None
      finally capped.close()
  }

  "list" should "show the effective expiry and what limits it" in withFixture { f =>
    val pats = f.store()
    try
      val (rec, _) = mintRoot(pats, f.alice)
      pats.list(f.alice).map(_.limitedBy) shouldBe List(None)
      f.tenantSec(Some(7 * Day))
      val listed = pats.list(f.alice).head
      listed.id shouldBe rec.id
      listed.limitedBy shouldBe Some(PatLimit.Tenant)
      listed.expiresAt shouldBe Some(listed.chainStart.plusSeconds(7 * Day))
    finally pats.close()
  }

  "delete" should "remove a token a maximum stopped" in withFixture { f =>
    val pats = f.store()
    try
      val (old, _)  = mintRoot(pats, f.alice)
      val (live, _) = mintRoot(pats, f.alice)
      f.age(old.id, 8)
      f.tenantSec(Some(7 * Day))
      pats.delete(f.alice, live.id) shouldBe PatStore.DeleteOutcome.Live
      pats.delete(f.alice, old.id) shouldBe PatStore.DeleteOutcome.Deleted
    finally pats.close()
  }

  "mint" should "refuse a child under a parent a maximum stopped" in withFixture { f =>
    val pats = f.store()
    try
      val (parent, _) = mintRoot(pats, f.alice)
      f.age(parent.id, 8)
      f.tenantSec(Some(7 * Day))
      a[PatStore.ParentNotLiveException] should be thrownBy
        pats.mint(f.alice, "child", TokenRestriction.Unrestricted, Some(parent.id), 1)
    finally pats.close()
  }

  "ownerMaximum" should "compute M as PatLifetime.maximum does, for every combination" in
    withFixture { f =>
      val tenants = List(None, Some(7 * Day), Some(90 * Day))
      val ownVals = List(None, Some(Day), Some(60 * Day))
      for ceiling <- List(0L, 30 * Day) do
        val pats = f.store(ceiling)
        try
          for t <- tenants; u <- ownVals do
            f.tenantSec(t)
            f.userSec(f.alice, u)
            f.userSec(f.root, u)
            withClue(s"ceiling $ceiling, tenant $t, user $u: ") {
              pats.ownerMaximum(f.alice) shouldBe
                PatLifetime.maximum(ceiling, t, u, tenantLess = false)
              pats.ownerMaximum(f.root) shouldBe
                PatLifetime.maximum(ceiling, t, u, tenantLess = true)
            }
        finally pats.close()
    }

  it should "attribute a value equal to the ceiling to that value, as PatLifetime.maximum does" in
    withFixture { f =>
      val ceiling = 30 * Day
      val pats    = f.store(ceiling)
      try
        f.tenantSec(Some(ceiling))
        pats.ownerMaximum(f.alice) shouldBe Some(PatMaximum(ceiling, PatLimit.Tenant))
        pats.ownerMaximum(f.alice) shouldBe
          PatLifetime.maximum(ceiling, Some(ceiling), None, tenantLess = false)
        f.userSec(f.alice, Some(ceiling))
        pats.ownerMaximum(f.alice) shouldBe Some(PatMaximum(ceiling, PatLimit.User))
        pats.ownerMaximum(f.alice) shouldBe
          PatLifetime.maximum(ceiling, Some(ceiling), Some(ceiling), tenantLess = false)
        f.userSec(f.alice, Some(ceiling + 1))
        pats.ownerMaximum(f.alice) shouldBe Some(PatMaximum(ceiling, PatLimit.Global))
      finally pats.close()
    }

  "recheck" should "read a token's state without stamping its last use" in withFixture { f =>
    val pats = f.store()
    try
      val (rec, _) = mintRoot(pats, f.alice)
      pats.recheck(rec.id) shouldBe PatRecheck.Live(None)
      f.string(s"SELECT last_used_at FROM qodstate_pat WHERE id = '${rec.id}'") shouldBe None
      f.tenantSec(Some(7 * Day))
      pats.recheck(rec.id) match
        case PatRecheck.Live(Some(end)) => end shouldBe rec.createdAt.plusSeconds(7 * Day)
        case other                      => fail(s"expected Live with an expiry, got $other")
      f.age(rec.id, 8)
      pats.recheck(rec.id) shouldBe PatRecheck.Stopped
      pats.recheck("pat-unknown") shouldBe PatRecheck.Stopped
    finally pats.close()
  }

  it should "answer Unavailable when the database cannot be read" in withFixture { f =>
    val pats     = f.store()
    val (rec, _) = mintRoot(pats, f.alice)
    pats.close()
    pats.recheck(rec.id) shouldBe PatRecheck.Unavailable
  }

  it should "see a revoke" in withFixture { f =>
    val pats = f.store()
    try
      val (rec, _) = mintRoot(pats, f.alice)
      pats.revoke(f.alice, rec.id)
      pats.recheck(rec.id) shouldBe PatRecheck.Stopped
    finally pats.close()
  }

  "stoppedBy" should "list the live tokens a new tenant value stops, leaving out users with their own value and dead tokens" in
    withFixture { f =>
      val pats = f.store()
      try
        val (old, _)     = mintRoot(pats, f.alice)
        val (fresh, _)   = mintRoot(pats, f.alice)
        val (revoked, _) = mintRoot(pats, f.alice)
        val (stopped, _) = mintRoot(pats, f.alice)
        val (bobOld, _)  = mintRoot(pats, f.bob)
        f.age(old.id, 8)
        f.age(revoked.id, 8)
        f.age(stopped.id, 40)
        f.age(bobOld.id, 8)
        pats.revoke(f.alice, revoked.id)
        f.userSec(f.bob, Some(90 * Day))
        f.tenantSec(Some(30 * Day))
        pats.stoppedBy("acme", Some(7 * Day)) shouldBe List(old.id)
        pats.stoppedBy("acme", None) shouldBe Nil
        fresh.id should not be old.id
      finally pats.close()
    }

  it should "leave out the tokens of another tenant's users" in withFixture { f =>
    val pats = f.store()
    try
      f.sql("INSERT INTO qodstate_tenant (id, display_name) VALUES ('globex', 'globex')")
      f.users.upsertUser(Some("globex"), "carol", "pw", "user")
      val carol      = f.users.userIdOf(Some("globex"), "carol").get
      val (mine, _)  = mintRoot(pats, f.alice)
      val (other, _) = mintRoot(pats, carol)
      f.age(mine.id, 8)
      f.age(other.id, 8)
      pats.stoppedBy("acme", Some(7 * Day)) shouldBe List(mine.id)
      pats.stoppedBy("globex", Some(7 * Day)) shouldBe List(other.id)
    finally pats.close()
  }

  it should "cap a new value above the ceiling at the ceiling" in withFixture { f =>
    val pats = f.store(ceilingSec = 5 * Day)
    try
      val (old, _)   = mintRoot(pats, f.alice)
      val (young, _) = mintRoot(pats, f.alice)
      f.age(old.id, 4)
      f.age(young.id, 1)
      // 90 days is above the 5-day ceiling: the ceiling still applies, so the 4-day-old token
      // stays live (no change) while a 3-day value stops it.
      pats.stoppedBy("acme", Some(90 * Day)) shouldBe Nil
      pats.stoppedBy("acme", Some(3 * Day)) shouldBe List(old.id)
      f.age(old.id, 6)
      pats.list(f.alice).map(_.id) should contain(old.id)
      pats.stoppedBy("acme", Some(90 * Day)) shouldBe Nil
    finally pats.close()
  }

  "a maximum past MaxSec" should "be capped at MaxSec, so reads still answer" in withFixture { f =>
    val pats = f.store()
    try
      val (rec, raw) = mintRoot(pats, f.alice)
      f.tenantSec(Some(10000000000000L))
      pats.ownerMaximum(f.alice) shouldBe Some(PatMaximum(PatLifetime.MaxSec, PatLimit.Tenant))
      val back = pats.verify(raw).get
      back.id shouldBe rec.id
      back.expiresAt shouldBe Some(back.chainStart.plusSeconds(PatLifetime.MaxSec))
      pats.list(f.alice).map(_.id) shouldBe List(rec.id)
      pats.findById(f.alice, rec.id).map(_.id) shouldBe Some(rec.id)
      pats.recheck(rec.id) shouldBe a[PatRecheck.Live]
      pats.stoppedBy("acme", Some(10000000000000L)) shouldBe Nil
    finally pats.close()
  }
