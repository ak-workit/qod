package ai.starlake.quack.security

import ai.starlake.quack.{LockoutConfig, SignInThrottleConfig}
import ai.starlake.quack.edge.auth.{AuthFailure, AuthScope, DatabaseAuthenticator}
import ai.starlake.quack.edge.config.DatabaseAuthConfig
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, LockState, LockoutStore, UserStore}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.sql.DriverManager
import scala.util.Try

/** The sign-in throttle (GHSA-ppwr-mcpm-4vjv): every password check counts failures per account,
  * email or not, and from `maxFailures` on refuses the account for a time that doubles with each
  * further failure, up to `maxLockSec`. The count restarts after a correct password, a password
  * write, or `maxLockSec` with no failure once a lock has ended. The opt-in lockout (rows with an
  * email, locked until a reset) keeps its own rule.
  *
  * Time is moved by rewriting `locked_at` on the row, so no case waits for a lock to end.
  */
class SignInThrottleSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodthrottle")

  private val SystemQuery =
    "SELECT password_hash, kind, enabled, must_change_password FROM qodstate_user WHERE tenant IS NULL AND username = ? LIMIT 1"
  private val TenantQuery =
    "SELECT password_hash, kind, enabled, must_change_password FROM qodstate_user WHERE tenant = ? AND username = ? LIMIT 1"

  private val throttle    = SignInThrottleConfig(maxFailures = 3, maxLockSec = 900)
  private val lockoutOff  = LockoutConfig(enabled = false)
  private val WrongAnswer = Left(AuthFailure.InvalidCredentials("Invalid password"))

  private def authConfig(url: String) =
    DatabaseAuthConfig(
      enabled = true,
      jdbcUrl = url,
      username = TestPostgres.pgUser,
      password = TestPostgres.pgPass,
      systemQuery = SystemQuery,
      tenantQuery = TenantQuery
    )

  private def onRow(url: String, tenant: Option[String], username: String)(sql: String): Unit =
    val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      val where = tenant match
        case Some(_) => " WHERE tenant = ? AND username = ?"
        case None    => " WHERE tenant IS NULL AND username = ?"
      val ps = c.prepareStatement(sql + where)
      try
        tenant match
          case Some(t) =>
            ps.setString(1, t)
            ps.setString(2, username)
          case None => ps.setString(1, username)
        ps.executeUpdate() shouldBe 1
      finally ps.close()
    finally c.close()

  /** The row as it stands after `n` failures, the last one now. */
  private def failedNow(url: String, tenant: Option[String], username: String, n: Int): Unit =
    onRow(url, tenant, username)(
      s"UPDATE qodstate_user SET failed_attempts = $n, locked_at = NOW()"
    )

  /** As if `seconds` had passed since the last failure. */
  private def later(url: String, tenant: Option[String], username: String, seconds: Int): Unit =
    onRow(url, tenant, username)(
      s"UPDATE qodstate_user SET locked_at = locked_at - interval '$seconds seconds'"
    )

  private def counters(url: String, tenant: Option[String], username: String): (Int, Boolean) =
    val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
    try
      val where = tenant match
        case Some(_) => " WHERE tenant = ? AND username = ?"
        case None    => " WHERE tenant IS NULL AND username = ?"
      val ps = c.prepareStatement(
        "SELECT failed_attempts, locked_at IS NOT NULL FROM qodstate_user" + where
      )
      try
        tenant match
          case Some(t) =>
            ps.setString(1, t)
            ps.setString(2, username)
          case None => ps.setString(1, username)
        val rs = ps.executeQuery()
        try
          rs.next() shouldBe true
          (rs.getInt(1), rs.getBoolean(2))
        finally rs.close()
      finally ps.close()
    finally c.close()

  /** The seconds a throttled account has left, failing on any other state. */
  private def secondsLeft(state: LockState): Long = state match
    case LockState.Throttled(s) => s
    case other                  => fail(s"expected a throttled account, got $other")

  private def withFreshDb(throttleCfg: SignInThrottleConfig, lockout: LockoutConfig = lockoutOff)(
      test: (UserStore, DatabaseAuthenticator, String) => Unit
  ): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodthrottle_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val users = new UserStore(
        url,
        TestPostgres.pgUser,
        TestPostgres.pgPass,
        lockout = lockout,
        throttle = throttleCfg
      )
      val auth = new DatabaseAuthenticator(authConfig(url), "role", lockoutStore = Some(users))
      try test(users, auth, url)
      finally
        auth.close()
        users.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  "the sign-in throttle" should "count the failures of an account with no email and lock it at maxFailures" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(None, "admin", "pw", "admin") // the seeded superuser: no email

      auth.authenticate(AuthScope.System, "admin", "nope") shouldBe WrongAnswer
      auth.authenticate(AuthScope.System, "admin", "nope") shouldBe WrongAnswer
      counters(url, None, "admin") shouldBe (2, false)

      auth.authenticate(AuthScope.System, "admin", "nope") shouldBe WrongAnswer
      counters(url, None, "admin") shouldBe (3, true)
    }

  it should "refuse the right password while the account is locked, without counting the attempt" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      failedNow(url, Some("t1"), "etl", 12) // 2^(12 - 3) = 512 s

      auth.authenticate(AuthScope.Tenant("t1"), "etl", "pw") match
        case Left(AuthFailure.TooManyAttempts(s)) => s should (be >= 510L and be <= 512L)
        case other                                => fail(s"expected TooManyAttempts, got $other")
      counters(url, Some("t1"), "etl")._1 shouldBe 12
    }

  it should "double the lock with each failure, up to maxLockSec, with no overflow" in
    withFreshDb(throttle) { (users, _, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      val expected =
        List(3 -> 1L, 4 -> 2L, 5 -> 4L, 12 -> 512L, 13 -> 900L, 14 -> 900L, 5000 -> 900L)
      expected.foreach { case (n, lockSec) =>
        failedNow(url, Some("t1"), "etl", n)
        secondsLeft(users.lockState(Some("t1"), "etl")) should (be >= lockSec - 2 and be <= lockSec)
      }
    }

  it should "lock again, for twice as long, on a failure right after a lock ends" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      failedNow(url, Some("t1"), "etl", 5) // 4 s
      later(url, Some("t1"), "etl", 5)
      users.lockState(Some("t1"), "etl") shouldBe LockState.Open

      auth.authenticate(AuthScope.Tenant("t1"), "etl", "nope") shouldBe WrongAnswer
      counters(url, Some("t1"), "etl")._1 shouldBe 6
      secondsLeft(users.lockState(Some("t1"), "etl")) should (be >= 6L and be <= 8L)
    }

  it should "let the right password in once the lock ends, and clear the count" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      failedNow(url, Some("t1"), "etl", 5)
      later(url, Some("t1"), "etl", 5)

      auth.authenticate(AuthScope.Tenant("t1"), "etl", "pw").isRight shouldBe true
      counters(url, Some("t1"), "etl") shouldBe (0, false)
    }

  it should "restart the count once maxLockSec has passed with no failure after the lock ended" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      failedNow(url, Some("t1"), "etl", 10) // 128 s
      later(url, Some("t1"), "etl", 128 + 900 + 5)

      auth.authenticate(AuthScope.Tenant("t1"), "etl", "nope") shouldBe WrongAnswer
      counters(url, Some("t1"), "etl") shouldBe (1, false)
      users.lockState(Some("t1"), "etl") shouldBe LockState.Open
    }

  it should "keep counting when a failure comes before that quiet time has passed" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      failedNow(url, Some("t1"), "etl", 10) // 128 s
      later(url, Some("t1"), "etl", 128 + 30)

      auth.authenticate(AuthScope.Tenant("t1"), "etl", "nope") shouldBe WrongAnswer
      counters(url, Some("t1"), "etl")._1 shouldBe 11
      secondsLeft(users.lockState(Some("t1"), "etl")) should (be >= 254L and be <= 256L)
    }

  it should "check the lock again right before bcrypt, so parallel attempts cannot all get through" in
    withFreshDb(throttle) { (users, _, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      // Open at the first look (before the authenticator's connection), throttled at the second
      // (right before bcrypt): the state another attempt's failure leaves meanwhile.
      val looks  = scala.collection.mutable.Queue[LockState](LockState.Open, LockState.Throttled(7))
      val racing = new LockoutStore:
        def counts: Boolean                                    = true
        def lockState(t: Option[String], u: String): LockState = looks.dequeue()
        def recordFailure(t: Option[String], u: String): Unit  = fail("counted a refused attempt")
        def resetFailures(t: Option[String], u: String): Unit = fail("cleared on a refused attempt")
      val auth = new DatabaseAuthenticator(authConfig(url), "role", lockoutStore = Some(racing))
      try
        auth.authenticate(AuthScope.Tenant("t1"), "etl", "pw") shouldBe
          Left(AuthFailure.TooManyAttempts(7))
      finally auth.close()
      looks shouldBe empty
    }

  it should "answer that the password could not be checked when the lock cannot be read" in
    withFreshDb(throttle) { (users, _, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      val broken = new LockoutStore:
        def counts: Boolean                                    = true
        def lockState(t: Option[String], u: String): LockState =
          throw new java.sql.SQLException("connection refused")
        def recordFailure(t: Option[String], u: String): Unit = ()
        def resetFailures(t: Option[String], u: String): Unit = ()
      val auth = new DatabaseAuthenticator(authConfig(url), "role", lockoutStore = Some(broken))
      try
        auth.authenticate(AuthScope.Tenant("t1"), "etl", "pw") shouldBe
          Left(AuthFailure.Unavailable)
      finally auth.close()
    }

  it should "count nothing when maxFailures is 0" in
    withFreshDb(SignInThrottleConfig(maxFailures = 0, maxLockSec = 900)) { (users, auth, url) =>
      users.upsertUser(None, "admin", "pw", "admin")
      (1 to 10).foreach(_ =>
        auth.authenticate(AuthScope.System, "admin", "nope") shouldBe WrongAnswer
      )
      counters(url, None, "admin") shouldBe (0, false)
      auth.authenticate(AuthScope.System, "admin", "pw").isRight shouldBe true
    }

  it should "write nothing on a correct password when nothing was counted" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      // xmin moves on every UPDATE of the row, so an unchanged one means nothing was written.
      def rowVersion(): String =
        val c = DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
        try
          val rs = c
            .createStatement()
            .executeQuery("SELECT xmin::text FROM qodstate_user WHERE username = 'etl'")
          rs.next() shouldBe true
          rs.getString(1)
        finally c.close()
      val before = rowVersion()
      auth.authenticate(AuthScope.Tenant("t1"), "etl", "pw").isRight shouldBe true
      rowVersion() shouldBe before
    }

  // ------------------------------------------------------------------
  // with the opt-in lockout
  // ------------------------------------------------------------------

  it should "leave an emailed account under the opt-in lockout locked until a reset, never restarting its count" in
    withFreshDb(SignInThrottleConfig(maxFailures = 2, maxLockSec = 900), LockoutConfig(true, 4)) {
      (users, auth, url) =>
        users.upsertUser(Some("t1"), "alice", "pw", "user", email = Some(Some("alice@x.io")))
        failedNow(url, Some("t1"), "alice", 3) // throttled for 2 s, one short of the lockout
        users.lockState(Some("t1"), "alice") shouldBe a[LockState.Throttled]
        later(url, Some("t1"), "alice", 2 + 900 + 5) // past the quiet time

        auth.authenticate(AuthScope.Tenant("t1"), "alice", "nope") shouldBe WrongAnswer
        counters(url, Some("t1"), "alice")._1 shouldBe 4
        users.lockState(Some("t1"), "alice") shouldBe LockState.Locked
        auth.authenticate(AuthScope.Tenant("t1"), "alice", "pw") shouldBe
          Left(AuthFailure.AccountLocked)
    }

  it should "throttle an account with no email the same way while the opt-in lockout is on" in
    withFreshDb(throttle, LockoutConfig(true, 4)) { (users, auth, url) =>
      users.upsertUser(None, "admin", "pw", "admin")
      failedNow(url, None, "admin", 12)
      users.lockState(None, "admin") shouldBe a[LockState.Throttled]
      later(url, None, "admin", 512 + 900 + 5)
      auth.authenticate(AuthScope.System, "admin", "nope") shouldBe WrongAnswer
      counters(url, None, "admin") shouldBe (1, false)
    }

  // ------------------------------------------------------------------
  // changePassword, the pre-session password change
  // ------------------------------------------------------------------

  "changePassword" should "count a wrong current password on an account with no email" in
    withFreshDb(throttle) { (users, _, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      users.changePassword(Some("t1"), "etl", "wrong", "new1") shouldBe
        Left(UserStore.ChangePasswordError.InvalidCredentials)
      counters(url, Some("t1"), "etl") shouldBe (1, false)
    }

  it should "refuse a throttled account up front, even with the right current password" in
    withFreshDb(throttle) { (users, _, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      failedNow(url, Some("t1"), "etl", 12)
      users.changePassword(Some("t1"), "etl", "pw", "new1") match
        case Left(UserStore.ChangePasswordError.Throttled(s)) =>
          s should (be >= 510L and be <= 512L)
        case other => fail(s"expected Throttled, got $other")
      counters(url, Some("t1"), "etl")._1 shouldBe 12
    }

  it should "clear the count when the password changes" in
    withFreshDb(throttle) { (users, auth, url) =>
      users.upsertUser(Some("t1"), "etl", "pw", "user")
      auth.authenticate(AuthScope.Tenant("t1"), "etl", "nope") shouldBe WrongAnswer
      users.changePassword(Some("t1"), "etl", "pw", "new1") shouldBe Right(())
      counters(url, Some("t1"), "etl") shouldBe (0, false)
    }
