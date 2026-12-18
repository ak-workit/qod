package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.mail.MailSender
import ai.starlake.quack.ondemand.maintenance.CronExpr
import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import ai.starlake.quack.ondemand.state.{
  PatRecord,
  PatWarnCandidate,
  PatWarningSource,
  ScheduledRuns
}
import cats.effect.unsafe.implicits.global
import ch.qos.logback.classic.Level
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.collection.mutable

/** The expiry email: which tokens a run names, the text, the claims and the run slot. */
class PatExpiryMailerSpec extends AnyFlatSpec with Matchers:

  private val Dy    = 86400L
  private val Hr    = 3600L
  private val Daily = CronExpr.parse("0 8 * * *").toOption.get
  private val R     = Instant.parse("2026-12-20T08:00:00Z")
  private val N     = Instant.parse("2026-12-21T08:00:00Z")

  /** An owner holding no other token: nothing replaces a candidate. */
  private val NoOthers: String => List[PatRecord] = _ => Nil

  /** A token ending `leftSec` after R, made `lifeSec` before its end, used an hour before R. */
  private def cand(
      id: String,
      user: String,
      email: Option[String],
      leftSec: Long,
      lifeSec: Long = 7 * Dy,
      stored: Option[Long] = None,
      limitedBy: PatLimit = PatLimit.Tenant,
      warnedFor: Option[Instant] = None
  ): PatWarnCandidate =
    val exp = R.plusSeconds(leftSec)
    PatWarnCandidate(
      PatRecord(
        id = id,
        userId = user,
        name = s"name-$id",
        createdAt = exp.minusSeconds(lifeSec),
        expiresAt = Some(exp),
        lastUsedAt = Some(R.minusSeconds(Hr)),
        revokedAt = None,
        limitedBy = Some(limitedBy),
        storedExpiresAt = Some(stored.fold(exp)(s => exp.minusSeconds(lifeSec).plusSeconds(s)))
      ),
      username = user,
      tenant = Some("acme"),
      email = email,
      warnedFor = warnedFor
    )

  "plan" should "name a token due before the next run and not one due after" in {
    val notices = PatExpiryMailer.plan(
      List(
        cand("soon", "u1", Some("a@x.io"), leftSec = 60 * Hr),
        cand("later", "u1", Some("a@x.io"), leftSec = 70 * Hr)
      ),
      NoOthers,
      R,
      N
    )
    notices.flatMap(_.items.map(_.id)) shouldBe List("soon")
  }

  it should "group by user, skip a user with no address, and report a stop" in {
    val notices = PatExpiryMailer.plan(
      List(
        cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr),
        cand("a2", "u1", Some("a@x.io"), leftSec = -2 * Hr, stored = Some(90 * Dy)),
        cand("b1", "u2", None, leftSec = 30 * Hr)
      ),
      NoOthers,
      R,
      N
    )
    notices.map(_.userId) shouldBe List("u1")
    notices.head.items.map(i => (i.id, i.stopped)) shouldBe List(("a2", true), ("a1", false))
  }

  it should "not report a natural end at the maximum as a stop" in {
    PatExpiryMailer.plan(
      List(cand("n", "u1", Some("a@x.io"), leftSec = -2 * Hr)),
      NoOthers,
      R,
      N
    ) shouldBe Nil
  }

  it should "leave out a token made from a token and one already replaced" in {
    val c     = cand("c1", "u1", Some("a@x.io"), leftSec = 30 * Hr)
    val child = c.copy(record = c.record.copy(parentId = Some("root")))
    val old   = cand("old", "u1", Some("a@x.io"), leftSec = 30 * Hr)
    // Same owner and name, created an hour before the run, ends in 90 days.
    val replacement =
      PatRecord(
        "new",
        "u1",
        old.record.name,
        R.minusSeconds(Hr),
        Some(R.plusSeconds(90 * Dy)),
        None,
        None
      )
    val owners: String => List[PatRecord] =
      u => if u == "u1" then List(child.record, old.record, replacement) else Nil
    PatExpiryMailer.plan(List(child, old), owners, R, N) shouldBe Nil
  }

  "compose" should "name each token, never a secret, and link the page only with a base URL" in {
    val notice = PatExpiryMailer
      .plan(
        List(cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)),
        NoOthers,
        R,
        N
      )
      .head
    val (subject, body) = PatExpiryMailer.compose(notice, "")
    subject shouldBe "QoD: 1 access token expires soon"
    body should include("name-a1 (a1)")
    body should include(R.plusSeconds(30 * Hr).toString)
    body should include("the tenant's maximum")
    body should include("qod auth pat replace")
    body should not include "/ui/settings/profile/tokens"
    body should not include "qod_pat_"
    PatExpiryMailer.compose(notice, "https://qod.example.com/")._2 should include(
      "https://qod.example.com/ui/settings/profile/tokens"
    )
  }

  it should "word the subject for several, stopped and mixed tokens" in {
    def subj(items: List[PatMailItem]) =
      PatExpiryMailer.compose(PatMailNotice("u", "u", "a@x.io", items), "")._1
    def item(stopped: Boolean) = PatMailItem("i", "n", R, None, None, stopped, None)
    subj(List(item(false), item(false))) shouldBe "QoD: 2 access tokens expire soon"
    subj(List(item(true))) shouldBe "QoD: 1 access token has stopped"
    subj(List(item(true), item(true))) shouldBe "QoD: 2 access tokens have stopped"
    subj(List(item(true), item(false))) shouldBe "QoD: 2 access tokens expire soon or have stopped"
  }

  // ---- the run, over fakes ----

  /** The token store's behaviour: a candidate comes with its current mark, and a candidate already
    * warned for its expiry is not answered.
    */
  private final class FakeTokens(var candidates: List[PatWarnCandidate]) extends PatWarningSource:
    val marks                   = mutable.Map.empty[String, Option[Instant]]
    var others: List[PatRecord] = Nil

    /** Reading the candidates fails. */
    var readFails: Boolean = false

    /** The tokens whose claim, or whose release, fails: a store error quoting the address. */
    var claimFails: Set[String]                                                     = Set.empty
    var releaseFails: Set[String]                                                   = Set.empty
    def warningCandidates(runAt: Instant, nextRun: Instant): List[PatWarnCandidate] =
      if readFails then throw new RuntimeException("candidates unreadable")
      candidates
        .filter(c => !marks.get(c.record.id).flatten.exists(c.record.expiresAt.contains))
        .map(c => c.copy(warnedFor = marks.get(c.record.id).flatten))
    def tokensOf(userId: String): List[PatRecord] =
      (candidates.map(_.record) ++ others).filter(_.userId == userId)
    def claimWarning(id: String, previous: Option[Instant], warnedFor: Instant): Boolean =
      if claimFails(id) then throw new RuntimeException(s"claim of $id for A@X.io failed")
      if marks.getOrElse(id, None) == previous then
        marks(id) = Some(warnedFor); true
      else false
    def releaseWarning(id: String, warnedFor: Instant, previous: Option[Instant]): Unit =
      if releaseFails(id) then throw new RuntimeException(s"release of $id failed")
      if marks.getOrElse(id, None).contains(warnedFor) then marks(id) = previous

  private final class FakeMail(var fail: Boolean = false) extends MailSender:
    val sent = mutable.ListBuffer.empty[(String, String)]
    def send(to: String, subject: String, body: String): Either[String, Unit] =
      if fail then Left("smtp down") else { sent += (to -> subject); Right(()) }

  private final class FakeRuns extends ScheduledRuns:
    var row: Option[Instant] = None

    /** Another replica moves the slot first: every claim is lost. */
    var lose: Boolean = false

    /** Reading the row, or claiming the slot, fails. */
    var readFails: Boolean                     = false
    var claimFails: Boolean                    = false
    def lastRun(name: String): Option[Instant] =
      if readFails then throw new RuntimeException("run row unreadable")
      row
    def start(name: String, at: Instant): Unit = if row.isEmpty then row = Some(at)
    def claim(name: String, from: Instant, to: Instant): Boolean =
      if claimFails then throw new RuntimeException("claim failed")
      if lose then false
      else if row.contains(from) then { row = Some(to); true }
      else false

  private def mailer(
      tokens: FakeTokens,
      mail: FakeMail,
      runs: FakeRuns,
      clock: () => Instant,
      leader: Boolean = true
  ) =
    new PatExpiryMailer(Daily, "0 8 * * *", runs, tokens, mail, "", () => leader, clock)

  "a run" should "send one email per user and nothing on a second run" in {
    val tokens = new FakeTokens(
      List(
        cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr),
        cand("a2", "u1", Some("a@x.io"), leftSec = 50 * Hr),
        cand("b1", "u2", Some("b@x.io"), leftSec = 30 * Hr)
      )
    )
    val mail = new FakeMail()
    val m    = mailer(tokens, mail, new FakeRuns, () => R)
    m.run(R).unsafeRunSync() shouldBe PatMailRun(notices = 2, sent = 2, failed = 0)
    mail.sent.map(_._1).sorted shouldBe List("a@x.io", "b@x.io")
    m.run(R).unsafeRunSync().sent shouldBe 0
  }

  it should "put the claims back when a send fails, so the next run sends" in {
    val tokens = new FakeTokens(List(cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)))
    val mail   = new FakeMail(fail = true)
    val m      = mailer(tokens, mail, new FakeRuns, () => R)
    m.run(R).unsafeRunSync().failed shouldBe 1
    tokens.marks.get("a1").flatten shouldBe None
    mail.fail = false
    m.run(R).unsafeRunSync().sent shouldBe 1
  }

  it should "name nothing once the token is replaced" in {
    val old    = cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)
    val tokens = new FakeTokens(List(old))
    tokens.others = List(
      PatRecord(
        "a2",
        "u1",
        old.record.name,
        R.minusSeconds(Hr),
        Some(R.plusSeconds(90 * Dy)),
        None,
        None
      )
    )
    val mail = new FakeMail()
    mailer(tokens, mail, new FakeRuns, () => R).run(R).unsafeRunSync() shouldBe PatMailRun(0, 0, 0)
    mail.sent shouldBe empty
  }

  it should "warn again when the expiry moves" in {
    val first  = cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)
    val tokens = new FakeTokens(List(first))
    val mail   = new FakeMail()
    val m      = mailer(tokens, mail, new FakeRuns, () => R)
    m.run(R).unsafeRunSync().sent shouldBe 1
    tokens.candidates = List(cand("a1", "u1", Some("a@x.io"), leftSec = 20 * Hr))
    m.run(R).unsafeRunSync().sent shouldBe 1
  }

  "tick" should "create the run row at the first boot and run at the next scheduled time" in {
    val runs   = new FakeRuns
    val tokens = new FakeTokens(List(cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)))
    val mail   = new FakeMail()
    var clock  = Instant.parse("2026-12-20T07:30:00Z")
    val m      = mailer(tokens, mail, runs, () => clock)
    m.tick().unsafeRunSync()
    runs.row shouldBe Some(clock)
    mail.sent shouldBe empty
    clock = Instant.parse("2026-12-20T07:59:00Z"); m.tick().unsafeRunSync()
    mail.sent shouldBe empty
    clock = Instant.parse("2026-12-20T08:00:10Z"); m.tick().unsafeRunSync()
    mail.sent.size shouldBe 1
  }

  it should "give one catch-up run after missed ones, and do nothing off the leader" in {
    val runs = new FakeRuns
    runs.row = Some(Instant.parse("2026-12-10T08:00:00Z"))
    val tokens = new FakeTokens(List(cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)))
    val mail   = new FakeMail()
    mailer(tokens, mail, runs, () => R, leader = false).tick().unsafeRunSync()
    mail.sent shouldBe empty
    val m = mailer(tokens, mail, runs, () => R)
    m.tick().unsafeRunSync(); m.tick().unsafeRunSync()
    mail.sent.size shouldBe 1
    runs.row shouldBe Some(R)
  }

  it should "let one of two coordinators claim a slot" in {
    val runs = new FakeRuns
    runs.row = Some(Instant.parse("2026-12-19T08:00:00Z"))
    val tokens = new FakeTokens(List(cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)))
    val mail   = new FakeMail()
    val a      = mailer(tokens, mail, runs, () => R)
    val b      = mailer(tokens, mail, runs, () => R)
    a.tick().unsafeRunSync(); b.tick().unsafeRunSync()
    mail.sent.size shouldBe 1
  }

  it should "send nothing and mark nothing when another replica claims the slot first" in {
    val runs = new FakeRuns
    runs.row = Some(Instant.parse("2026-12-19T08:00:00Z"))
    runs.lose = true
    val tokens = new FakeTokens(List(cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)))
    val mail   = new FakeMail()
    mailer(tokens, mail, runs, () => R).tick().unsafeRunSync()
    mail.sent shouldBe empty
    tokens.marks shouldBe empty
    runs.row shouldBe Some(Instant.parse("2026-12-19T08:00:00Z"))
  }

  private val MailerLog = classOf[PatExpiryMailer].getName

  "a notice" should "put back what it claimed when a claim fails, and the run goes on" in {
    val earlier = R.minusSeconds(10 * Dy)
    val tokens  = new FakeTokens(
      List(
        cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr),
        cand("a2", "u1", Some("a@x.io"), leftSec = 50 * Hr),
        cand("b1", "u2", Some("b@x.io"), leftSec = 30 * Hr)
      )
    )
    tokens.marks("a1") = Some(earlier)
    tokens.claimFails = Set("a2")
    val mail        = new FakeMail()
    val m           = mailer(tokens, mail, new FakeRuns, () => R)
    val (r, events) = LogCapture.logged(MailerLog)(m.run(R).unsafeRunSync())
    r shouldBe PatMailRun(notices = 2, sent = 1, failed = 1)
    tokens.marks("a1") shouldBe Some(earlier)
    tokens.marks.get("a2").flatten shouldBe None
    mail.sent.map(_._1) shouldBe List("b@x.io")
    val errors = events.filter(_.getLevel == Level.ERROR).map(_.getFormattedMessage)
    errors.size shouldBe 1
    errors.head should include("u1")
    errors.head should include("claim of a2")
    errors.head.toLowerCase should not include "a@x.io"
  }

  it should "put back every other claim when one release fails after a failed send" in {
    val tokens = new FakeTokens(
      List(
        cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr),
        cand("a2", "u1", Some("a@x.io"), leftSec = 50 * Hr)
      )
    )
    tokens.releaseFails = Set("a1")
    val mail        = new FakeMail(fail = true)
    val (r, events) = LogCapture.logged(MailerLog)(
      mailer(tokens, mail, new FakeRuns, () => R).run(R).unsafeRunSync()
    )
    r shouldBe PatMailRun(notices = 1, sent = 0, failed = 1)
    tokens.marks("a1") shouldBe Some(R.plusSeconds(30 * Hr))
    tokens.marks("a2") shouldBe None
    val errors = events.filter(_.getLevel == Level.ERROR).map(_.getFormattedMessage)
    errors.size shouldBe 1
    errors.head should include("1 of its tokens")
  }

  "a check" should "log a failure after the slot claim at ERROR, naming the slot" in {
    val runs = new FakeRuns
    runs.row = Some(Instant.parse("2026-12-19T08:00:00Z"))
    val tokens = new FakeTokens(Nil)
    tokens.readFails = true
    val m           = mailer(tokens, new FakeMail(), runs, () => R)
    val (_, events) = LogCapture.logged(MailerLog)(m.check().unsafeRunSync())
    runs.row shouldBe Some(R)
    events.map(_.getLevel) shouldBe List(Level.ERROR)
    events.head.getFormattedMessage should include(R.toString)
  }

  it should "log a failure before the slot claim at WARN, and leave the slot for the next check" in {
    val runs = new FakeRuns
    runs.row = Some(Instant.parse("2026-12-19T08:00:00Z"))
    val tokens = new FakeTokens(List(cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr)))
    val mail   = new FakeMail()
    val m      = mailer(tokens, mail, runs, () => R)
    runs.readFails = true
    val (_, read) = LogCapture.logged(MailerLog)(m.check().unsafeRunSync())
    runs.readFails = false
    runs.claimFails = true
    val (_, claim) = LogCapture.logged(MailerLog)(m.check().unsafeRunSync())
    (read ++ claim).map(_.getLevel) shouldBe List(Level.WARN, Level.WARN)
    runs.row shouldBe Some(Instant.parse("2026-12-19T08:00:00Z"))
    mail.sent shouldBe empty
    runs.claimFails = false
    m.check().unsafeRunSync()
    mail.sent.size shouldBe 1
  }

  /** A relay whose first send blocks until the test lets it go. */
  private final class GatedMail extends MailSender:
    val entered = new CountDownLatch(1)
    val release = new CountDownLatch(1)
    val sent    = mutable.ListBuffer.empty[String]
    def send(to: String, subject: String, body: String): Either[String, Unit] =
      if entered.getCount > 0 then
        entered.countDown()
        release.await(30, TimeUnit.SECONDS)
      sent.synchronized(sent += to)
      Right(())

  "a run" should "stop between users when cancelled during a send" in {
    val tokens = new FakeTokens(
      List(
        cand("a1", "u1", Some("a@x.io"), leftSec = 30 * Hr),
        cand("b1", "u2", Some("b@x.io"), leftSec = 30 * Hr)
      )
    )
    val mail = new GatedMail
    val m    =
      new PatExpiryMailer(Daily, "0 8 * * *", new FakeRuns, tokens, mail, "", () => true, () => R)
    val running = m.run(R).start.unsafeRunSync()
    mail.entered.await(30, TimeUnit.SECONDS) shouldBe true
    // The cancel is registered once its fiber waits for the run to end: cats-effect sets the
    // run's cancel flag, then suspends the canceller on the run's join. Releasing the send only
    // then orders the flag before the run's next step, so the test does not depend on timing.
    // The fiber's state is read from its `toString` (cats-effect 3.7): should that text change,
    // the wait ends at its deadline and the test fails, never passing by chance.
    val canceller = running.cancel.start.unsafeRunSync()
    val deadline  = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
    while !canceller.toString.contains(" SUSPENDED") && System.nanoTime() < deadline do
      Thread.sleep(5)
    canceller.toString should include(" SUSPENDED")
    mail.release.countDown()
    canceller.join.timeout(scala.concurrent.duration.Duration(30, "s")).unsafeRunSync()
    running.join.unsafeRunSync().isCanceled shouldBe true
    mail.sent.toList shouldBe List("a@x.io")
    tokens.marks.get("b1") shouldBe None
  }
