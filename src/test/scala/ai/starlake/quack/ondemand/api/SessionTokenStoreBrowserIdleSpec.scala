package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.auth.SessionScope
import com.nimbusds.jwt.SignedJWT
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import java.util.concurrent.atomic.AtomicReference
import scala.collection.mutable.ListBuffer
import scala.concurrent.duration.{DurationInt, FiniteDuration}

/** The browser's form of a session: a token that ends after `browserIdle` without a renewal, never
  * outlives the session's absolute lifetime, shares the session's jti, and maps back to the one
  * canonical token the login answered with (the form handed to Starlake, whose back-channel logout
  * names a session by the token's hash).
  */
class SessionTokenStoreBrowserIdleSpec extends AnyFlatSpec, Matchers:

  private val profile = AuthenticatedProfile(
    username = "alice",
    role = "admin",
    groups = Set.empty,
    claims = Map.empty,
    authMethod = "db",
    tenant = Some("acme")
  )
  private val scope = SessionScope(superuser = false, manageableTenants = Set("acme"))

  /** 44-char base64 = 32 raw bytes -> HS256 min key length. */
  private val TestSecret = "spec-secret-padding-padding-padding-padding="

  private val T0 = Instant.parse("2026-12-13T10:00:00Z")

  private def fixture(
      maxLifetime: FiniteDuration = 60.minutes,
      browserIdle: Option[FiniteDuration] = Some(30.minutes)
  ) =
    val now     = new AtomicReference[Instant](T0)
    val revoked = ListBuffer.empty[(String, Instant)]
    val s       = new SessionTokenStore(
      secret = TestSecret,
      maxLifetime = maxLifetime,
      clock = () => now.get(),
      onRevoke = (jti, exp) => revoked += ((jti, exp)),
      browserIdle = browserIdle
    )
    (s, now, revoked)

  private def advance(now: AtomicReference[Instant], minutes: Int): Unit =
    now.set(now.get().plusSeconds(minutes * 60L))

  private def jtiOf(token: String): String = SignedJWT.parse(token).getJWTClaimsSet.getJWTID

  "browserToken" should "end after the idle period while the login token stays valid" in {
    val (s, now, _) = fixture()
    val login       = s.mintWithScope(profile, scope)
    val browser     = s.browserToken(login).get

    advance(now, 29)
    s.get(browser) shouldBe defined
    advance(now, 2)
    s.lookupResult(browser) shouldBe SessionTokenStore.LookupResult.Expired
    s.get(login) shouldBe defined
  }

  it should "keep the session alive when renewed within the idle period" in {
    val (s, now, _) = fixture()
    val first       = s.browserToken(s.mintWithScope(profile, scope)).get

    advance(now, 20)
    val second = s.browserToken(first).get
    advance(now, 20)
    s.get(first) shouldBe None
    s.get(second) shouldBe defined
  }

  it should "never outlive the session's absolute lifetime" in {
    val (s, now, _) = fixture(maxLifetime = 60.minutes)
    val login       = s.mintWithScope(profile, scope)

    advance(now, 50)
    val renewed = s.browserToken(login).get
    s.expiresAt(renewed) shouldBe Some(T0.plusSeconds(60 * 60L))
    advance(now, 11)
    s.get(renewed) shouldBe None
  }

  it should "answer the absolute deadline when the idle timeout is off" in {
    val (s, now, _) = fixture(browserIdle = None)
    val login       = s.mintWithScope(profile, scope)
    advance(now, 5)
    s.expiresAt(s.browserToken(login).get) shouldBe Some(T0.plusSeconds(60 * 60L))
  }

  it should "keep the session's jti and its login time" in {
    val (s, now, _) = fixture()
    val login       = s.mintWithScope(profile, scope)
    advance(now, 10)
    val renewed = s.browserToken(login).get

    jtiOf(renewed) shouldBe jtiOf(login)
    s.get(renewed).get.createdAt shouldBe T0
    s.get(renewed).get.profile shouldBe s.get(login).get.profile
    s.get(renewed).get.scope shouldBe s.get(login).get.scope
  }

  it should "refuse a token that is expired, revoked or not a session" in {
    val (s, now, _) = fixture()
    val login       = s.mintWithScope(profile, scope)
    val browser     = s.browserToken(login).get

    s.browserToken("not-a-jwt") shouldBe None
    s.browserToken("") shouldBe None

    advance(now, 31)
    s.browserToken(browser) shouldBe None

    val other = s.mintWithScope(profile, scope)
    s.revoke(other)
    s.browserToken(other) shouldBe None
  }

  "revoke" should "end every form of the session until its absolute deadline" in {
    val (s, now, revoked) = fixture()
    val login             = s.mintWithScope(profile, scope)
    val browser           = s.browserToken(login).get

    advance(now, 5)
    s.revoke(browser)
    revoked.toList shouldBe List((jtiOf(login), T0.plusSeconds(60 * 60L)))

    // Past the browser token's own deadline, the denylist still holds the jti: the login token
    // and any other form of the session stay refused.
    advance(now, 40)
    s.lookupResult(login) shouldBe SessionTokenStore.LookupResult.Revoked
  }

  "canonical" should "map every form of a session back to the login token" in {
    val (s, now, _) = fixture()
    val login       = s.mintWithScope(profile, scope)
    advance(now, 7)
    val browser = s.browserToken(login).get
    advance(now, 7)
    val renewed = s.browserToken(browser).get

    s.canonical(login) shouldBe login
    s.canonical(browser) shouldBe login
    s.canonical(renewed) shouldBe login
  }

  it should "map a revoked or expired session too, as logout names it after revoking" in {
    val (s, now, _) = fixture()
    val login       = s.mintWithScope(profile, scope)
    val browser     = s.browserToken(login).get
    s.revoke(browser)
    s.canonical(browser) shouldBe login
    advance(now, 120)
    s.canonical(browser) shouldBe login
  }

  it should "leave a token it cannot read as it is" in {
    val (s, _, _) = fixture()
    s.canonical("not-a-jwt") shouldBe "not-a-jwt"
    val foreign = new SessionTokenStore(
      secret = "another-secret-padding-padding-padding-pad="
    ).mintWithScope(profile, scope)
    s.canonical(foreign) shouldBe foreign
  }

  "expiresAt" should "read a token's deadline, None for one it cannot read" in {
    val (s, _, _) = fixture()
    val login     = s.mintWithScope(profile, scope)
    s.expiresAt(login) shouldBe Some(T0.plusSeconds(60 * 60L))
    s.expiresAt(s.browserToken(login).get) shouldBe Some(T0.plusSeconds(30 * 60L))
    s.expiresAt("not-a-jwt") shouldBe None
  }

  "secondsLeft" should "count down to the deadline and stop at zero" in {
    val (s, now, _) = fixture()
    val browser     = s.browserToken(s.mintWithScope(profile, scope)).get
    s.secondsLeft(browser) shouldBe Some(30 * 60L)
    advance(now, 10)
    s.secondsLeft(browser) shouldBe Some(20 * 60L)
    advance(now, 25)
    s.secondsLeft(browser) shouldBe Some(0L)
  }
