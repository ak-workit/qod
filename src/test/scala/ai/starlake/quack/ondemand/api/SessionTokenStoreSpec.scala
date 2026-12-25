package ai.starlake.quack.ondemand.api

import ai.starlake.quack.ondemand.auth.TestAccounts.*
import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.auth.SessionScope
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import scala.concurrent.duration.DurationInt

/** Pins the HA revocation-persistence hooks added to [[SessionTokenStore]]:
  *   - `onRevoke` fires on locally-initiated revocations
  *   - `addRevoked` / `seedRevoked` denylist peer-notified jtis WITHOUT firing `onRevoke`
  */
class SessionTokenStoreSpec extends AnyFlatSpec, Matchers:

  private val profile = AuthenticatedProfile(
    username = "alice",
    role = "admin",
    groups = Set.empty,
    claims = Map.empty,
    authMethod = "db",
    tenant = None
  )
  private val scope = SessionScope(superuser = false, manageableTenants = Set("t-a"))

  /** 32 ASCII bytes -- satisfies HS256 minimum key length. */
  private val TestSecret = "0123456789abcdef0123456789abcdef"

  "SessionTokenStore HA hooks" should "fire onRevoke with the jti and exp on revoke" in {
    var captured = Option.empty[(String, Instant)]
    val store    = new SessionTokenStore(
      secret = TestSecret,
      onRevoke = (jti, exp) => captured = Some((jti, exp))
    )
    val token = store.mintFor(profile, scope)
    store.revoke(token)
    captured.isDefined shouldBe true
    store.get(token) shouldBe None
  }

  it should "deny tokens added via addRevoked and seedRevoked without firing onRevoke" in {
    var fired = 0
    val store = new SessionTokenStore(
      secret = TestSecret,
      onRevoke = (_, _) => fired += 1
    )
    val t1                      = store.mintFor(profile, scope)
    val t2                      = store.mintFor(profile, scope)
    val jtiOf: String => String =
      tok => com.nimbusds.jwt.SignedJWT.parse(tok).getJWTClaimsSet.getJWTID
    val far = Instant.now().plusSeconds(3600)
    store.addRevoked(jtiOf(t1), far)
    store.seedRevoked(List(jtiOf(t2) -> far))
    store.get(t1) shouldBe None
    store.get(t2) shouldBe None
    fired shouldBe 0
  }

  "a revocation payload" should "go to the fallback when it is not two fields" in {
    val store      = new SessionTokenStore(secret = TestSecret)
    var unreadable = 0
    List("", "jti", "jti|1|2").foreach(store.onRevocationBroadcast(_, () => unreadable += 1))
    unreadable shouldBe 3
  }

  it should "throw on an expiry that is not a number, without the fallback" in {
    val store = new SessionTokenStore(secret = TestSecret)
    var fired = false
    intercept[NumberFormatException](
      store.onRevocationBroadcast("jti|soon", () => fired = true)
    )
    fired shouldBe false
  }

  // revoke() keeps the store transparent: the local denylist is updated BEFORE
  // onRevoke fires, so even a throwing onRevoke (a Postgres blip in the Main
  // wiring) leaves the token denied. The best-effort try/catch that swallows the
  // throw lives in Main's onRevoke lambda, not here, so revoke() must still
  // propagate the failure at this layer.
  it should "deny the token even when onRevoke throws (denylist updated before the hook)" in {
    val store = new SessionTokenStore(
      secret = TestSecret,
      onRevoke = (_, _) => throw new RuntimeException("simulated postgres blip")
    )
    val token = store.mintFor(profile, scope)
    intercept[RuntimeException](store.revoke(token))
    // Local denylist is authoritative regardless of the hook outcome.
    store.get(token) shouldBe None
  }

  // A session carries the account kind under `kind`, never `role`: with JWT_SECRET_KEY equal to the
  // session secret (the Starflow pairing) the FlightSQL edge's bearer provider verifies a session,
  // and it reads `role` as a role the token claims.

  private def userProfile = profile.copy(username = "bob", role = "user", tenant = Some("t-a"))

  "a session" should "carry the account kind under kind and no role claim" in {
    val store  = new SessionTokenStore(secret = TestSecret)
    val claims =
      com.nimbusds.jwt.SignedJWT.parse(store.mintFor(userProfile, scope)).getJWTClaimsSet
    claims.getStringClaim("kind") shouldBe "user"
    claims.getClaim("role") shouldBe null
  }

  it should "read its kind back: a user session is a user, an admin session an admin" in {
    val store = new SessionTokenStore(secret = TestSecret)
    val user  = store.mintFor(userProfile, scope)
    val admin = store.mintFor(profile, scope)
    store.get(user).map(_.profile.role) shouldBe Some("user")
    store.get(user).flatMap(_.profile.tenant) shouldBe Some("t-a")
    store.isAdmin(user) shouldBe false
    store.get(admin).map(_.profile.role) shouldBe Some("admin")
    store.isAdmin(admin) shouldBe true
    store.get(admin).map(_.scope) shouldBe Some(scope)
  }

  it should "refuse a token with no kind claim, even one whose role says admin" in {
    import com.nimbusds.jose.crypto.MACSigner
    import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
    import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
    val store = new SessionTokenStore(secret = TestSecret)
    def signed(extra: JWTClaimsSet.Builder => JWTClaimsSet.Builder): String =
      val now = java.util.Date.from(Instant.now())
      val b   = new JWTClaimsSet.Builder()
        .subject("alice")
        .issueTime(now)
        .expirationTime(java.util.Date.from(Instant.now().plusSeconds(600)))
        .jwtID(java.util.UUID.randomUUID().toString)
        .claim("authMethod", "db")
        .claim("superuser", false)
        .claim("manageableTenants", java.util.List.of("t-a"))
      val jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), extra(b).build())
      jwt.sign(new MACSigner(TestSecret))
      jwt.serialize()
    val noClaim  = signed(identity)
    val roleOnly = signed(_.claim("role", "admin"))
    val blank    = signed(_.claim("kind", ""))
    for t <- List(noClaim, roleOnly, blank) do
      store.lookupResult(t) shouldBe SessionTokenStore.LookupResult.Invalid
      store.get(t) shouldBe None
      store.isAdmin(t) shouldBe false
      store.scopeOf(t) shouldBe None
  }

  // The account a session was opened for travels in its token (GHSA-4wr4-7rgg-v3fj).

  "a session's account and standing" should "come back from every form of its token" in {
    val store   = new SessionTokenStore(secret = TestSecret, browserIdle = Some(30.minutes))
    val binding = SessionTokenStore.SessionBinding("alice@acme.example", "0123456789abcdef")
    val token   = store.mintWithScope(profile, scope, binding)
    store.get(token).flatMap(_.binding) shouldBe Some(binding)
    val browser = store.browserToken(token).get
    store.get(browser).flatMap(_.binding) shouldBe Some(binding)
    // Starlake's back-channel logout names a session by the hash of this very text.
    store.canonical(browser) shouldBe token
  }

  it should "be absent from a token minted before they existed, or holding only one of them" in {
    val store   = new SessionTokenStore(secret = TestSecret)
    val token   = store.mintFor(profile, scope)
    val claims  = com.nimbusds.jwt.SignedJWT.parse(token).getJWTClaimsSet
    val dropped = Seq(
      List(SessionTokenStore.AccountClaim, SessionTokenStore.StandingClaim),
      List(SessionTokenStore.AccountClaim),
      List(SessionTokenStore.StandingClaim)
    )
    dropped.foreach { names =>
      val without = new com.nimbusds.jwt.JWTClaimsSet.Builder(claims)
      names.foreach(without.claim(_, null))
      val jwt = new com.nimbusds.jwt.SignedJWT(
        new com.nimbusds.jose.JWSHeader(com.nimbusds.jose.JWSAlgorithm.HS256),
        without.build()
      )
      jwt.sign(new com.nimbusds.jose.crypto.MACSigner(TestSecret.getBytes("UTF-8")))
      val session = store.get(jwt.serialize())
      withClue(names) {
        session.map(_.profile.username) shouldBe Some("alice")
        session.flatMap(_.binding) shouldBe None
      }
    }
  }
