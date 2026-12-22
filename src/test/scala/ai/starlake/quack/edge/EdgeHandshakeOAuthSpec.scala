package ai.starlake.quack.edge

import ai.starlake.quack.edge.auth.{
  AuthFailure,
  AuthScope,
  AuthenticatedProfile,
  BasicAuthProvider,
  BearerAuthProvider,
  DatabaseAuthenticator
}
import ai.starlake.quack.edge.authz.PolicyClock
import ai.starlake.quack.model.{PoolKey, Tenant}
import ai.starlake.quack.ondemand.api.SessionTokenStore.LookupResult
import ai.starlake.quack.ondemand.rbac.{AuthorizedHandshake, AuthzRequest, EffectiveSet}
import ai.starlake.quack.ondemand.state.RbacUser
import ai.starlake.quack.ondemand.telemetry.{AuditEvent, HandshakeAudit}
import ai.starlake.quack.security.InMemoryAuthService
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** FlightSQL and the native front door refuse an OAuth value of MCP (issue #496, Q13), as the
  * bearer or as the Basic password, before the PAT path, the workload path and every provider see
  * it.
  */
class EdgeHandshakeOAuthSpec extends AnyFlatSpec with Matchers:

  private val alice = RbacUser("u-1", Some("acme"), "alice", kind = "user")
  private val eff   = EffectiveSet(alice, Nil, Nil, Nil, Nil)

  /** What reached the auth chain, the PAT lookup and the pool gates. */
  private final class Seen:
    val passwords        = collection.mutable.Buffer.empty[String]
    val bearers          = collection.mutable.Buffer.empty[String]
    val pats             = collection.mutable.Buffer.empty[String]
    val requests         = collection.mutable.Buffer.empty[AuthzRequest]
    def nothing: Boolean =
      passwords.isEmpty && bearers.isEmpty && pats.isEmpty && requests.isEmpty

  /** A chain whose password check and bearer provider accept anything, recording what they saw.
    * With `wrongPasswords`, its password check refuses every password, as the database
    * authenticator refuses a wrong one.
    */
  private def recordingChain(seen: Seen, wrongPasswords: Boolean = false) =
    InMemoryAuthService.realServiceWithChains(
      basic = List(new BasicAuthProvider:
        val name = "any-password"
        def authenticate(
            scope: AuthScope,
            username: String,
            password: String
        ): Either[AuthFailure, AuthenticatedProfile] =
          seen.passwords += password
          if wrongPasswords then
            Left(AuthFailure.InvalidCredentials(DatabaseAuthenticator.WrongPassword))
          else Right(DatabaseAuthenticator.profileFor(username, "user", scope.tenantId))),
      bearer = List(new BearerAuthProvider:
        val name                                                              = "any-bearer"
        def authenticate(token: String): Either[String, AuthenticatedProfile] =
          seen.bearers += token
          Right(DatabaseAuthenticator.profileFor("alice", "user", Some("acme")))),
      tenantOidcRegistry = None
    )

  private def handshake(
      seen: Seen,
      audit: HandshakeAudit = HandshakeAudit.noop,
      wrongPasswords: Boolean = false
  ) =
    new EdgeHandshake(
      recordingChain(seen, wrongPasswords),
      lookupPool = (t, pool) =>
        if t == "acme" && pool == "bi" then Right("acme_db") else Left(s"pool '$pool' not found"),
      resolveTenant = raw => Option.when(raw == "acme")(Tenant("acme", "Acme Corporation")),
      authorize = { req =>
        seen.requests += req
        Right(AuthorizedHandshake(PoolKey("acme", "acme_db", req.pool), "acme", "p-1", alice, eff))
      },
      versions = PolicyClock.zero,
      sessionLookup = _ => LookupResult.Invalid,
      audit = audit,
      patOf = t =>
        seen.pats += t
        None
    )

  private val Values = List("qod_oat_x", "qod_ort_x", "qod_oac_x")

  private val Refused: Either[HandshakeFailure, HandshakeBound] =
    Left(HandshakeFailure.Unauthenticated(EdgeHandshake.OAuthValueRefused))

  "an OAuth value" should "be refused as the bearer, which no provider then sees" in
    Values.foreach { v =>
      val seen = Seen()
      withClue(v) {
        handshake(seen).authenticate(Some(v), None, Some("bi"), Some("acme"), false, None) shouldBe
          Refused
        seen.nothing shouldBe true
      }
    }

  it should "be refused as the Basic password, which no password check then sees" in
    Values.foreach { v =>
      val seen = Seen()
      withClue(v) {
        handshake(seen)
          .authenticate(None, Some(("alice", v)), Some("bi"), Some("acme"), false, None) shouldBe
          Refused
        seen.nothing shouldBe true
      }
    }

  // FlightEdgeServer strips `Bearer ` alone, so `Bearer  qod_oat_...` arrives with a space before
  // the value; a client may pad the Basic password the same way. Neither reaches a provider.
  it should "be refused as the bearer or the Basic password with whitespace around it" in
    List(" qod_oat_x", "  qod_ort_x", "\tqod_oac_x", "qod_oat_x ", " qod_ort_x\t").foreach { v =>
      withClue(s"[$v]") {
        val asBearer = Seen()
        handshake(asBearer)
          .authenticate(Some(v), None, Some("bi"), Some("acme"), false, None) shouldBe Refused
        asBearer.nothing shouldBe true
        val asPassword = Seen()
        handshake(asPassword)
          .authenticate(None, Some(("alice", v)), Some("bi"), Some("acme"), false, None) shouldBe
          Refused
        asPassword.nothing shouldBe true
      }
    }

  // The trim judges the prefix only: a credential that is no OAuth value reaches its provider as
  // it was sent, whitespace included.
  "a padded credential that is no OAuth value" should "reach its provider untrimmed" in {
    val seen = Seen()
    handshake(seen)
      .authenticate(None, Some(("alice", "  pw ")), Some("bi"), Some("acme"), false, None)
      .isRight shouldBe true
    handshake(seen)
      .authenticate(Some(" a-bearer "), None, Some("bi"), Some("acme"), false, None)
      .isRight shouldBe true
    seen.passwords.toList shouldBe List("  pw ")
    seen.bearers.toList shouldBe List(" a-bearer ")
  }

  "an OAuth value" should "be refused with the user name 'token', as a PAT would be sent" in {
    val seen = Seen()
    val out  = handshake(seen)
      .authenticate(None, Some(("token", "qod_oat_x")), Some("bi"), Some("acme"), false, None)
    out shouldBe Refused
    seen.nothing shouldBe true
  }

  it should "be refused on the native front door too" in {
    val seen = Seen()
    val door = new EdgeHandshake(
      recordingChain(seen),
      lookupPool = (_, _) => Right("acme_db"),
      resolveTenant = raw => Option.when(raw == "acme")(Tenant("acme", "Acme Corporation")),
      authorize = { req =>
        seen.requests += req
        Right(AuthorizedHandshake(PoolKey("acme", "acme_db", req.pool), "acme", "p-1", alice, eff))
      },
      versions = PolicyClock.zero,
      sessionLookup = _ => LookupResult.Invalid,
      audit = HandshakeAudit.noop,
      edge = "quack"
    )
    val out =
      door.authenticate(None, Some(("alice", "qod_oat_x")), Some("bi"), Some("acme"), false, None)
    out shouldBe Refused
    seen.nothing shouldBe true
  }

  "the refusal's audit row" should "be an invalid credential carrying no part of the value" in {
    val rows  = collection.mutable.Buffer.empty[AuditEvent]
    val audit = new HandshakeAudit(e => rows.synchronized { rows += e; () })
    handshake(Seen(), audit)
      .authenticate(Some("qod_oat_secret"), None, Some("bi"), Some("acme"), false, Some("h1"))
    handshake(Seen(), audit).authenticate(
      None,
      Some(("alice", "qod_ort_secret")),
      Some("bi"),
      Some("acme"),
      false,
      Some("h2")
    )
    rows.toList.map(e => (e.actor, e.detail.get("reason"), e.detail.get("pool"))) shouldBe List(
      ("anonymous", Some(HandshakeAudit.InvalidCredentials), Some("bi")),
      ("alice", Some(HandshakeAudit.InvalidCredentials), Some("bi"))
    )
    rows.foreach(e => e.toString should not include "secret")
  }

  it should "carry no part of a value sent as the Basic user name" in {
    val rows  = collection.mutable.Buffer.empty[AuditEvent]
    val audit = new HandshakeAudit(e => rows.synchronized { rows += e; () })
    List(
      ("qod_oat_secret", "", "h1"),
      ("qod_ort_secret", "x-oauth-basic", "h2"),
      (" qod_oac_secret ", "pw", "h3")
    ).foreach { (user, password, client) =>
      handshake(Seen(), audit)
        .authenticate(None, Some((user, password)), Some("bi"), Some("acme"), false, Some(client))
    }
    rows.toList.map(e => (e.actor, e.detail.get("username"), e.detail.get("reason"))) shouldBe
      List.fill(3)(("anonymous", None, Some(HandshakeAudit.InvalidCredentials)))
    rows.foreach(e => e.toString should not include "secret")
  }

  it should "carry no PAT sent as the Basic user name with a password" in {
    val rows  = collection.mutable.Buffer.empty[AuditEvent]
    val audit = new HandshakeAudit(e => rows.synchronized { rows += e; () })
    val seen  = Seen()
    handshake(seen, audit, wrongPasswords = true)
      .authenticate(
        None,
        Some(("qod_pat_secret", "wrong")),
        Some("bi"),
        Some("acme"),
        false,
        Some("h1")
      )
    // No OAuth value: the pair reached the password check, which refused it.
    seen.passwords.toList shouldBe List("wrong")
    rows.toList.map(e => (e.actor, e.detail.get("username"), e.detail.get("reason"))) shouldBe
      List(("anonymous", None, Some(HandshakeAudit.InvalidCredentials)))
    rows.foreach(e => e.toString should not include "secret")
  }

  "an OAuth value as the Basic user name" should "be refused, which no lookup then sees" in
    List(
      ("qod_oat_x", ""),
      ("qod_oat_x", "x-oauth-basic"),
      ("qod_ort_x", ""),
      ("qod_oac_x", "x-oauth-basic"),
      (" qod_oat_x ", "")
    ).foreach { (user, password) =>
      val seen = Seen()
      withClue(s"[$user] [$password]") {
        val out = handshake(seen)
          .authenticate(None, Some((user, password)), Some("bi"), Some("acme"), false, None)
        out shouldBe Refused
        seen.nothing shouldBe true
      }
    }

  "a user name that only holds a prefix" should "still be checked as a user name" in {
    val seen = Seen()
    handshake(seen)
      .authenticate(None, Some(("pw-qod_oat_x", "pw")), Some("bi"), Some("acme"), false, None)
      .map(_.user) shouldBe Right("pw-qod_oat_x")
    seen.passwords.toList shouldBe List("pw")
  }

  "a password that only holds a prefix" should "still be checked as a password" in {
    val seen = Seen()
    handshake(seen)
      .authenticate(None, Some(("alice", "pw-qod_oat_x")), Some("bi"), Some("acme"), false, None)
      .isRight shouldBe true
    seen.passwords.toList shouldBe List("pw-qod_oat_x")
  }
