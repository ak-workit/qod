package ai.starlake.quack.edge.workload

import ai.starlake.quack.edge.auth.OidcBearerAuthenticator
import ai.starlake.quack.model.{FederatedSecret, WorkloadIssuer, WorkloadKind}
import ai.starlake.sql.TooDeep
import com.github.benmanes.caffeine.cache.{Cache, Caffeine}
import com.nimbusds.jose.jwk.source.{JWKSourceBuilder, RateLimitReachedException}
import com.nimbusds.jose.proc.{BadJOSEException, JWSVerificationKeySelector, SecurityContext}
import com.nimbusds.jose.util.ResourceRetriever
import com.nimbusds.jose.{JOSEException, JWSAlgorithm, KeySourceException}
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}

import java.io.IOException
import java.net.URI
import java.text.ParseException
import java.time.{Clock, Duration}
import java.util.concurrent.atomic.AtomicBoolean
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** A JWT proof as read, before any key is fetched: the token, its issuer (`iss`, unverified), the
  * kind that recognised it and the issuer key it names. Prints no token: it signs in as its
  * workload until it expires.
  */
final case class JwtProof(token: String, iss: String, kind: JwtKind, issuerKey: String):
  override def toString: String =
    s"JwtProof(token=${FederatedSecret.RedactedMarker},iss=$iss,issuerKey=$issuerKey)"

/** Who a verified token names: the subject mappings are stored under, and the caller the audit row
  * names.
  */
final case class JwtCaller(subject: String, caller: String)

sealed trait JwtFailure
object JwtFailure:
  /** The token does not sign in; `category` is a [[WorkloadCategory]]. */
  final case class Refused(category: String) extends JwtFailure

  /** The issuer's keys could not be fetched; the caller may retry. */
  final case class Unavailable(cause: String) extends JwtFailure

/** What one JWT issuer kind decides: which issuer key a token's `iss` names (no network), where
  * that issuer's signing keys are, and who its verified claims name.
  */
trait JwtKind:
  def kind: WorkloadKind
  def issuerKeyOf(iss: String): Option[String]
  def keysUrl(issuer: WorkloadIssuer): String

  /** Who a verified token names, from its claims exactly as signed ([[JwtKind.Signed]]). */
  def caller(issuer: WorkloadIssuer, claims: JwtKind.Signed): Either[String, JwtCaller]

object JwtKind:
  /** A verified token's claims as its JSON holds them. Nimbus' `JWTClaimsSet` rewrites the
    * registered ones: a numeric `sub` reads as text there, so a subject read from it would not be
    * the claim as signed.
    */
  type Signed = java.util.Map[String, AnyRef]

  /** A claim as non-empty text, or None (absent, empty or not a JSON string). */
  def text(claims: Signed, name: String): Option[String] =
    claims.get(name) match
      case s: String if s.nonEmpty => Some(s)
      case _                       => None

/** Verifies `qod_wi_v1_jwt_<compact JWS>` (spec section 6). [[readProof]] reads the token's shape
  * and its unverified `iss` with no network call, so a tenant with no issuer for it costs nothing;
  * [[verify]] checks the signature with the issuer's published keys (a cached, rate-limited key set
  * per issuer, fetched through `retriever`), then `exp`, `nbf` and `aud` against `clock`, then the
  * kind's claims.
  */
final class JwtWorkloadVerifier private[quack] (
    clock: Clock,
    retriever: ResourceRetriever,
    kinds: List[JwtKind]
):
  import JwtWorkloadVerifier.*

  private val keySets: Cache[String, KeySet] =
    Caffeine
      .newBuilder()
      .maximumSize(MaxKeySets.toLong)
      .expireAfterAccess(KeySetIdle)
      .build[String, KeySet]()

  /** The proof's token, issuer and issuer key, or a [[WorkloadCategory]]. */
  def readProof(proof: String): Either[String, JwtProof] =
    // A signed token's claims are its signer's to build; one nested deep enough could overflow a
    // parser's stack, and a StackOverflowError is fatal under IOApp.
    TooDeep.orElse[Either[String, JwtProof]](Left(WorkloadCategory.MalformedProof))(read(proof))

  /** Who `proof` names, once its signature, time and audience are checked for `issuer`. A proof
    * [[readProof]] read for another issuer (key or kind) is refused before any key is fetched.
    */
  def verify(
      proof: JwtProof,
      issuer: WorkloadIssuer,
      audience: String
  ): Either[JwtFailure, JwtCaller] =
    if proof.issuerKey != issuer.issuerKey || proof.kind.kind != issuer.kind then
      Left(JwtFailure.Refused(WorkloadCategory.UnknownIssuer))
    else
      TooDeep.orElse[Either[JwtFailure, JwtCaller]](
        Left(JwtFailure.Refused(WorkloadCategory.MalformedProof))
      )(checked(proof, issuer, audience))

  private def read(proof: String): Either[String, JwtProof] =
    val token = proof.stripPrefix(Prefix)
    if !proof.startsWith(Prefix) || proof.length > MaxProofChars || !CompactJws.matches(token) then
      Left(WorkloadCategory.MalformedProof)
    else
      Try(SignedJWT.parse(token).getJWTClaimsSet).toOption match
        case None         => Left(WorkloadCategory.MalformedProof)
        case Some(claims) =>
          Option(claims.getIssuer)
            .flatMap(iss =>
              kinds.iterator
                .flatMap(k => k.issuerKeyOf(iss).map(key => JwtProof(token, iss, k, key)))
                .nextOption()
            )
            .toRight(WorkloadCategory.UnknownIssuer)

  private def checked(
      proof: JwtProof,
      issuer: WorkloadIssuer,
      audience: String
  ): Either[JwtFailure, JwtCaller] =
    val keys                                                       = keySet(proof.kind, issuer)
    val signed: Either[JwtFailure, (JWTClaimsSet, JwtKind.Signed)] =
      try
        val jwt    = SignedJWT.parse(proof.token)
        val claims = keys.processor.process(jwt, null)
        Right((claims, Option(jwt.getPayload.toJSONObject).getOrElse(java.util.Map.of())))
      catch
        case _: RateLimitReachedException =>
          // Nimbus lets two fetches through per 30 s window and refuses the next. After a failed
          // fetch that is the outage going on; after a good one, a key id the issuer does not
          // publish.
          Left(
            if keys.lastFetchFailed.get then
              JwtFailure.Unavailable(OidcBearerAuthenticator.JwksUnavailable)
            else JwtFailure.Refused(WorkloadCategory.BadSignature)
          )
        case _: KeySourceException =>
          // The retriever records a fetch whose bytes arrived as good; a body that is no key set
          // failed all the same, and the rate limit that follows must read as the outage.
          keys.lastFetchFailed.set(true)
          Left(JwtFailure.Unavailable(OidcBearerAuthenticator.JwksUnavailable))
        case _: ParseException => Left(JwtFailure.Refused(WorkloadCategory.MalformedProof))
        case _: BadJOSEException | _: JOSEException =>
          Left(JwtFailure.Refused(WorkloadCategory.BadSignature))
    signed.flatMap((claims, asSigned) =>
      claimsChecked(proof, issuer, audience, claims, asSigned).left.map(JwtFailure.Refused(_))
    )

  /** `exp` (required), `nbf`, `aud`, then the kind's claims (read as signed), against this
    * verifier's clock.
    */
  private def claimsChecked(
      proof: JwtProof,
      issuer: WorkloadIssuer,
      audience: String,
      claims: JWTClaimsSet,
      asSigned: JwtKind.Signed
  ): Either[String, JwtCaller] =
    val now       = clock.instant()
    val notBefore = Option(claims.getNotBeforeTime).map(_.toInstant)
    val audiences = Option(claims.getAudience).map(_.asScala.toList).getOrElse(Nil)
    Option(claims.getExpirationTime).map(_.toInstant) match
      case None                                            => Left(WorkloadCategory.MissingClaim)
      case Some(exp) if !now.isBefore(exp.plus(ClockSkew)) => Left(WorkloadCategory.ExpiredProof)
      case _ if notBefore.exists(n => now.isBefore(n.minus(ClockSkew))) =>
        Left(WorkloadCategory.ExpiredProof)
      case _ if !audiences.contains(audience) => Left(WorkloadCategory.WrongAudience)
      case _                                  => proof.kind.caller(issuer, asSigned)

  private def keySet(kind: JwtKind, issuer: WorkloadIssuer): KeySet =
    val url = kind.keysUrl(issuer)
    keySets.get(s"${issuer.id} $url", _ => new KeySet(url, retriever))

object JwtWorkloadVerifier:
  /** Every JWT proof starts so; the compact JWS follows. */
  val Prefix = "qod_wi_v1_jwt_"

  /** The longest proof read, prefix included (spec: "at most 16 KiB"). */
  val MaxProofChars = 16384

  /** How far the client's clock may be from this one, for `exp` and `nbf`. */
  val ClockSkew: Duration = Duration.ofSeconds(60)

  /** Key sets kept at once, and how long one unused is kept. */
  val MaxKeySets           = 1024
  val KeySetIdle: Duration = Duration.ofHours(1)

  val Algorithms: Set[JWSAlgorithm] = Set(
    JWSAlgorithm.RS256,
    JWSAlgorithm.RS384,
    JWSAlgorithm.RS512,
    JWSAlgorithm.ES256,
    JWSAlgorithm.ES384,
    JWSAlgorithm.ES512
  )

  private val CompactJws = "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+".r

  /** The JWT kinds this release verifies, in the order a token's `iss` is offered to them (their
    * issuer forms do not overlap).
    */
  val Kinds: List[JwtKind] = List(AzureIssuers, GcpIssuers)

  /** The production verifier: the system clock, the bounded JWKS retriever, [[Kinds]]. */
  def apply(): JwtWorkloadVerifier =
    new JwtWorkloadVerifier(Clock.systemUTC(), OidcBearerAuthenticator.jwksRetriever, Kinds)

/** One issuer's keys: a cached, rate-limited source over `url` (no refresh-ahead, so it owns no
  * executor and needs no close when the cache drops it), the processor verifying with it, and
  * whether its last fetch failed.
  */
private final class KeySet(url: String, retriever: ResourceRetriever):
  val lastFetchFailed = new AtomicBoolean(false)

  private val recording: ResourceRetriever = u =>
    try
      val resource = retriever.retrieveResource(u)
      lastFetchFailed.set(false)
      resource
    catch
      case e: IOException =>
        lastFetchFailed.set(true)
        throw e

  val processor: DefaultJWTProcessor[SecurityContext] =
    val source = JWKSourceBuilder
      .create[SecurityContext](URI.create(url).toURL, recording)
      .refreshAheadCache(false)
      .build()
    val p = new DefaultJWTProcessor[SecurityContext]()
    p.setJWSKeySelector(
      new JWSVerificationKeySelector[SecurityContext](
        JwtWorkloadVerifier.Algorithms.asJava,
        source
      )
    )
    // Every claim is judged in claimsChecked against the verifier's clock: Nimbus' default
    // verifier reads the system clock and lets a token with no exp through.
    p.setJWTClaimsSetVerifier(null)
    p
