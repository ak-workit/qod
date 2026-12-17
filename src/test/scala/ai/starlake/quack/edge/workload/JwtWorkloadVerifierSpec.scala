package ai.starlake.quack.edge.workload

import ai.starlake.quack.edge.auth.OidcBearerAuthenticator
import ai.starlake.quack.model.{WorkloadIssuer, WorkloadKind}
import com.nimbusds.jose.crypto.{ECDSASigner, MACSigner, RSASSASigner}
import com.nimbusds.jose.jwk.gen.{ECKeyGenerator, RSAKeyGenerator}
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet, RSAKey}
import com.nimbusds.jose.util.{Resource, ResourceRetriever}
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader, JWSObject, Payload}
import com.nimbusds.jwt.{JWTClaimsSet, PlainJWT, SignedJWT}
import io.circe.Json
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.IOException
import java.time.{Clock, Instant, ZoneOffset}
import java.util.Date
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger}
import scala.jdk.CollectionConverters.*

class JwtWorkloadVerifierSpec extends AnyFlatSpec with Matchers:
  import JwtWorkloadVerifierSpec.*
  import WorkloadCategory.*

  private val Issuer = azureIssuer()

  private def through(
      v: JwtWorkloadVerifier,
      p: String,
      issuer: WorkloadIssuer = Issuer,
      audience: String = Audience
  ) =
    v.readProof(p).left.map(JwtFailure.Refused(_)).flatMap(v.verify(_, issuer, audience))

  private def refused(category: String) = Left(JwtFailure.Refused(category))

  "readProof" should "name the Azure issuer of a v2 or a v1 token, fetching no key" in {
    val keys = new Keys()
    val v    = verifier(keys)
    List(V2Issuer, V1Issuer).foreach { iss =>
      val p = v.readProof(proof(claims(iss = iss))).toOption.get
      (p.iss, p.issuerKey, p.kind) shouldBe ((iss, s"azure:$Tid", AzureIssuers))
      p.toString should not include p.token
    }
    keys.fetches.get() shouldBe 0
  }

  it should "refuse what is not a signed compact JWT of at most 16384 characters as malformed" in {
    val v = verifier()
    val p = JwtWorkloadVerifier.Prefix
    List(
      signed(),
      p + "a.b",
      p + new PlainJWT(claims()).serialize(),
      p + new PlainJWT(claims()).serialize() + "c2ln",
      p + "e30.e30.c2ln",
      p + "x" * 20 + "." + "y" * 20 + "." + "z" * 20,
      proof() + "A" * JwtWorkloadVerifier.MaxProofChars
    ).foreach(t => withClue(t.take(40))(v.readProof(t) shouldBe Left(MalformedProof)))
  }

  it should "read a proof of exactly 16384 characters, prefix included, and refuse one more as " +
    "malformed" in {
      val v    = verifier()
      val base = proof()
      // A meaningless tail on the signature keeps the proof's shape: only its length can refuse it.
      val exact = base + "A" * (16384 - base.length)
      exact.length shouldBe 16384
      v.readProof(exact).map(_.issuerKey) shouldBe Right(s"azure:$Tid")
      through(v, exact) shouldBe refused(BadSignature)
      v.readProof(exact + "A") shouldBe Left(MalformedProof)
    }

  it should "refuse an issuer that names no Entra tenant exactly as Microsoft writes it" in {
    val v = verifier()
    List(
      s"https://login.microsoftonline.com/${Tid.toUpperCase}/v2.0",
      s"https://sts.windows.net/$Tid",
      s"https://login.microsoftonline.com/$Tid/",
      "https://login.microsoftonline.com/common/v2.0",
      s"https://evil.example/$Tid/v2.0",
      s"https://login.microsoftonline.com.evil.example/$Tid/v2.0"
    ).foreach(iss =>
      withClue(iss)(v.readProof(proof(claims(iss = iss))) shouldBe Left(UnknownIssuer))
    )
    v.readProof(proof(new JWTClaimsSet.Builder().claim("oid", Oid).build())) shouldBe
      Left(UnknownIssuer)
  }

  "verify" should "accept RS256 and ES256 tokens of both versions, reading the keys once from " +
    "Microsoft's host for the tenant" in {
      val keys = new Keys()
      val v    = verifier(keys)
      through(v, proof()) shouldBe Right(JwtCaller(Oid, ClientId))
      through(
        v,
        JwtWorkloadVerifier.Prefix + signed(key = EcKey, alg = JWSAlgorithm.ES256)
      ) shouldBe
        Right(JwtCaller(Oid, ClientId))
      val v1 = claims(
        iss = V1Issuer,
        extra = Map("tid" -> Tid, "oid" -> Oid.toUpperCase, "appid" -> ClientId)
      )
      through(v, proof(v1)) shouldBe Right(JwtCaller(Oid, ClientId))
      through(v, proof(claims(extra = Map("tid" -> Tid, "oid" -> Oid)))) shouldBe
        Right(JwtCaller(Oid, Oid))
      keys.fetches.get() shouldBe 1
      keys.urls.asScala.toList shouldBe List(KeysUrl)
    }

  it should "keep one key set per issuer" in {
    val keys = new Keys()
    val v    = verifier(keys)
    through(v, proof()).isRight shouldBe true
    through(v, proof(), azureIssuer(id = "4" * 32, tenant = "globex")).isRight shouldBe true
    through(v, proof()).isRight shouldBe true
    keys.fetches.get() shouldBe 2
  }

  it should "refuse a signature the issuer's keys do not verify, an algorithm off the list, and " +
    "a key id the set lacks" in {
      val keys = new Keys()
      val v    = verifier(keys)
      through(v, proof()).isRight shouldBe true
      through(v, JwtWorkloadVerifier.Prefix + signed(key = Other)) shouldBe refused(BadSignature)
      through(v, JwtWorkloadVerifier.Prefix + hmacWithPublicKey()) shouldBe refused(BadSignature)
      val stranger = new RSAKeyGenerator(2048).keyID("rsa-9").generate()
      through(v, JwtWorkloadVerifier.Prefix + signed(key = stranger)) shouldBe
        refused(BadSignature)
      // Within Nimbus' refetch limit an unknown key id is still a refusal, never an outage.
      val another = new RSAKeyGenerator(2048).keyID("rsa-8").generate()
      through(v, JwtWorkloadVerifier.Prefix + signed(key = another)) shouldBe
        refused(BadSignature)
      keys.fetches.get() shouldBe 2
    }

  it should "refuse an algorithm off the list even signed with the issuer's own key, fetching " +
    "nothing, and accept every RSA and EC size on it" in {
      val ec384 = new ECKeyGenerator(Curve.P_384).keyID("ec-384").generate()
      val ec521 = new ECKeyGenerator(Curve.P_521).keyID("ec-521").generate()
      val keys  = new Keys(() => jwks(Key, EcKey, ec384, ec521))
      val v     = verifier(keys)
      def as(key: JWK, alg: JWSAlgorithm) =
        through(v, JwtWorkloadVerifier.Prefix + signed(key = key, alg = alg))
      // PS256 verifies with an RSA key the set publishes: only the list keeps it out.
      as(Key, JWSAlgorithm.PS256) shouldBe refused(BadSignature)
      keys.fetches.get() shouldBe 0
      List(
        Key   -> JWSAlgorithm.RS256,
        Key   -> JWSAlgorithm.RS384,
        Key   -> JWSAlgorithm.RS512,
        EcKey -> JWSAlgorithm.ES256,
        ec384 -> JWSAlgorithm.ES384,
        ec521 -> JWSAlgorithm.ES512
      ).foreach((key, alg) => withClue(alg)(as(key, alg) shouldBe Right(JwtCaller(Oid, ClientId))))
      keys.fetches.get() shouldBe 1
    }

  it should "refuse a proof read for another issuer as an unknown issuer, fetching no key" in {
    val keys        = new Keys()
    val v           = verifier(keys)
    val read        = v.readProof(proof()).toOption.get
    val elsewhere   = "00000000-0000-4000-8000-000000000000"
    val otherTenant = azureIssuer(id = "5" * 32, tenant = "globex").copy(
      config = Json.obj("entraTenantId" -> Json.fromString(elsewhere)),
      issuerKey = s"azure:$elsewhere"
    )
    v.verify(read, otherTenant, Audience) shouldBe refused(UnknownIssuer)
    v.verify(read, Issuer.copy(kind = WorkloadKind.Aws), Audience) shouldBe refused(UnknownIssuer)
    keys.fetches.get() shouldBe 0
  }

  it should "check time, audience and the Azure claims after the signature" in {
    val v                   = verifier()
    def at(c: JWTClaimsSet) = through(v, proof(c))
    val elsewhere           = "00000000-0000-4000-8000-000000000000"
    at(claims(exp = Some(Start.minusSeconds(61)))) shouldBe refused(ExpiredProof)
    at(claims(exp = Some(Start.minusSeconds(30)))).isRight shouldBe true
    at(claims(nbf = Some(Start.plusSeconds(61)))) shouldBe refused(ExpiredProof)
    at(claims(nbf = Some(Start.plusSeconds(30)))).isRight shouldBe true
    at(claims(exp = None)) shouldBe refused(MissingClaim)
    at(claims(aud = List("api://another"))) shouldBe refused(WrongAudience)
    at(claims(aud = List("api://another", Audience))).isRight shouldBe true
    at(claims(aud = Nil)) shouldBe refused(WrongAudience)
    at(claims(extra = Map("tid" -> Tid))) shouldBe refused(MissingClaim)
    at(claims(extra = Map("oid" -> Oid))) shouldBe refused(MissingClaim)
    at(claims(extra = Map("tid" -> Tid, "oid" -> "not-a-guid"))) shouldBe refused(MissingClaim)
    at(claims(extra = Map("tid" -> elsewhere, "oid" -> Oid))) shouldBe refused(TenantMismatch)
  }

  it should "answer an outage, never a refusal, while the keys cannot be fetched, without a " +
    "fetch per call" in {
      val keys = new Keys()
      keys.up = false
      val v = verifier(keys)
      (1 to 10).foreach(_ =>
        through(v, proof()) shouldBe
          Left(JwtFailure.Unavailable(OidcBearerAuthenticator.JwksUnavailable))
      )
      keys.fetches.get() should be <= 2
    }

  it should "answer an outage while the key host answers with something other than a key set, " +
    "the rate-limited calls included, and verify once it serves the keys again" in {
      val outage = Left(JwtFailure.Unavailable(OidcBearerAuthenticator.JwksUnavailable))
      def host() =
        val serving = new AtomicBoolean(false)
        val keys    = new Keys(() =>
          if serving.get then jwks(Key, EcKey) else "<html>down for maintenance</html>"
        )
        (serving, keys)
      val (_, down) = host()
      val v         = verifier(down)
      (1 to 10).foreach(_ => through(v, proof()) shouldBe outage)
      down.fetches.get() shouldBe 2
      // Nimbus' rate limit reads the system clock, not the verifier's, so the recovery runs on a
      // key set with a fetch left in its window rather than waiting 30 s for this one's to reopen.
      val (serving, back) = host()
      val recovering      = verifier(back)
      through(recovering, proof()) shouldBe outage
      serving.set(true)
      through(recovering, proof()) shouldBe Right(JwtCaller(Oid, ClientId))
      // The good fetch cleared the failure: rate limited now, a key id the set lacks is a refusal.
      val stranger = new RSAKeyGenerator(2048).keyID("rsa-9").generate()
      through(recovering, JwtWorkloadVerifier.Prefix + signed(key = stranger)) shouldBe
        refused(BadSignature)
      back.fetches.get() shouldBe 2
    }

  it should "verify a token nested as deeply as its size bound allows, never throwing" in {
    val deep = "[" * 5000 + "]" * 5000
    val json =
      s"""{"iss":"$V2Issuer","aud":"$Audience","exp":${Start.getEpochSecond + 3600},""" +
        s""""tid":"$Tid","oid":"$Oid","d":$deep}"""
    val jws = new JWSObject(
      new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(Key.getKeyID).build(),
      new Payload(json)
    )
    jws.sign(new RSASSASigner(Key))
    val token = JwtWorkloadVerifier.Prefix + jws.serialize()
    token.length should be < JwtWorkloadVerifier.MaxProofChars
    through(verifier(), token) shouldBe Right(JwtCaller(Oid, Oid))
  }

  private val Gcp = gcpIssuer()

  private def gcp(v: JwtWorkloadVerifier, c: JWTClaimsSet = gcpClaims()) =
    through(v, proof(c), Gcp, GcpAudience)

  "a Google ID token" should "name the gcp issuer under either issuer form, fetching no key" in {
    val keys = new Keys()
    val v    = verifier(keys)
    List(GoogleIssuer, "accounts.google.com").foreach { iss =>
      val p = v.readProof(proof(gcpClaims(iss = iss))).toOption.get
      (p.iss, p.issuerKey, p.kind) shouldBe ((iss, "gcp", GcpIssuers))
    }
    List(
      "https://accounts.google.com/",
      "http://accounts.google.com",
      "https://ACCOUNTS.google.com",
      "https://accounts.google.com.evil.example",
      "https://evil.example/accounts.google.com",
      "https://securetoken.google.com/acme-prod"
    ).foreach(iss =>
      withClue(iss)(v.readProof(proof(gcpClaims(iss = iss))) shouldBe Left(UnknownIssuer))
    )
    keys.fetches.get() shouldBe 0
  }

  it should "verify against Google's key set only, naming the unique id and the email" in {
    val keys = new Keys()
    val v    = verifier(keys)
    gcp(v) shouldBe Right(JwtCaller(GcpUniqueId, GcpEmail))
    gcp(v, gcpClaims(email = None)) shouldBe Right(JwtCaller(GcpUniqueId, GcpUniqueId))
    gcp(v, gcpClaims(iss = "accounts.google.com")) shouldBe Right(JwtCaller(GcpUniqueId, GcpEmail))
    keys.fetches.get() shouldBe 1
    keys.urls.asScala.toList shouldBe List(GcpKeysUrl)
  }

  it should "refuse a token whose subject is no unique id, and check time and audience" in {
    val v = verifier()
    gcp(v, gcpClaims(sub = None)) shouldBe refused(MissingClaim)
    gcp(v, gcpClaims(sub = Some(GcpEmail))) shouldBe refused(MissingClaim)
    gcp(v, gcpClaims(sub = Some(""))) shouldBe refused(MissingClaim)
    // A signed subject is read as signed: no trim maps " 123\n" or "\u0000123" to 123.
    for sub <- List(s" $GcpUniqueId", s"$GcpUniqueId\n", s"\u0000$GcpUniqueId") do
      withClue(sub.flatMap(c => if c.isDigit then c.toString else f"\\u${c.toInt}%04x"))(
        gcp(v, gcpClaims(sub = Some(sub))) shouldBe refused(MissingClaim)
      )
    // A subject signed as a JSON number is no unique id, whatever its digits: Google signs text.
    for sub <- List(java.lang.Long.valueOf(123L), new java.math.BigInteger(GcpUniqueId)) do
      withClue(sub)(gcp(v, gcpClaims(sub = Some(sub))) shouldBe refused(MissingClaim))
    gcp(v, gcpClaims(aud = List("another.example.com"))) shouldBe refused(WrongAudience)
    gcp(v, gcpClaims(exp = Some(Start.minusSeconds(61)))) shouldBe refused(ExpiredProof)
    gcp(v, gcpClaims(nbf = Some(Start.plusSeconds(61)))) shouldBe refused(ExpiredProof)
    gcp(v, gcpClaims(nbf = Some(Start.plusSeconds(30)))).isRight shouldBe true
    gcp(v, gcpClaims(exp = None)) shouldBe refused(MissingClaim)
  }

  it should "never cross into an azure issuer, nor an Azure token into a gcp one" in {
    val keys = new Keys()
    val v    = verifier(keys)
    val read = v.readProof(proof(gcpClaims())).toOption.get
    v.verify(read, Issuer, GcpAudience) shouldBe refused(UnknownIssuer)
    v.verify(v.readProof(proof()).toOption.get, Gcp, Audience) shouldBe refused(UnknownIssuer)
    keys.fetches.get() shouldBe 0
  }

  it should "keep a key set per gcp issuer, all of them reading the same URL" in {
    val keys = new Keys()
    val v    = verifier(keys)
    gcp(v).isRight shouldBe true
    through(
      v,
      proof(gcpClaims()),
      gcpIssuer(id = "6" * 32, tenant = "globex"),
      GcpAudience
    ).isRight shouldBe true
    keys.fetches.get() shouldBe 2
    keys.urls.asScala.toSet shouldBe Set(GcpKeysUrl)
  }

object JwtWorkloadVerifierSpec:
  val Tid      = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
  val Oid      = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9"
  val ClientId = "8f9e0d1c-2b3a-4c5d-9e8f-7a6b5c4d3e2f"
  val Audience = "api://warehouse.example.com"
  val Start    = Instant.parse("2026-01-02T03:04:30Z")
  val Now      = Clock.fixed(Start, ZoneOffset.UTC)
  val V2Issuer = s"https://login.microsoftonline.com/$Tid/v2.0"
  val V1Issuer = s"https://sts.windows.net/$Tid/"
  val KeysUrl  = s"https://login.microsoftonline.com/$Tid/discovery/v2.0/keys"

  val GoogleIssuer = "https://accounts.google.com"
  val GcpKeysUrl   = "https://www.googleapis.com/oauth2/v3/certs"
  val GcpUniqueId  = "112233445566778899001"
  val GcpEmail     = "loader@acme-prod.iam.gserviceaccount.com"
  val GcpAudience  = "warehouse.example.com"

  lazy val Key: RSAKey  = new RSAKeyGenerator(2048).keyID("rsa-1").generate()
  lazy val EcKey: ECKey = new ECKeyGenerator(Curve.P_256).keyID("ec-1").generate()
  // The same key id as Key, another key: its signatures fail against the published set.
  lazy val Other: RSAKey = new RSAKeyGenerator(2048).keyID("rsa-1").generate()

  def jwks(keys: JWK*): String = new JWKSet(keys.map(_.toPublicJWK).toList.asJava).toString

  def claims(
      iss: String = V2Issuer,
      aud: List[String] = List(Audience),
      exp: Option[Instant] = Some(Start.plusSeconds(3600)),
      nbf: Option[Instant] = None,
      extra: Map[String, AnyRef] = Map("tid" -> Tid, "oid" -> Oid, "azp" -> ClientId)
  ): JWTClaimsSet =
    val b = new JWTClaimsSet.Builder().issuer(iss).audience(aud.asJava)
    exp.foreach(e => b.expirationTime(Date.from(e)))
    nbf.foreach(n => b.notBeforeTime(Date.from(n)))
    extra.foreach((k, v) => b.claim(k, v))
    b.build()

  def signed(
      c: JWTClaimsSet = claims(),
      key: JWK = Key,
      alg: JWSAlgorithm = JWSAlgorithm.RS256
  ): String =
    val jwt = new SignedJWT(
      new JWSHeader.Builder(alg).keyID(key.getKeyID).`type`(JOSEObjectType.JWT).build(),
      c
    )
    jwt.sign(key match
      case r: RSAKey => new RSASSASigner(r)
      case e: ECKey  => new ECDSASigner(e)
      case other     => throw new IllegalArgumentException(other.getKeyType.toString))
    jwt.serialize()

  /** HS256 keyed with the RSA public key's bytes: the classic confusion attack. */
  def hmacWithPublicKey(c: JWTClaimsSet = claims()): String =
    val jwt =
      new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(Key.getKeyID).build(), c)
    jwt.sign(new MACSigner(Key.toRSAPublicKey.getEncoded))
    jwt.serialize()

  def proof(c: JWTClaimsSet = claims()): String = JwtWorkloadVerifier.Prefix + signed(c)

  /** A key host serving `body()`, counting fetches and recording their URLs; down, it fails as the
    * production retriever does.
    */
  final class Keys(body: () => String = () => jwks(Key, EcKey)):
    val fetches                      = new AtomicInteger()
    val urls                         = new ConcurrentLinkedQueue[String]()
    @volatile var up                 = true
    val retriever: ResourceRetriever = url =>
      fetches.incrementAndGet()
      urls.add(url.toString)
      if up then new Resource(body(), "application/json")
      else throw new IOException(OidcBearerAuthenticator.JwksUnavailable)

  def verifier(keys: Keys = new Keys(), clock: Clock = Now): JwtWorkloadVerifier =
    new JwtWorkloadVerifier(clock, keys.retriever, JwtWorkloadVerifier.Kinds)

  /** For specs that verify no JWT: any key fetch fails. */
  def noKeys(clock: Clock = Clock.systemUTC()): JwtWorkloadVerifier =
    val keys = new Keys()
    keys.up = false
    new JwtWorkloadVerifier(clock, keys.retriever, JwtWorkloadVerifier.Kinds)

  def azureIssuer(
      id: String = "3" * 32,
      tenant: String = "acme",
      audience: Option[String] = None
  ): WorkloadIssuer =
    WorkloadIssuer(
      id,
      tenant,
      "corp-azure",
      WorkloadKind.Azure,
      Json.obj("entraTenantId" -> Json.fromString(Tid)),
      s"azure:$Tid",
      audience,
      0L,
      0L
    )

  /** A service account's ID token as the metadata server writes it with `format=full`. */
  def gcpClaims(
      iss: String = GoogleIssuer,
      aud: List[String] = List(GcpAudience),
      exp: Option[Instant] = Some(Start.plusSeconds(3600)),
      nbf: Option[Instant] = None,
      sub: Option[AnyRef] = Some(GcpUniqueId),
      email: Option[String] = Some(GcpEmail)
  ): JWTClaimsSet =
    claims(
      iss = iss,
      aud = aud,
      exp = exp,
      nbf = nbf,
      extra =
        Map[String, AnyRef]("azp" -> GcpUniqueId, "email_verified" -> java.lang.Boolean.TRUE) ++
          sub.map("sub" -> _) ++ email.map("email" -> _)
    )

  def gcpIssuer(
      id: String = "7" * 32,
      tenant: String = "acme",
      audience: Option[String] = None
  ): WorkloadIssuer =
    WorkloadIssuer(id, tenant, "corp-gcp", WorkloadKind.Gcp, Json.obj(), "gcp", audience, 0L, 0L)
