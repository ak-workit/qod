package ai.starlake.quack.ondemand.api

import ai.starlake.quack.edge.auth.{
  AuthFailure,
  AuthScope,
  AuthenticatedProfile,
  AuthenticationService,
  DatabaseAuthenticator
}
import ai.starlake.quack.edge.config.{
  AuthenticationConfig,
  AwsAuthConfig,
  AzureAuthConfig,
  DatabaseAuthConfig,
  GoogleAuthConfig,
  JwtAuthConfig,
  KeycloakAuthConfig
}
import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.auth.{
  AccountStanding,
  CredentialScopes,
  ManagementAuthMode,
  ManagementAuthModeResolver,
  ManagementIdentitySource,
  SessionScope,
  TestAccounts
}
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PostgresControlPlaneStore, UserStore}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.telemetry.{AuditEvent, AuditRecorder}
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import sttp.model.StatusCode

import scala.util.Try

/** Wire contract of the public `POST /api/auth/change-password` handler against a real Postgres
  * [[UserStore]].
  *
  * The endpoint is pre-session: the current password IS the credential, so the only gates are the
  * store's own credential check plus the policy rules owned by the handler (new password non-empty,
  * at most bcrypt's 71-byte limit, and different from the current one). Anti-enumeration is the
  * load-bearing property: unknown user, wrong current password, disabled account, and an over-long
  * current password must all answer the same `401 invalid_credentials`.
  */
class ChangePasswordHandlerSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodcph")

  // Every provider disabled: the handler never consults the auth service, and the
  // fake below keeps the empty chains out of the picture entirely.
  private val emptyConfig = AuthenticationConfig(
    roleClaim = "role",
    database = DatabaseAuthConfig(
      enabled = false,
      jdbcUrl = "",
      username = "",
      password = "",
      systemQuery = "",
      tenantQuery = ""
    ),
    keycloak = KeycloakAuthConfig(
      enabled = false,
      baseUrl = "",
      realm = "",
      clientId = "",
      clientSecret = ""
    ),
    google = GoogleAuthConfig(
      enabled = false,
      clientId = "",
      clientSecret = "",
      groupsLookup = false,
      serviceAccountKeyPath = "",
      groupsCacheTtlSeconds = 0L
    ),
    azure = AzureAuthConfig(
      enabled = false,
      tenantId = "",
      clientId = "",
      clientSecret = ""
    ),
    aws = AwsAuthConfig(
      enabled = false,
      region = "",
      userPoolId = "",
      clientId = ""
    ),
    jwt = JwtAuthConfig(
      secretKey = "",
      publicKeyPath = "",
      issuer = "",
      audience = ""
    )
  )

  private val DefaultSystemQuery =
    "SELECT password_hash, kind, enabled, must_change_password FROM qodstate_user WHERE tenant IS NULL AND username = ? LIMIT 1"
  private val DefaultTenantQuery =
    "SELECT password_hash, kind, enabled, must_change_password FROM qodstate_user WHERE tenant = ? AND username = ? LIMIT 1"

  private def authConfig(url: String) =
    DatabaseAuthConfig(
      enabled = true,
      jdbcUrl = url,
      username = TestPostgres.pgUser,
      password = TestPostgres.pgPass,
      systemQuery = DefaultSystemQuery,
      tenantQuery = DefaultTenantQuery
    )

  /** AuthHandlers wired exactly as `AuthHandlersSpec` does, plus the change-password store.
    * `changePasswordStore = None` reproduces a manager booted without the database backend.
    */
  private def handlers(
      users: Option[UserStore],
      audit: AuditRecorder = AuditRecorder.noop,
      standing: AccountStanding = TestAccounts.everyone()
  ): AuthHandlers =
    val fakeSvc = new AuthenticationService(emptyConfig, "x", lockoutStore = None):
      override val hasProviders: Boolean = true
      override def authenticateBasic(
          scope: AuthScope,
          username: String,
          password: String
      ): Either[AuthFailure, AuthenticatedProfile] =
        fail("changePassword must never consult the auth service")

    new AuthHandlers(
      authService = fakeSvc,
      tokens = new SessionTokenStore,
      identitySource = ManagementIdentitySource.Db,
      tenantDisabled = _ => false,
      grantsForIdentity = (_, _, _) => Nil,
      authModeResolver = new ManagementAuthModeResolver(
        id => Some(Tenant(id = id, authProvider = "db")),
        ManagementAuthMode.Db
      ),
      resolveTenant = _ => None,
      changePasswordStore = users,
      audit = audit,
      patSessionOf = _ => None,
      liveSession = s => Some(s),
      standing = standing
    )

  private def handlers(users: UserStore): AuthHandlers = handlers(Some(users))

  private def withFreshDb(test: (PostgresControlPlaneStore, UserStore, String) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodcph_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val store     = new PostgresControlPlaneStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val userStore = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try test(store, userStore, url)
      finally
        userStore.close()
        store.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  "changePassword" should "swap the password, clear the flag, and unblock DatabaseAuthenticator" in
    withFreshDb { (store, userStore, url) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      val auth = new DatabaseAuthenticator(authConfig(url), roleClaim = "role", lockoutStore = None)
      try
        // Before: the flag blocks the login even with the correct temp password.
        auth.authenticate(AuthScope.System, "alice", "temp") shouldBe
          Left(AuthFailure.PasswordChangeRequired)

        val out = handlers(userStore)
          .changePassword(ChangePasswordRequest(None, "alice", "temp", "real"))
          .unsafeRunSync()

        out shouldBe Right(())
        store.findUser(None, "alice").get.mustChangePassword shouldBe false
        // After: the new password authenticates, the old one no longer does.
        auth.authenticate(AuthScope.System, "alice", "real").isRight shouldBe true
        auth.authenticate(AuthScope.System, "alice", "temp") shouldBe
          Left(AuthFailure.InvalidCredentials("Invalid password"))
      finally auth.close()
    }

  it should "end the sessions opened with the old password at once" in
    withFreshDb { (store, userStore, _) =>
      userStore.upsertUser(None, "alice", "old-pw", "admin")
      val standing = new AccountStanding(store.accountRow, () => 0L)
      val tokens   = new SessionTokenStore
      val creds    = new CredentialScopes(tokens, None, _ => None, standing)
      val profile  = DatabaseAuthenticator.profileFor("alice", "admin", None)
      val binding  = standing.bind("alice", profile, SessionScope.Superuser, None).get
      val session  = tokens.mintWithScope(profile, SessionScope.Superuser, binding)
      val h        = handlers(Some(userStore), standing = standing)
      def change(current: String) =
        h.changePassword(ChangePasswordRequest(None, "alice", current, "new-pw")).unsafeRunSync()

      change("wrong").isLeft shouldBe true
      creds.sessionOf(session) should not be empty
      change("old-pw") shouldBe Right(())
      creds.sessionOf(session) shouldBe None
    }

  it should "401 invalid_credentials on a wrong current password" in
    withFreshDb { (store, userStore, _) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      val out = handlers(userStore)
        .changePassword(ChangePasswordRequest(None, "alice", "WRONG", "real"))
        .unsafeRunSync()

      out match
        case Left((status, err)) =>
          status shouldBe StatusCode.Unauthorized
          err.error shouldBe "invalid_credentials"
        case Right(_) => fail("expected 401")
      // Untouched: neither the password nor the flag moved.
      store.findUser(None, "alice").get.mustChangePassword shouldBe true
    }

  it should "429 too_many_attempts for a throttled account, even with the right current password" in
    withFreshDb { (store, userStore, url) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      // The default throttle (5 failures): the 12th failure, just now, locks for 128 s.
      val c = java.sql.DriverManager.getConnection(url, TestPostgres.pgUser, TestPostgres.pgPass)
      try
        c.createStatement()
          .executeUpdate(
            "UPDATE qodstate_user SET failed_attempts = 12, locked_at = NOW() " +
              "WHERE tenant IS NULL AND username = 'alice'"
          )
      finally c.close()
      val out = handlers(userStore)
        .changePassword(ChangePasswordRequest(None, "alice", "temp", "real"))
        .unsafeRunSync()

      out match
        case Left((status, err)) =>
          status shouldBe StatusCode.TooManyRequests
          err.error shouldBe "too_many_attempts"
          err.message should startWith("too many failed sign-ins; try again in 12")
        case Right(_) => fail("expected 429")
      store.findUser(None, "alice").get.mustChangePassword shouldBe true
    }

  it should "400 invalid_password when new equals current" in
    withFreshDb { (store, userStore, _) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      val out = handlers(userStore)
        .changePassword(ChangePasswordRequest(None, "alice", "temp", "temp"))
        .unsafeRunSync()

      out match
        case Left((status, err)) =>
          status shouldBe StatusCode.BadRequest
          err.error shouldBe "invalid_password"
        case Right(_) => fail("expected 400")
      // The policy gate runs before the store, so the flag survives.
      store.findUser(None, "alice").get.mustChangePassword shouldBe true
    }

  it should "400 invalid_password on an empty new password" in
    withFreshDb { (store, userStore, _) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      val out = handlers(userStore)
        .changePassword(ChangePasswordRequest(None, "alice", "temp", ""))
        .unsafeRunSync()

      out match
        case Left((status, err)) =>
          status shouldBe StatusCode.BadRequest
          err.error shouldBe "invalid_password"
        case Right(_) => fail("expected 400")
      store.findUser(None, "alice").get.mustChangePassword shouldBe true
    }

  it should "401 invalid_credentials for a disabled user with the correct password" in
    withFreshDb { (store, userStore, _) =>
      store.upsertUserWithHash(
        None,
        "alice",
        at.favre.lib.crypto.bcrypt.BCrypt.withDefaults().hashToString(10, "temp".toCharArray),
        "admin",
        enabled = false,
        mustChangePassword = true
      )
      val out = handlers(userStore)
        .changePassword(ChangePasswordRequest(None, "alice", "temp", "real"))
        .unsafeRunSync()

      // Same answer as an unknown user or a wrong password: no account-state oracle.
      out match
        case Left((status, err)) =>
          status shouldBe StatusCode.Unauthorized
          err.error shouldBe "invalid_credentials"
        case Right(_) => fail("expected 401")
      store.findUser(None, "alice").get.mustChangePassword shouldBe true
    }

  it should "400 invalid_password on a new password over the bcrypt 71-byte limit" in
    withFreshDb { (store, userStore, _) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      val tooLong = "x" * 100
      val out     = handlers(userStore)
        .changePassword(ChangePasswordRequest(None, "alice", "temp", tooLong))
        .unsafeRunSync()

      out match
        case Left((status, err)) =>
          status shouldBe StatusCode.BadRequest
          err.error shouldBe "invalid_password"
        case Right(_) => fail("expected 400")
      // The policy gate runs before the store, so the flag survives.
      store.findUser(None, "alice").get.mustChangePassword shouldBe true
    }

  it should "401 invalid_credentials on a current password over the bcrypt 71-byte limit" in
    withFreshDb { (store, userStore, _) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      val tooLong = "x" * 100
      val out     = handlers(userStore)
        .changePassword(ChangePasswordRequest(None, "alice", tooLong, "real"))
        .unsafeRunSync()

      // Same answer as any other bad-credential shape: an over-long current
      // password can never match a stored hash, so it must not be
      // distinguishable (and must never reach bcrypt's verify path, which
      // would throw instead of returning a clean 401).
      out match
        case Left((status, err)) =>
          status shouldBe StatusCode.Unauthorized
          err.error shouldBe "invalid_credentials"
        case Right(_) => fail("expected 401")
      store.findUser(None, "alice").get.mustChangePassword shouldBe true
    }

  // A credential QoD mints (an OAuth value of MCP, issue #496, or a PAT) typed as the user name, the
  // rule FlightSQL and the front door apply (CredentialNames.isCredential): the row is still
  // written, as `anonymous` with no `username`, and the answer is the one a plain user name gets.
  private val OAuthSecret = "S3cr3tPart0fTheV4lue"

  private def holdsNoPartOf(e: AuditEvent): Unit =
    (e.actor :: e.detail.values.toList).foreach { text =>
      text should not include OAuthSecret
      text should not include "qod_o"
      text should not include "qod_pat_"
    }

  it should "write a denied change whose user name is an OAuth value or a PAT as anonymous, with no username" in
    withFreshDb { (_, userStore, _) =>
      userStore.upsertUser(None, "alice", "temp", "admin", mustChangePassword = Some(true))
      val names = List(s"qod_ort_$OAuthSecret", s" qod_oat_$OAuthSecret ", s"qod_pat_$OAuthSecret")
      names.foreach { name =>
        withClue(s"[$name]") {
          val telemetry = new RecordingTelemetryStore
          val out       = handlers(Some(userStore), new AuditRecorder(telemetry, _ => None))
            .changePassword(ChangePasswordRequest(None, name, "temp", "real"))
            .unsafeRunSync()
          val plain = handlers(userStore)
            .changePassword(ChangePasswordRequest(None, "bob", "temp", "real"))
            .unsafeRunSync()

          out shouldBe plain
          out.left.toOption.map(_._2.error) shouldBe Some("invalid_credentials")
          telemetry.events should have size 1
          val e = telemetry.events.head
          e.action shouldBe "auth.password.change"
          e.outcome shouldBe "denied"
          e.actor shouldBe "anonymous"
          e.detail.keySet should not contain "username"
          holdsNoPartOf(e)
        }
      }
    }

  it should "write a change whose user name is an OAuth value or a PAT as anonymous, with no username" in
    withFreshDb { (_, userStore, _) =>
      // Rows so named exist only from before the names were refused, or from a manifest import.
      List(s"qod_ort_$OAuthSecret", s"qod_pat_$OAuthSecret").foreach { name =>
        withClue(s"[${name.take(8)}]") {
          userStore.upsertUser(None, name, "temp", "admin", mustChangePassword = Some(true))
          val telemetry = new RecordingTelemetryStore
          val out       = handlers(Some(userStore), new AuditRecorder(telemetry, _ => None))
            .changePassword(ChangePasswordRequest(None, name, "temp", "real"))
            .unsafeRunSync()

          out shouldBe Right(())
          telemetry.events should have size 1
          val e = telemetry.events.head
          e.action shouldBe "auth.password.change"
          e.outcome shouldBe "ok"
          e.actor shouldBe "anonymous"
          e.detail.keySet should not contain "username"
          holdsNoPartOf(e)
        }
      }
    }

  it should "503 auth_disabled when no UserStore is wired" in {
    val out = handlers(None)
      .changePassword(ChangePasswordRequest(None, "alice", "temp", "real"))
      .unsafeRunSync()

    out match
      case Left((status, err)) =>
        status shouldBe StatusCode.ServiceUnavailable
        err.error shouldBe "auth_disabled"
      case Right(_) => fail("expected 503")
  }
