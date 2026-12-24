package ai.starlake.quack.ondemand.auth

import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.api.SessionTokenStore
import ai.starlake.quack.ondemand.api.SessionTokenStore.SessionBinding
import ai.starlake.quack.ondemand.state.AccountRow
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant
import java.util.concurrent.TimeUnit

/** What a console session stands on (GHSA-4wr4-7rgg-v3fj). */
class AccountStandingSpec extends AnyFlatSpec with Matchers:

  private type Key = (Option[String], String)

  /** Rows a test changes, a clock it moves, and the reads they cost. */
  private final class Fixture(rows: (Key, AccountRow)*):
    var all: Map[Key, AccountRow] = rows.toMap
    var generation: Long          = 0L
    var nanos: Long               = 0L
    var reads: List[Key]          = Nil
    var onRead: () => Unit        = () => ()
    val standing                  = new AccountStanding(
      (t, n) =>
        reads = (t, n) :: reads
        val row = all.get((t, n))
        onRead()
        row
      ,
      () => generation,
      () => nanos
    )
    def advance(ms: Long): Unit = nanos += TimeUnit.MILLISECONDS.toNanos(ms)

    /** A session of `profile`, bound as a login binds it. */
    def open(
        profile: AuthenticatedProfile,
        scope: SessionScope,
        account: Option[String] = None
    ): SessionTokenStore.Session =
      val binding =
        standing.bind(account.getOrElse(profile.username), profile, scope, before = None)
      binding should not be empty
      SessionTokenStore.Session(profile, scope, Instant.EPOCH, binding = binding)

    /** Whether `s` holds now, with nothing remembered. */
    def holds(s: SessionTokenStore.Session): Boolean =
      standing.invalidateAll()
      standing.holds(s)

  private def profile(name: String, role: String = "admin", tenant: Option[String] = None) =
    AuthenticatedProfile(name, role, Set.empty, Map.empty, "database", tenant)

  private val alice      = AccountRow("u-alice", "admin", enabled = true, passwordHash = "h1")
  private val aliceKey   = (Some("acme"), "alice")
  private val aliceLogin = profile("alice", tenant = Some("acme"))
  private val acmeAdmin  = SessionScope(superuser = false, manageableTenants = Set("acme"))
  private val rootRow    = AccountRow("u-root", "admin", enabled = true, passwordHash = "r1")

  "a session" should "hold while its row is unchanged" in {
    val f = new Fixture(aliceKey -> alice)
    val s = f.open(aliceLogin, acmeAdmin)
    f.holds(s) shouldBe true
  }

  it should "end when its row is locked, and hold again once unlocked" in {
    val f = new Fixture(aliceKey -> alice)
    val s = f.open(aliceLogin, acmeAdmin)
    f.all = Map(aliceKey -> alice.copy(enabled = false))
    f.holds(s) shouldBe false
    f.all = Map(aliceKey -> alice)
    f.holds(s) shouldBe true
  }

  it should "end when its row changes password, changes kind, is deleted, or created again" in {
    val f = new Fixture(aliceKey -> alice)
    val s = f.open(aliceLogin, acmeAdmin)
    Seq(
      "password"  -> Map(aliceKey -> alice.copy(passwordHash = "h2")),
      "kind"      -> Map(aliceKey -> alice.copy(kind = "user")),
      "deleted"   -> Map.empty[Key, AccountRow],
      "recreated" -> Map(aliceKey -> alice.copy(id = "u-alice-2"))
    ).foreach { (what, rows) =>
      f.all = rows
      withClue(what)(f.holds(s) shouldBe false)
    }
  }

  it should "end when a regular user is promoted" in {
    val row = AccountRow("u-bob", "user", enabled = true, passwordHash = "b1")
    val key = (Some("acme"), "bob")
    val f   = new Fixture(key -> row)
    val s   = f.open(profile("bob", "user", Some("acme")), SessionScope.NoAccess)
    f.holds(s) shouldBe true
    f.all = Map(key -> row.copy(kind = "admin"))
    f.holds(s) shouldBe false
  }

  it should "never hold with no binding, or with a binding and no row to check" in {
    val f = new Fixture(aliceKey -> alice)
    val s = f.open(aliceLogin, acmeAdmin)
    f.holds(s.copy(binding = None)) shouldBe false
    // Neither a tenant nor a superuser: no row stands behind it.
    val nowhere = SessionTokenStore.Session(
      profile("alice"),
      SessionScope.NoAccess,
      Instant.EPOCH,
      binding = Some(SessionBinding("alice", "0123456789abcdef"))
    )
    f.holds(nowhere) shouldBe false
  }

  "a superuser's session" should "stand on the tenant-less row, not on a namesake's" in {
    val rootKey: Key = (None, "root")
    val f            = new Fixture(rootKey -> rootRow, (Some("acme"), "root") -> alice)
    val s            = f.open(profile("root"), SessionScope.Superuser)
    f.all = f.all + ((Some("acme"), "root") -> alice.copy(passwordHash = "other"))
    f.holds(s) shouldBe true
    f.all = f.all + (rootKey -> rootRow.copy(passwordHash = "r2"))
    f.holds(s) shouldBe false
  }

  "a session of an admin of several tenants" should "end when any of its rows changes" in {
    val globexKey: Key = (Some("globex"), "alice")
    val globexRow      = AccountRow("u-alice-g", "admin", enabled = true, passwordHash = "g1")
    val both           = SessionScope(superuser = false, manageableTenants = Set("acme", "globex"))
    val f              = new Fixture(aliceKey -> alice, globexKey -> globexRow)
    val s              = f.open(profile("alice"), both)
    f.holds(s) shouldBe true
    // A row of a third tenant under the same name, which that tenant's admin can create.
    f.all = f.all + ((Some("other"), "alice") -> alice.copy(id = "u-alice-o"))
    f.holds(s) shouldBe true
    f.all = Map(aliceKey -> alice, globexKey -> globexRow.copy(kind = "user"))
    f.holds(s) shouldBe false
    f.all = Map(aliceKey -> alice)
    f.holds(s) shouldBe false
  }

  "a session opened by a verified email" should "stand on the row of that email" in {
    val key: Key = (Some("acme"), "alice@acme.example")
    val f        = new Fixture(key -> alice)
    val s        = f.open(aliceLogin, acmeAdmin, account = Some("alice@acme.example"))
    s.binding.map(_.account) shouldBe Some("alice@acme.example")
    f.holds(s) shouldBe true
    f.all = Map(key -> alice.copy(enabled = false))
    f.holds(s) shouldBe false
  }

  "a login" should "bind nothing when a row is missing, locked or gives other rights" in {
    def bind(rows: (Key, AccountRow)*)(p: AuthenticatedProfile, scope: SessionScope) =
      new Fixture(rows*).standing.bind(p.username, p, scope, before = None)
    bind()(aliceLogin, acmeAdmin) shouldBe None
    bind(aliceKey -> alice.copy(enabled = false))(aliceLogin, acmeAdmin) shouldBe None
    // Demoted between the lookup of its grants and now.
    bind(aliceKey -> alice.copy(kind = "user"))(aliceLogin, acmeAdmin) shouldBe None
    val root = profile("root")
    bind((None, "root") -> rootRow.copy(kind = "user"))(root, SessionScope.Superuser) shouldBe None
    bind((None, "root") -> rootRow.copy(kind = "staff"))(root, SessionScope.Superuser) shouldBe None
    bind((None, "root") -> rootRow)(profile("root", "staff"), SessionScope.NoAccess) shouldBe None
    bind((None, "root") -> rootRow)(root, SessionScope.Superuser) should not be empty
  }

  it should "stand on the rows read before the password was checked" in {
    val f      = new Fixture(aliceKey -> alice)
    val before = f.standing.readNow("alice", Set(Some("acme")))
    // An admin resets the password while the old one is being checked.
    f.all = Map(aliceKey -> alice.copy(passwordHash = "h2"))
    val binding = f.standing.bind("alice", aliceLogin, acmeAdmin, Some(before))
    binding should not be empty
    val s = SessionTokenStore.Session(aliceLogin, acmeAdmin, Instant.EPOCH, binding = binding)
    f.holds(s) shouldBe false
  }

  it should "read again when what was read before covers other rows" in {
    val f      = new Fixture(aliceKey -> alice, (None, "alice") -> rootRow)
    val before = f.standing.readNow("alice", Set(None))
    val bound  = f.standing.bind("alice", aliceLogin, acmeAdmin, Some(before))
    bound shouldBe f.standing.bind("alice", aliceLogin, acmeAdmin, None)
    bound.map(_.standing) should not be before.digest
  }

  "an account's standing" should "be served from memory for 5 seconds, no longer" in {
    val f = new Fixture(aliceKey -> alice)
    val s = f.open(aliceLogin, acmeAdmin)
    f.reads = Nil
    f.standing.holds(s) shouldBe true
    f.reads should have size 1
    f.all = Map(aliceKey -> alice.copy(enabled = false))
    f.advance(4900)
    f.standing.holds(s) shouldBe true
    f.reads should have size 1
    f.advance(200)
    f.standing.holds(s) shouldBe false
  }

  it should "be dropped when the policy generation moves, and by invalidateAll" in {
    val f = new Fixture(aliceKey -> alice)
    val s = f.open(aliceLogin, acmeAdmin)
    f.standing.holds(s) shouldBe true
    f.all = Map(aliceKey -> alice.copy(enabled = false))
    f.generation += 1
    f.standing.holds(s) shouldBe false

    f.all = Map(aliceKey -> alice)
    f.standing.holds(s) shouldBe true
    f.all = Map(aliceKey -> alice.copy(passwordHash = "h2"))
    f.standing.invalidateAll()
    f.standing.holds(s) shouldBe false
  }

  it should "not be served when it was read across a change" in
    Seq[Fixture => Unit](_.generation += 1, _.standing.invalidateAll()).foreach { change =>
      val f = new Fixture(aliceKey -> alice)
      val s = f.open(aliceLogin, acmeAdmin)
      // The row is locked, and the lock announced, after it was read and before it is remembered.
      f.onRead = () =>
        f.onRead = () => ()
        f.all = Map(aliceKey -> alice.copy(enabled = false))
        change(f)
      f.standing.holds(s) shouldBe true
      f.standing.holds(s) shouldBe false
    }

  it should "be read again before a session is refused" in {
    val f   = new Fixture(aliceKey -> alice)
    val old = f.open(aliceLogin, acmeAdmin)
    f.standing.holds(old) shouldBe true
    // Changed by a peer this replica has not heard of; the user signs in again here at once.
    f.all = Map(aliceKey -> alice.copy(passwordHash = "h2"))
    val fresh = f.open(aliceLogin, acmeAdmin)
    f.standing.holds(fresh) shouldBe true
    f.standing.holds(old) shouldBe false
  }

  it should "throw when the rows cannot be read, whatever the session" in {
    val f = new Fixture(aliceKey -> alice)
    val s = f.open(aliceLogin, acmeAdmin)
    f.onRead = () => throw new java.sql.SQLException("control plane down")
    a[java.sql.SQLException] should be thrownBy f.standing.holds(s)
  }
