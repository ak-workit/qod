package ai.starlake.quack.ondemand.api

import ai.starlake.quack.ondemand.auth.TestAccounts.*
import ai.starlake.quack.edge.auth.AuthenticatedProfile
import ai.starlake.quack.ondemand.auth.{SessionScope, TokenRestriction}
import ai.starlake.quack.ondemand.state.{LiquibaseRunner, PatStore, UserStore}
import ai.starlake.quack.ondemand.state.testkit.TestPostgres
import ai.starlake.quack.ondemand.telemetry.testkit.RecordingTelemetryStore
import ai.starlake.quack.ondemand.telemetry.{AuditActions, AuditRecorder}
import cats.effect.unsafe.implicits.global
import org.scalatest.LoneElement.*
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import sttp.model.StatusCode

import java.util.concurrent.{CountDownLatch, TimeUnit}
import scala.concurrent.Await
import scala.concurrent.duration.*
import scala.util.Try

/** Revocation-that-also-kills contract on [[PatHandlers.revoke]]: a successful revoke passes the
  * FULL cascaded id set to the injected kill and broadcast functions, reports the local kill count,
  * and audits once with both counts; a failed revoke touches neither function. An admin's revoke
  * ([[PatHandlers.revokeForUser]]) does the same and its audit rows say so.
  */
class PatRevokeKillSpec extends AnyFlatSpec with Matchers:

  TestPostgres.dropStrayTestDatabases("qodprk")

  private def withFreshDb(test: (UserStore, PatStore) => Unit): Unit =
    TestPostgres.ensureReachable()
    val dbName = s"qodprk_test_${System.nanoTime()}"
    TestPostgres.psql("postgres", s"""CREATE DATABASE "$dbName"""")
    try
      val url = TestPostgres.dbUrl(dbName)
      new LiquibaseRunner(url, TestPostgres.pgUser, TestPostgres.pgPass).run()
      val users = new UserStore(url, TestPostgres.pgUser, TestPostgres.pgPass)
      val pats  = new PatStore(url, TestPostgres.pgUser, TestPostgres.pgPass, PatStore.NoCeiling)
      try test(users, pats)
      finally
        pats.close()
        users.close()
    finally Try(TestPostgres.dropDatabase(dbName))

  private def seedUser(users: UserStore): String =
    users.upsertUser(None, "alice", "pw", "admin")
    users.userIdOf(None, "alice").get

  it should "kill and broadcast the full cascaded id set and audit both counts" in
    withFreshDb { (users, pats) =>
      val uid           = seedUser(users)
      val (root, raw)   = pats.mint(uid, "root", TokenRestriction.Unrestricted, None, 0)
      val (child, _)    = pats.mint(uid, "child", TokenRestriction.Unrestricted, Some(root.id), 1)
      val (grand, _)    = pats.mint(uid, "grand", TokenRestriction.Unrestricted, Some(child.id), 2)
      val killedSets    = scala.collection.mutable.ListBuffer.empty[Set[String]]
      val broadcastSets = scala.collection.mutable.ListBuffer.empty[Set[String]]
      val auditStore    = new RecordingTelemetryStore
      val h             = new PatHandlers(
        pats,
        sessionOf = _ => None,
        userOf = (_, _) => None,
        userById = _ => None,
        audit = new AuditRecorder(auditStore, _ => None),
        killStatements = ids => {
          // The kill runs only after the cascade has committed -- see the load-bearing ordering
          // comment on PatHandlers.revoke.
          pats.findById(uid, child.id).get.revokedAt shouldNot be(empty)
          killedSets += ids
          2
        },
        broadcastKill = ids => { broadcastSets += ids; () }
      )
      val out = h.revoke(Some(raw), PatRevokeRequest(child.id)).unsafeRunSync()
      out shouldBe Right(PatRevokeResponse("ok", 2))
      killedSets.toList shouldBe List(Set(child.id, grand.id))
      broadcastSets.toList shouldBe List(Set(child.id, grand.id))
      val revokes = auditStore.events.filter(_.action == AuditActions.AuthPatRevoke)
      revokes.map(_.outcome) shouldBe List("ok")
      revokes.head.detail.get("revokedCount") shouldBe Some("2")
      revokes.head.detail.get("killedStatements") shouldBe Some("2")
      revokes.head.detail.get("killFailed") shouldBe Some("false")
      revokes.head.detail.get("broadcastFailed") shouldBe Some("false")
    }

  it should "neither kill nor broadcast on a failed revoke" in
    withFreshDb { (users, pats) =>
      val uid       = seedUser(users)
      val (_, raw)  = pats.mint(uid, "root", TokenRestriction.Unrestricted, None, 0)
      var killCalls = 0
      var castCalls = 0
      val h         = new PatHandlers(
        pats,
        sessionOf = _ => None,
        userOf = (_, _) => None,
        userById = _ => None,
        killStatements = _ => { killCalls += 1; 0 },
        broadcastKill = _ => castCalls += 1
      )
      val out = h.revoke(Some(raw), PatRevokeRequest("pat-does-not-exist")).unsafeRunSync()
      out.isLeft shouldBe true
      killCalls shouldBe 0
      castCalls shouldBe 0
    }

  it should "still answer ok and audit once when the kill and broadcast functions both throw" in
    withFreshDb { (users, pats) =>
      val uid         = seedUser(users)
      val (root, raw) = pats.mint(uid, "root", TokenRestriction.Unrestricted, None, 0)
      val (child, _)  = pats.mint(uid, "child", TokenRestriction.Unrestricted, Some(root.id), 1)
      val auditStore  = new RecordingTelemetryStore
      val h           = new PatHandlers(
        pats,
        sessionOf = _ => None,
        userOf = (_, _) => None,
        userById = _ => None,
        audit = new AuditRecorder(auditStore, _ => None),
        killStatements = _ => throw new RuntimeException("kill boom"),
        broadcastKill = _ => throw new RuntimeException("cast boom")
      )
      val out = h.revoke(Some(raw), PatRevokeRequest(child.id)).unsafeRunSync()
      out shouldBe Right(PatRevokeResponse("ok", 0))
      val revokes = auditStore.events.filter(_.action == AuditActions.AuthPatRevoke)
      revokes.map(_.outcome) shouldBe List("ok")
      revokes.head.detail.get("killedStatements") shouldBe Some("0")
      revokes.head.detail.get("killFailed") shouldBe Some("true")
      revokes.head.detail.get("broadcastFailed") shouldBe Some("true")
      pats.findById(uid, child.id).get.revokedAt shouldNot be(empty)
      pats.findById(uid, root.id).get.revokedAt shouldBe empty
    }

  it should "neither kill nor broadcast on an empty cascade and audit the denial" in
    withFreshDb { (users, pats) =>
      val uid         = seedUser(users)
      val (root, raw) = pats.mint(uid, "root", TokenRestriction.Unrestricted, None, 0)
      val (child, _)  = pats.mint(uid, "child", TokenRestriction.Unrestricted, Some(root.id), 1)
      val auditStore  = new RecordingTelemetryStore
      var killCalls   = 0
      var castCalls   = 0
      val h           = new PatHandlers(
        pats,
        sessionOf = _ => None,
        userOf = (_, _) => None,
        userById = _ => None,
        audit = new AuditRecorder(auditStore, _ => None),
        killStatements = _ => { killCalls += 1; 0 },
        broadcastKill = _ => castCalls += 1
      )
      h.revoke(Some(raw), PatRevokeRequest(child.id)).unsafeRunSync().isRight shouldBe true
      killCalls shouldBe 1
      castCalls shouldBe 1
      // The child is still in the caller's subtree (isInSubtree ignores revocation), but the
      // second revoke cascades over nothing.
      val out = h.revoke(Some(raw), PatRevokeRequest(child.id)).unsafeRunSync()
      out.left.map(_._1) shouldBe Left(StatusCode.NotFound)
      killCalls shouldBe 1
      castCalls shouldBe 1
      auditStore.events
        .filter(_.action == AuditActions.AuthPatRevoke)
        .map(_.outcome) shouldBe List("ok", "denied")
    }

  it should "kill here before a broadcast that the control plane does not answer" in
    withFreshDb { (users, pats) =>
      val uid         = seedUser(users)
      val (root, raw) = pats.mint(uid, "root", TokenRestriction.Unrestricted, None, 0)
      val (child, _)  = pats.mint(uid, "child", TokenRestriction.Unrestricted, Some(root.id), 1)
      val killed      = new CountDownLatch(1)
      val release     = new CountDownLatch(1)
      val h           = new PatHandlers(
        pats,
        sessionOf = _ => None,
        userOf = (_, _) => None,
        userById = _ => None,
        killStatements = _ => { killed.countDown(); 0 },
        broadcastKill = _ => { release.await(30, TimeUnit.SECONDS); () }
      )
      val running = h.revoke(Some(raw), PatRevokeRequest(child.id)).unsafeToFuture()
      try killed.await(10, TimeUnit.SECONDS) shouldBe true
      finally release.countDown()
      Await.result(running, 30.seconds).isRight shouldBe true
    }

  private val superuser: SessionScope.Resolver = _ => SessionScope.Superuser

  private def seedTenantUser(users: UserStore): String =
    users.upsertUser(Some("t-acme"), "bob", "pw", "user")
    users.userIdOf(Some("t-acme"), "bob").get

  it should "kill, broadcast and audit an admin's revoke as the admin's, in the user's tenant" in
    withFreshDb { (users, pats) =>
      val uid           = seedTenantUser(users)
      val (root, _)     = pats.mint(uid, "root", TokenRestriction.Unrestricted, None, 0)
      val (child, _)    = pats.mint(uid, "child", TokenRestriction.Unrestricted, Some(root.id), 1)
      val killedSets    = scala.collection.mutable.ListBuffer.empty[Set[String]]
      val broadcastSets = scala.collection.mutable.ListBuffer.empty[Set[String]]
      val auditStore    = new RecordingTelemetryStore
      val h             = new PatHandlers(
        pats,
        sessionOf = _ => None,
        userOf = (_, _) => None,
        audit = new AuditRecorder(auditStore, _ => None),
        killStatements = ids => { killedSets += ids; 2 },
        broadcastKill = ids => { broadcastSets += ids; () },
        userById = users.userById
      )
      val out = h.revokeForUser(UserPatRevokeRequest(uid, root.id), None)(superuser).unsafeRunSync()
      out shouldBe Right(PatRevokeResponse("ok", 2))
      killedSets.toList shouldBe List(Set(root.id, child.id))
      broadcastSets.toList shouldBe List(Set(root.id, child.id))
      val row = auditStore.events.filter(_.action == AuditActions.AuthPatRevoke).loneElement
      row.outcome shouldBe "ok"
      row.tenant shouldBe Some("t-acme")
      row.target shouldBe Some(root.id)
      row.detail should contain allOf (
        "by"           -> "admin",
        "user"         -> "bob",
        "revokedCount" -> "2"
      )
    }

  it should "answer one 404 to an admin for an unknown, another user's and a revoked id, and " +
    "record no pasted token" in withFreshDb { (users, pats) =>
      val uid        = seedTenantUser(users)
      val other      = seedUser(users)
      val (mine, _)  = pats.mint(uid, "mine", TokenRestriction.Unrestricted, None, 0)
      val (their, _) = pats.mint(other, "theirs", TokenRestriction.Unrestricted, None, 0)
      val auditStore = new RecordingTelemetryStore
      var killCalls  = 0
      val h          = new PatHandlers(
        pats,
        sessionOf = _ => None,
        userOf = (_, _) => None,
        audit = new AuditRecorder(auditStore, _ => None),
        killStatements = _ => { killCalls += 1; 0 },
        userById = users.userById
      )
      def revoke(userId: String, id: String) =
        h.revokeForUser(UserPatRevokeRequest(userId, id), None)(superuser).unsafeRunSync()
      revoke(uid, mine.id).isRight shouldBe true
      val pasted  = PatStore.TokenPrefix + "pasted-secret"
      val refused = List(s"pat-${"0" * 32}", their.id, mine.id, pasted).map(revoke(uid, _))
      refused.distinct.loneElement.left.map((code, e) => (code, e.error)) shouldBe
        Left((StatusCode.NotFound, "not_found"))
      revoke("u-nobody", mine.id).left.map(_._2.message) shouldBe Left("user not found")
      killCalls shouldBe 1
      pats.findById(other, their.id).get.revokedAt shouldBe empty
      val denied = auditStore.events.filter(_.outcome == "denied")
      denied.map(_.target) shouldBe List(
        Some(s"pat-${"0" * 32}"),
        Some(their.id),
        Some(mine.id),
        None,
        Some(mine.id)
      )
      denied.foreach(_.detail.get("by") shouldBe Some("admin"))
      auditStore.events.mkString should not include "pasted-secret"
    }

  /** What an owner's refused `revoke` and `delete` leave in the audit log, as `caller` makes them
    * for each of `ids`: the targets, in order, revokes first.
    */
  private def refusedTargets(
      users: UserStore,
      pats: PatStore,
      caller: SessionTokenStore => String,
      ids: List[String]
  ): (List[Option[String]], String) =
    val auditStore = new RecordingTelemetryStore
    val sessions   = new SessionTokenStore()
    val h          = new PatHandlers(
      pats,
      sessionOf = sessions.get,
      userOf = (tenant, username) => users.userIdOf(tenant, username).flatMap(users.userById),
      userById = _ => None,
      audit = new AuditRecorder(auditStore, _ => None)
    )
    val token = Some(caller(sessions))
    ids.foreach(id =>
      h.revoke(token, PatRevokeRequest(id)).unsafeRunSync().left.map(_._1) shouldBe
        Left(StatusCode.NotFound)
    )
    ids.foreach(id =>
      h.delete(token, PatDeleteRequest(id)).unsafeRunSync().left.map(_._1) shouldBe
        Left(StatusCode.NotFound)
    )
    auditStore.events.map(_.outcome).distinct.loneElement shouldBe "denied"
    (auditStore.events.map(_.target).toList, auditStore.events.mkString)

  it should "record no pasted token when a session's own revoke or delete is refused" in
    withFreshDb { (users, pats) =>
      seedUser(users)
      val unknown         = s"pat-${"0" * 32}"
      val (targets, rows) = refusedTargets(
        users,
        pats,
        _.mintFor(
          AuthenticatedProfile("alice", "admin", Set.empty, Map.empty, "db"),
          SessionScope.Superuser
        ),
        List(unknown, PatStore.TokenPrefix + "pasted-secret")
      )
      targets shouldBe List(Some(unknown), None, Some(unknown), None)
      rows should not include "pasted-secret"
    }

  it should "record no pasted token when a token's own revoke or delete is refused" in
    withFreshDb { (users, pats) =>
      val uid             = seedUser(users)
      val (root, raw)     = pats.mint(uid, "root", TokenRestriction.Unrestricted, None, 0)
      val (targets, rows) = refusedTargets(users, pats, _ => raw, List(root.id, raw))
      targets shouldBe List(Some(root.id), None, Some(root.id), None)
      rows should not include raw
    }
