package ai.starlake.quack.edge.authz

import ai.starlake.quack.model.{PoolKey, Role, RunningNode}
import ai.starlake.quack.ondemand.rbac.EffectiveSet
import ai.starlake.quack.ondemand.state.RbacUser
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.file.{Files, Paths}
import java.time.Instant
import scala.jdk.CollectionConverters.*

/** The marker that ends a refusal of the node's parse screen: the golden value qod-node's
  * authz_test computes too (native/qod-node/tests/golden/refused-marker-v1.txt), and what
  * [[NodeKeys.marksRefused]] honors.
  */
class RefusedMarkerSpec extends AnyFlatSpec with Matchers:

  private def golden(key: String): String =
    Files
      .readAllLines(Paths.get("native/qod-node/tests/golden/refused-marker-v1.txt"))
      .asScala
      .collectFirst { case l if l.startsWith(s"$key=") => l.drop(key.length + 1) }
      .get

  private val Secret = "qod-golden-node-key-secret-0123456789"
  private val Node   = "quack-acme-db-bi-1"
  private val Other  = "quack-acme-db-bi-2"
  private val Pool   = PoolKey("acme", "acme_lake", "bi")
  private val User   =
    EffectiveSet(RbacUser("u-1", Some("acme"), "alice", "user"), Nil, Nil, Nil, Nil)
  private val Superuser =
    EffectiveSet(RbacUser("u-0", None, "root", "admin"), Nil, Nil, Nil, Nil)

  private val Text =
    "Invalid Input Error: Authorization callback failed: Permission Error: QoD: catalog x is reserved"

  private def node(id: String) =
    RunningNode(id, Pool, Role.Dual, "127.0.0.1", 21900, "tok", None, None, Instant.EPOCH)

  private val keys = new NodeKeys(
    Secret,
    "http://127.0.0.1:20901",
    versions = PolicyVersions.zero,
    readOnlyCatalogs = ReadOnlyCatalogs.none
  )

  "NodeHandles.refusedMarker" should "produce exactly the golden marker qod-node appends" in {
    val key    = NodeHandles.nodeKey(Secret, Node)
    val marker = NodeHandles.refusedMarker(key, golden("nonce"))
    NodeHandles.nodeKeyHex(Secret, Node) shouldBe golden("key")
    marker shouldBe golden("marker")
    NodeHandles.refusedMarkers(s"x$marker y") shouldBe
      List((golden("nonce"), NodeHandles.refusedMac(key, golden("nonce"))))
  }

  "NodeHandles.withoutMarkers" should "drop both kinds, and nothing else" in {
    val key  = NodeHandles.nodeKey(Secret, Node)
    val n    = golden("nonce")
    val both = NodeHandles.unavailableMarker(key, n) + NodeHandles.refusedMarker(key, n)
    NodeHandles.withoutMarkers(Text + both) shouldBe Text
    val quoted = s"$Text (qod-refused by hand)"
    NodeHandles.withoutMarkers(quoted) shouldBe quoted
  }

  "NodeKeys.marksRefused" should "honor only a marker minted for this statement under this node's key" in {
    val statement = NodePrincipal.of(Some(User), Pool, DecidePurpose.Live)
    val n         = keys.mint(node(Node), statement).nonce
    val marker    = NodeHandles.refusedMarker(keys.key(Node), n)
    keys.marksRefused(Node, statement, Text + marker) shouldBe true
    // Unmarked, a wrong MAC, another node's key, another node.
    keys.marksRefused(Node, statement, Text) shouldBe false
    keys.marksRefused(Node, statement, s"$Text (qod-refused $n.${"0" * 64})") shouldBe false
    keys.marksRefused(
      Node,
      statement,
      Text + NodeHandles.refusedMarker(keys.key(Other), n)
    ) shouldBe false
    keys.marksRefused(Other, statement, Text + marker) shouldBe false
    // Replayed in a later statement of the same user.
    val next = NodePrincipal.of(Some(User), Pool, DecidePurpose.Live)
    keys.mint(node(Node), next)
    keys.marksRefused(Node, next, Text + marker) shouldBe false
  }

  it should "tell the two markers apart, even with the MAC of one under the word of the other" in {
    val statement = NodePrincipal.of(Some(User), Pool, DecidePurpose.Live)
    val n         = keys.mint(node(Node), statement).nonce
    val key       = keys.key(Node)
    keys.marksRefused(
      Node,
      statement,
      Text + NodeHandles.unavailableMarker(key, n)
    ) shouldBe false
    keys.marksUnavailable(Node, statement, Text + NodeHandles.refusedMarker(key, n)) shouldBe false
    keys.marksRefused(
      Node,
      statement,
      s"$Text (qod-refused $n.${NodeHandles.unavailableMac(key, n)})"
    ) shouldBe false
  }

  it should "honor a superuser's: the screen refuses it a reserved catalog" in {
    val root = NodePrincipal.of(Some(Superuser), Pool, DecidePurpose.Live)
    root.superuser shouldBe true
    val n = keys.mint(node(Node), root).nonce
    keys.marksRefused(Node, root, Text + NodeHandles.refusedMarker(keys.key(Node), n)) shouldBe true
  }
