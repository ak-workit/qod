package ai.starlake.quack.ondemand.branch

import ai.starlake.quack.edge.adapter.NodeLoadTracker
import ai.starlake.quack.model.{Tenant, TenantDbKind}
import ai.starlake.quack.ondemand.PoolSupervisor
import ai.starlake.quack.ondemand.runtime.testkit.StubQuackBackend
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** The merge node runs in an empty directory of its own (spawn-quack-node.sh), so the branch
  * catalog it attaches must name an absolute data path: a relative one would resolve inside that
  * directory. DuckLake recorded the relative spelling, hence the override.
  */
class MergeNodeDataPathSpec extends AnyFlatSpec with Matchers:

  private def fresh(
      dataPath: String,
      extra: Map[String, String] = Map.empty
  ): PoolSupervisor =
    val sup =
      new PoolSupervisor(new StubQuackBackend, new NodeLoadTracker, new InMemoryControlPlaneStore())
    sup.createTenant(Tenant("acme")).unsafeRunSync()
    val created = sup
      .createTenantDb(
        "acme",
        "lake",
        TenantDbKind.DuckLake,
        Map(
          "pgHost"     -> "h",
          "pgPort"     -> "5432",
          "pgUser"     -> "u",
          "pgPassword" -> "p",
          "schemaName" -> "main"
        ) ++ extra,
        dataPath = dataPath,
        writerTrusted = true
      )
      .unsafeRunSync()
    withClue(created)(created.isRight shouldBe true)
    sup

  "mergeNodeSpec" should "attach a relative branch prefix by its absolute path, overriding" in {
    val sql = fresh("./ducklake/lake")
      .mergeNodeSpec("acme", "acme_lake", "acme_lake__br_ab12cd34", "./ducklake/lake__br_ab12cd34/")
      .get
      .extraSetupSql
    val abs = java.nio.file.Paths.get("ducklake/lake__br_ab12cd34").toAbsolutePath.toString
    sql should include(s"DATA_PATH '$abs/', READ_ONLY, OVERRIDE_DATA_PATH true,")
  }

  it should "leave an absolute branch prefix as is, with no override" in {
    val sql = fresh("/var/lake")
      .mergeNodeSpec("acme", "acme_lake", "acme_lake__br_ab12cd34", "/var/lake__br_ab12cd34/")
      .get
      .extraSetupSql
    sql should include("DATA_PATH '/var/lake__br_ab12cd34/', READ_ONLY,")
    sql should not include "OVERRIDE_DATA_PATH"
  }

  it should "attach the branch by its own metadata schema, and name none without one" in {
    def branchSql(parent: Map[String, String], branch: Option[String]) =
      val sup = fresh("/var/lake", parent)
      val row = sup.findTenantDb("acme", "acme_lake").get
      sup
        .registerBranchTenantDb(
          row.copy(
            id = "td-branch",
            name = "acme_lake__br_ab12cd34",
            metastore = branch.fold(row.metastore - "metadataSchema")(
              row.metastore.updated("metadataSchema", _)
            ),
            dataPath = "/var/lake__br_ab12cd34/",
            branchOf = Some(row.id)
          )
        )
        .isRight shouldBe true
      sup
        .mergeNodeSpec("acme", "acme_lake", "acme_lake__br_ab12cd34", "/var/lake__br_ab12cd34/")
        .get
        .extraSetupSql
    val parent = Map("metadataSchema" -> "lake_metadata")
    branchSql(parent, Some("branch_metadata")) should
      include("READ_ONLY, METADATA_SCHEMA 'branch_metadata', CREATE_IF_NOT_EXISTS false,")
    // Cloned from public before the parent named a schema.
    branchSql(parent, None) should not include "METADATA_SCHEMA"
  }
