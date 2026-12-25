package ai.starlake.quack.cli

import ai.starlake.quack.ManagerConfig
import ai.starlake.quack.Main.given
import ai.starlake.quack.boot.EmbeddedDataFolder
import ai.starlake.quack.boot.EmbeddedMigration.Outcome
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import pureconfig.ConfigSource

import java.io.{ByteArrayOutputStream, PrintStream}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}

class EmbeddedMigrateCliSpec extends AnyFlatSpec with Matchers:

  private val root = Files.createTempDirectory("qod-migrate-cli")

  private def config(): ManagerConfig =
    val loaded = ConfigSource.default.at("quack-on-demand").loadOrThrow[ManagerConfig]
    loaded.copy(embeddedPostgres = loaded.embeddedPostgres.copy(dataDir = root.toString))

  private def run(args: String*)(
      migrate: (EmbeddedDataFolder, Option[Path]) => Outcome
  ): (Int, String) =
    val err  = new ByteArrayOutputStream()
    val code = EmbeddedMigrateCli.runWith(
      args.toList,
      new PrintStream(err, true, "UTF-8"),
      () => config(),
      migrate
    )
    (code, err.toString(StandardCharsets.UTF_8))

  "embedded-postgres migrate" should "work on the configured folder with the given programs" in:
    var seen = List.empty[(Path, Int, Option[Path])]
    def ready(f: EmbeddedDataFolder, bin: Option[Path]): Outcome =
      seen = seen :+ (f.root, f.major, bin)
      Outcome.Ready
    run("migrate")(ready) shouldBe (0, "")
    run("migrate", "--pg14-bin", "/pg/bin")(ready) shouldBe (0, "")
    seen shouldBe List((root, 18, None), (root, 18, Some(Path.of("/pg/bin"))))

  it should "refuse anything else with its usage, and never start a manager" in:
    def never(f: EmbeddedDataFolder, bin: Option[Path]): Outcome = fail("must not run")
    List(Nil, List("up"), List("migrate", "--pg14-bin"), List("migrate", "x")).foreach { args =>
      val (code, said) = run(args*)(never)
      code shouldBe 1
      said should startWith("usage:")
    }

  it should "tell a refusal from a copy that failed" in:
    run("migrate")((_, _) => Outcome.Refused("why")) shouldBe (
      1,
      s"error: why${System.lineSeparator}"
    )
    Files.createDirectories(root.resolve("pgdata"))
    val (code, said) = run("migrate")((_, _) => Outcome.Failed("why"))
    code shouldBe 2
    said should include("could not be moved to PostgreSQL 18: why")
    said should include("the previous QoD release still runs on it")

  it should "say in one line what it cannot read" in:
    val (code, said) = run("migrate")((_, _) => throw new java.io.IOException("denied"))
    (code, said.trim) shouldBe (1, "error: denied")
