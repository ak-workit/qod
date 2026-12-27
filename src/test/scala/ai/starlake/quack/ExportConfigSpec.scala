package ai.starlake.quack

import ai.starlake.quack.boot.BootPreflight
import ai.starlake.quack.ondemand.api.ConfigRegistry
import com.typesafe.config.{ConfigFactory, ConfigResolveOptions}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import pureconfig.ConfigSource

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

class ExportConfigSpec extends AnyFlatSpec with Matchers:
  import Main.given

  private def load(env: Map[String, String] = Map.empty): ManagerConfig =
    val overlay = ConfigFactory.parseString(env.map((k, v) => s"$k = \"$v\"").mkString("\n"))
    val conf    = overlay
      .withFallback(ConfigFactory.parseResources("application.conf"))
      .resolve(ConfigResolveOptions.noSystem())
    ConfigSource.fromConfig(conf).at("quack-on-demand").loadOrThrow[ManagerConfig]

  "queryExport" should "be off by default with the spec's limits" in {
    val c = load().queryExport
    c.enabled shouldBe false
    c.maxBytes shouldBe 536870912L
    c.maxConcurrent shouldBe 4
    c.maxLinkSec shouldBe 3600
    c.tempDir shouldBe ""
    c.tempRoot shouldBe System.getProperty("java.io.tmpdir")
  }

  it should "read its environment variables" in {
    val c = load(
      Map(
        "QOD_EXPORT_ENABLED"        -> "true",
        "QOD_EXPORT_MAX_BYTES"      -> "1048576",
        "QOD_EXPORT_MAX_CONCURRENT" -> "2",
        "QOD_EXPORT_MAX_LINK_SEC"   -> "0",
        "QOD_EXPORT_TEMP_DIR"       -> "/var/lib/qod/export-tmp"
      )
    ).queryExport
    (c.enabled, c.maxBytes, c.maxConcurrent, c.maxLinkSec) shouldBe (true, 1048576L, 2, 0)
    c.tempRoot shouldBe "/var/lib/qod/export-tmp"
  }

  it should "register every setting under its variable" in {
    val vars = ConfigRegistry
      .collect(List("quack-on-demand" -> classOf[ManagerConfig]))
      .filter(_.path.startsWith("quack-on-demand.queryExport."))
      .map(e => e.path -> e.envVar)
      .toMap
    vars shouldBe Map(
      "quack-on-demand.queryExport.enabled"       -> "QOD_EXPORT_ENABLED",
      "quack-on-demand.queryExport.maxBytes"      -> "QOD_EXPORT_MAX_BYTES",
      "quack-on-demand.queryExport.maxConcurrent" -> "QOD_EXPORT_MAX_CONCURRENT",
      "quack-on-demand.queryExport.maxLinkSec"    -> "QOD_EXPORT_MAX_LINK_SEC",
      "quack-on-demand.queryExport.tempDir"       -> "QOD_EXPORT_TEMP_DIR"
    )
  }

  "checkExport" should "accept the defaults and refuse values outside their ranges" in {
    BootPreflight.checkExport(ExportConfig()) shouldBe Right(())
    BootPreflight.checkExport(ExportConfig(maxBytes = 1024)).isLeft shouldBe true
    BootPreflight
      .checkExport(ExportConfig(maxBytes = ExportConfig.MaxObjectBytes + 1))
      .isLeft shouldBe true
    BootPreflight.checkExport(ExportConfig(maxConcurrent = 0)).isLeft shouldBe true
    BootPreflight.checkExport(ExportConfig(maxConcurrent = 65)).isLeft shouldBe true
    BootPreflight.checkExport(ExportConfig(maxLinkSec = -1)).isLeft shouldBe true
    BootPreflight.checkExport(ExportConfig(maxLinkSec = 604801)).isLeft shouldBe true
    BootPreflight.checkExport(ExportConfig(maxBytes = 1024)).left.toOption.get should include(
      "QOD_EXPORT_MAX_BYTES"
    )
  }

  it should "refuse, with exports on, a temporary folder they could not write in" in {
    def check(dir: String, enabled: Boolean = true) =
      BootPreflight.checkExport(ExportConfig(enabled = enabled, tempDir = dir))

    val dir = Files.createTempDirectory("export-config-spec")
    try
      check("") shouldBe Right(())
      check(dir.toString) shouldBe Right(())
      val missing = dir.resolve("missing")
      val file    = Files.createFile(dir.resolve("file"))
      List(missing.toString, file.toString, "relative/folder").foreach { bad =>
        val refusal = check(bad).left.getOrElse(fail(s"'$bad' was accepted"))
        refusal should include("QOD_EXPORT_TEMP_DIR")
        refusal should include(s"'$bad'")
        // Off, no export writes anything.
        check(bad, enabled = false) shouldBe Right(())
      }
      Files.exists(missing) shouldBe false
      if Files.getFileStore(dir).supportsFileAttributeView("posix") then
        val readOnly = Files.createDirectory(dir.resolve("read-only"))
        Files.setPosixFilePermissions(readOnly, PosixFilePermissions.fromString("r-xr-xr-x"))
        check(readOnly.toString).isLeft shouldBe true
    finally
      val tree = Files.walk(dir)
      try tree.sorted(java.util.Comparator.reverseOrder()).forEach(p => Files.delete(p))
      finally tree.close()
  }
