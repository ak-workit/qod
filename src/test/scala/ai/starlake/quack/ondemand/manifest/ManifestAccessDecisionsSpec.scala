package ai.starlake.quack.ondemand.manifest

import ai.starlake.quack.model.Tenant
import ai.starlake.quack.ondemand.state.InMemoryControlPlaneStore
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.time.Instant

class ManifestAccessDecisionsSpec extends AnyFlatSpec with Matchers:

  /** Three tenants, one of each setting. */
  private def source(): InMemoryControlPlaneStore =
    val s = new InMemoryControlPlaneStore()
    List("on_co", "off_co", "plain").foreach(t => s.upsertTenant(Tenant(id = t, displayName = t)))
    s.updateTenantAccessDecisions("on_co", Some(true))
    s.updateTenantAccessDecisions("off_co", Some(false))
    s

  private val Stored = Map("on_co" -> Some(true), "off_co" -> Some(false), "plain" -> None)

  private def stored(s: InMemoryControlPlaneStore) =
    s.listTenants().map(t => t.id -> t.accessDecisions).toMap

  private def exported(s: InMemoryControlPlaneStore): ConfigManifest =
    ManifestExporter
      .build(s, Instant.parse("2026-12-17T00:00:00Z"), "test", "test")
      .fold(e => fail(e.message), identity)

  private def importInto(s: InMemoryControlPlaneStore, m: ConfigManifest) =
    ManifestImporter.apply(m, s, requireEncryption = false)

  private def all(m: ConfigManifest, mode: Option[String]) =
    m.copy(tenants = m.tenants.map(_.copy(accessDecisions = mode)))

  "export" should "always write the setting" in {
    exported(source()).tenants.map(t => t.name -> t.accessDecisions).toMap shouldBe
      Map("on_co" -> Some("on"), "off_co" -> Some("off"), "plain" -> Some("default"))
  }

  "import" should "round-trip the settings into a fresh store" in {
    val dst = new InMemoryControlPlaneStore()
    importInto(dst, exported(source())) shouldBe Right(())
    stored(dst) shouldBe Stored
  }

  it should "read an unquoted on or off in YAML text as that word" in
    List("on", "off").foreach { word =>
      io.circe.yaml.v12.parser
        .parse(s"name: acme\naccessDecisions: $word")
        .flatMap(_.hcursor.get[String]("accessDecisions")) shouldBe Right(word)
      val yaml = io.circe.yaml.v12.Printer.builder
        .withDropNullKeys(true)
        .build()
        .pretty(io.circe.syntax.EncoderOps(exported(source())).asJson)
      val edited = yaml.replaceAll("accessDecisions: '?\\w+'?", s"accessDecisions: $word")
      val dst    = new InMemoryControlPlaneStore()
      io.circe.yaml.v12.parser.parse(edited).flatMap(_.as[ConfigManifest]) match
        case Right(m) => importInto(dst, m) shouldBe Right(())
        case Left(e)  => fail(e.getMessage)
      stored(dst).values.toSet shouldBe Set(Some(word == "on"))
    }

  it should "keep the stored settings when a manifest has no field" in {
    val s = source()
    importInto(s, all(exported(s), None)) shouldBe Right(())
    stored(s) shouldBe Stored
  }

  it should "go back to the server default on default" in {
    val s = source()
    importInto(s, all(exported(s), Some("default"))) shouldBe Right(())
    stored(s).values.toSet shouldBe Set(None)
  }

  it should "refuse another word, naming the tenant, writing nothing" in {
    val s = source()
    importInto(s, all(exported(s), Some("yes"))).left.toOption.get.mkString should
      include("tenant 'on_co': accessDecisions")
    stored(s) shouldBe Stored
  }
