package ai.starlake.quack

import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import java.util.concurrent.TimeUnit

import cats.effect.{ExitCode, IO}
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/** A boot refusal ends the process. The boot runs inside the IOApp's main fiber, where a
  * `System.exit` deadlocks: cats-effect's shutdown hook waits, with no bound, for that fiber to
  * cancel, while the fiber waits in `System.exit` for the hooks to finish. Such a manager printed
  * its refusal and kept running, ignored SIGTERM (the second `System.exit` waits for the first) and
  * took a SIGKILL to stop.
  */
class MainBootRefusalExitSpec extends AnyFlatSpec with Matchers:

  private def freePort(): Int =
    val s = new ServerSocket(0)
    try s.getLocalPort
    finally s.close()

  "Main.exitOnRefusal" should "answer a refusal thrown while the boot builds its IO with exit code 1" in {
    Main
      .exitOnRefusal(throw Main.BootRefused("refused"))
      .unsafeRunSync() shouldBe ExitCode.Error
  }

  it should "let any other failure through" in {
    val boom = new IllegalStateException("boom")
    Main.exitOnRefusal(IO.raiseError(boom)).attempt.unsafeRunSync() shouldBe Left(boom)
  }

  "Main" should "exit with code 1 when the control plane's Postgres is unreachable" in {
    val pgPort   = freePort() // closed again: every connection to it is refused
    val restPort = freePort()
    val java     = Paths.get(System.getProperty("java.home"), "bin", "java").toString
    val out      = Files.createTempFile("qod-boot-refusal", ".log")
    val pb       = new ProcessBuilder(
      java,
      "--add-opens=java.base/java.nio=ALL-UNNAMED",
      "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED",
      "--sun-misc-unsafe-memory-access=allow",
      "-Darrow.allocation.manager.type=Unsafe",
      "-cp",
      System.getProperty("java.class.path"),
      Main.getClass.getName.stripSuffix("$")
    ).redirectErrorStream(true).redirectOutput(out.toFile)
    val env = pb.environment()
    // Only DUCKDB_CACHE_DIR (the native client's libduckdb) is kept from this JVM's settings. The
    // fleet runtime starts no node on this host, so the child needs no qod-node to reach the
    // Postgres preflight.
    env.keySet.removeIf(k => k.startsWith("QOD_") || k.startsWith("PROXY_"))
    env.put("QOD_PG_HOST", "127.0.0.1")
    env.put("QOD_PG_PORT", pgPort.toString)
    env.put("QOD_ON_DEMAND_PORT", restPort.toString)
    env.put("QOD_RUNTIME_TYPE", "fleet")
    env.put("QOD_FLEET_JOIN_TOKEN", "boot-refusal-spec")
    env.put("QOD_INTERNAL_URL", s"http://127.0.0.1:${restPort + 1}")
    val proc = pb.start()
    try
      val finished = proc.waitFor(90, TimeUnit.SECONDS)
      if !finished then proc.destroyForcibly().waitFor(10, TimeUnit.SECONDS)
      val log = new String(Files.readAllBytes(out), StandardCharsets.UTF_8)
      withClue(s"child JVM output:\n$log\n") {
        log should include("Postgres is NOT reachable; refusing to start.")
        finished shouldBe true
        proc.exitValue() shouldBe 1
        log should not include "\tat "
      }
    finally
      proc.destroyForcibly()
      Files.deleteIfExists(out)
  }
