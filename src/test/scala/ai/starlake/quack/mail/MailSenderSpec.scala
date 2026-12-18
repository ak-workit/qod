package ai.starlake.quack.mail

import ai.starlake.quack.SmtpConfig
import ai.starlake.quack.ondemand.runtime.testkit.LogCapture
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.io.{BufferedReader, InputStreamReader, OutputStreamWriter, PrintWriter}
import java.net.{InetAddress, ServerSocket}
import java.nio.charset.StandardCharsets

class MailSenderSpec extends AnyFlatSpec with Matchers:
  "LogMailSender" should "return Right and not throw" in {
    new LogMailSender().send("a@x.io", "subj", "body") shouldBe Right(())
  }

  "SmtpMailSender" should "return Left when the host is unreachable, not throw" in {
    val cfg =
      SmtpConfig(host = Some("127.0.0.1"), port = 1, user = None, password = None, from = "no@x.io")
    new SmtpMailSender(cfg).send("a@x.io", "subj", "body").isLeft shouldBe true
  }

  /** A relay on loopback for one session: it accepts the envelope and the message, then refuses the
    * message quoting the recipient in capitals, as relays do. Answers its port.
    */
  private def refusingRelay(): Int =
    val server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress)
    server.setSoTimeout(10000)
    val relay = new Thread(() =>
      try
        val s = server.accept()
        try
          s.setSoTimeout(10000)
          val in = new BufferedReader(
            new InputStreamReader(s.getInputStream, StandardCharsets.US_ASCII)
          )
          val out = new PrintWriter(
            new OutputStreamWriter(s.getOutputStream, StandardCharsets.US_ASCII)
          )
          def say(line: String): Unit =
            out.print(line + "\r\n")
            out.flush()
          say("220 relay")
          var inData = false
          var line   = in.readLine()
          while line != null do
            if inData then
              if line == "." then
                inData = false
                say("554 5.7.1 message to <A@X.IO> refused")
              line = in.readLine()
            else
              line.take(4).toUpperCase match
                case "EHLO" | "HELO" => say("250 relay"); line = in.readLine()
                case "DATA"          => inData = true; say("354 go on"); line = in.readLine()
                case "QUIT"          => say("221 bye"); line = null
                case _               => say("250 ok"); line = in.readLine()
        finally s.close()
      catch case _: java.io.IOException => ()
      finally server.close()
    )
    relay.setDaemon(true)
    relay.start()
    server.getLocalPort

  it should "keep the recipient out of its log and its reason when a relay quotes it" in {
    val cfg = SmtpConfig(
      host = Some("127.0.0.1"),
      port = refusingRelay(),
      user = None,
      password = None,
      from = "no@x.io",
      starttls = false
    )
    val (result, events) = LogCapture.logged(classOf[SmtpMailSender].getName)(
      new SmtpMailSender(cfg).send("a@x.io", "subj", "body")
    )
    result.isLeft shouldBe true
    result.left.toOption.get.toLowerCase should not include "a@x.io"
    result.left.toOption.get should include("<address>")
    events should not be empty
    events.map(_.getFormattedMessage.toLowerCase).foreach(_ should not include "a@x.io")
  }

  it should "bound every connect, read and write, beside its relay settings" in {
    val props = SmtpMailSender.properties(
      SmtpConfig(host = Some("relay.example.com"), port = 2525, user = Some("u"), starttls = false)
    )
    props.getProperty("mail.smtp.host") shouldBe "relay.example.com"
    props.getProperty("mail.smtp.port") shouldBe "2525"
    props.getProperty("mail.smtp.starttls.enable") shouldBe "false"
    props.getProperty("mail.smtp.auth") shouldBe "true"
    props.getProperty("mail.smtp.connectiontimeout") shouldBe "10000"
    props.getProperty("mail.smtp.timeout") shouldBe "30000"
    props.getProperty("mail.smtp.writetimeout") shouldBe "30000"
    SmtpMailSender.properties(SmtpConfig()).getProperty("mail.smtp.auth") shouldBe "false"
  }

  "MailText.withoutAddress" should "hide the address in a failed send's reason, in any case" in {
    MailText.withoutAddress(
      "550 <A@X.io>: recipient rejected; a@x.io unknown",
      "a@x.io"
    ) shouldBe "550 <<address>>: recipient rejected; <address> unknown"
    MailText.withoutAddress("smtp down", "a@x.io") shouldBe "smtp down"
    MailText.withoutAddress("smtp down", "") shouldBe "smtp down"
  }
