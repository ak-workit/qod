package ai.starlake.quack.mail

import ai.starlake.quack.SmtpConfig
import com.typesafe.scalalogging.LazyLogging
import jakarta.mail.internet.{InternetAddress, MimeMessage}
import jakarta.mail.{Address, Authenticator, Message, PasswordAuthentication, Session, Transport}

import java.util.Properties

/** Real SMTP sender backing account-lockout reset emails and the token expiry email. `send` never
  * throws -- every exception from session setup, message building, or `Transport.send` is caught
  * and folded into `Left(reason)` so a request thread can't be killed by a relay outage. Every
  * connect, read and write is bounded ([[SmtpMailSender.properties]]), so a relay that accepts and
  * never answers fails the send rather than holding its thread. A failure is logged, and answered,
  * with the recipient replaced ([[MailText.withoutAddress]]).
  */
final class SmtpMailSender(cfg: SmtpConfig) extends MailSender, LazyLogging:
  def send(to: String, subject: String, body: String): Either[String, Unit] =
    try
      val props = SmtpMailSender.properties(cfg)

      val session = cfg.user match
        case Some(u) =>
          val authenticator = new Authenticator:
            override def getPasswordAuthentication: PasswordAuthentication =
              new PasswordAuthentication(u, cfg.password.getOrElse(""))
          Session.getInstance(props, authenticator)
        case None =>
          Session.getInstance(props)

      val message = new MimeMessage(session)
      message.setFrom(new InternetAddress(cfg.from))
      message.setRecipients(
        Message.RecipientType.TO,
        InternetAddress.parse(to).asInstanceOf[Array[Address]]
      )
      message.setSubject(subject)
      message.setText(body)

      Transport.send(message)
      Right(())
    catch
      case e: Exception =>
        val reason =
          MailText.withoutAddress(Option(e.getMessage).getOrElse(e.getClass.getSimpleName), to)
        logger.warn(s"[SmtpMailSender] send failed: $reason")
        Left(reason)

object SmtpMailSender:

  /** Milliseconds a send waits to connect to the relay. */
  val ConnectTimeoutMs: Int = 10000

  /** Milliseconds a send waits on each read from, and each write to, the relay. */
  val IoTimeoutMs: Int = 30000

  /** The session properties of a send to `cfg`'s relay. Angus Mail waits forever on a connect, a
    * read or a write unless told otherwise, so each is bounded here.
    */
  def properties(cfg: SmtpConfig): Properties =
    val props = new Properties()
    props.put("mail.smtp.host", cfg.host.getOrElse(""))
    props.put("mail.smtp.port", cfg.port.toString)
    props.put("mail.smtp.starttls.enable", cfg.starttls.toString)
    props.put("mail.smtp.auth", cfg.user.isDefined.toString)
    props.put("mail.smtp.connectiontimeout", ConnectTimeoutMs.toString)
    props.put("mail.smtp.timeout", IoTimeoutMs.toString)
    props.put("mail.smtp.writetimeout", IoTimeoutMs.toString)
    props
