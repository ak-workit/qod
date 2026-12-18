package ai.starlake.quack.mail

import java.util.regex.{Matcher, Pattern}

/** Text about a send that may be logged. */
object MailText:

  /** `reason` with every spelling of `address` (case ignored) replaced by `<address>`: what a
    * failed send may log or answer, as a relay's refusal often quotes the recipient.
    */
  def withoutAddress(reason: String, address: String): String =
    if address.isEmpty then reason
    else
      Pattern
        .compile(Pattern.quote(address), Pattern.CASE_INSENSITIVE)
        .matcher(reason)
        .replaceAll(Matcher.quoteReplacement("<address>"))
