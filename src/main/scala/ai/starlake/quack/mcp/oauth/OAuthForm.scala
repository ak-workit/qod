package ai.starlake.quack.mcp.oauth

import java.nio.ByteBuffer
import java.nio.charset.{CodingErrorAction, StandardCharsets}
import scala.util.Try

/** The parameters of an `application/x-www-form-urlencoded` body, read strictly: an endpoint that
  * takes no credential reads only what it can read in one unambiguous way. A parameter with no
  * value counts as left out (RFC 6749 3.1), a parameter sent twice is refused whatever its values
  * (RFC 6749 3.1), and so is anything that is not printable ASCII on the wire, a broken escape,
  * bytes that are no UTF-8, a decoded control character and a pair with no name.
  */
object OAuthForm:

  /** More than any request of the token or revocation endpoint sends. */
  val MaxParams: Int = 32

  enum Refusal:
    case Malformed, Duplicate, TooMany

  def parse(body: Array[Byte]): Either[Refusal, Map[String, String]] =
    if body.exists(b => b < 0x20 || b == 0x7f) then Left(Refusal.Malformed)
    else
      val text  = new String(body, StandardCharsets.US_ASCII)
      val pairs = text.split("&", -1).toList.filter(_.nonEmpty)
      if pairs.size > MaxParams then Left(Refusal.TooMany)
      else
        pairs
          .foldLeft[Either[Refusal, (Set[String], Map[String, String])]](
            Right((Set.empty, Map.empty))
          ) { (acc, pair) =>
            acc.flatMap { (names, values) =>
              val (rawName, rawValue) = pair.indexOf('=') match
                case -1 => (pair, "")
                case i  => (pair.take(i), pair.drop(i + 1))
              (decode(rawName), decode(rawValue)) match
                case (Some(name), Some(value)) if name.nonEmpty =>
                  if names.contains(name) then Left(Refusal.Duplicate)
                  else if value.isEmpty then Right((names + name, values))
                  else Right((names + name, values + (name -> value)))
                case _ => Left(Refusal.Malformed)
            }
          }
          .map(_._2)

  /** `s` with `+` read as a space and `%XX` as a byte, then as strict UTF-8 with no control
    * character (C0, DEL or C1: `Character.isISOControl`); None when any of that fails.
    */
  private def decode(s: String): Option[String] =
    bytesOf(s, 0, Vector.empty)
      .flatMap(bytes => utf8(bytes.toArray))
      .filterNot(
        _.exists(Character.isISOControl)
      )

  @annotation.tailrec
  private def bytesOf(s: String, i: Int, acc: Vector[Byte]): Option[Vector[Byte]] =
    if i >= s.length then Some(acc)
    else
      s.charAt(i) match
        case '+' =>
          bytesOf(s, i + 1, acc :+ ' '.toByte)
        case '%' if i + 2 < s.length && isHex(s.charAt(i + 1)) && isHex(s.charAt(i + 2)) =>
          bytesOf(s, i + 3, acc :+ Integer.parseInt(s.substring(i + 1, i + 3), 16).toByte)
        case '%' => None
        case c   => bytesOf(s, i + 1, acc :+ c.toByte)

  private def isHex(c: Char): Boolean =
    (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')

  private def utf8(bytes: Array[Byte]): Option[String] =
    Try(
      StandardCharsets.UTF_8
        .newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(bytes))
        .toString
    ).toOption
