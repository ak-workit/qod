package ai.starlake.quack.edge

import ai.starlake.quack.mcp.oauth.PublicAddress

import com.github.benmanes.caffeine.cache.{Cache, Caffeine}
import com.typesafe.scalalogging.LazyLogging

import java.net.{InetAddress, URI}
import java.time.Duration
import java.util.Locale
import scala.util.Try

/** Where the manager may send a request whose URL a tenant admin chose: to a host that resolves
  * only to public addresses ([[PublicAddress]]), or to one the operator listed in `privateHosts`,
  * the value of the setting `setting`. A listed host is matched exactly, ignoring case, and is not
  * resolved. A URL the operator chose is never put through it. `server` names the kind of server in
  * the log ("identity provider").
  *
  * Ask before every request, through [[guarded]]: a lookup takes as long as the DNS server of a
  * name the tenant admin chose likes, so it needs the exchange's permit and deadline. The JDK
  * client cannot be pinned to the address checked, so a DNS rebinding race between the check and
  * the request remains, as for MCP client metadata.
  *
  * A `Left` is for the operator's log only: it says what the host resolved to. The caller answers
  * as for a server that does not answer, so the log is the only place that says why. Hence ERROR,
  * the one level shown by default, once per host for [[TenantHostGuard.RepeatAfter]], as anyone can
  * start a sign-in and any statement can ask OPA.
  */
abstract class TenantHostGuard(
    privateHosts: String,
    server: String,
    setting: String,
    resolve: String => Option[List[InetAddress]]
) extends LazyLogging:
  private val listed: Set[String] =
    privateHosts.split(",").iterator.map(h => normalized(h.trim)).filter(_.nonEmpty).toSet

  // URI.getHost keeps the brackets of an IPv6 literal, and an operator may write it either way.
  private def normalized(host: String): String =
    host.toLowerCase(Locale.ROOT).stripPrefix("[").stripSuffix("]")

  private val reported: Cache[String, java.lang.Boolean] = Caffeine
    .newBuilder()
    .maximumSize(TenantHostGuard.MaxReported)
    .expireAfterWrite(TenantHostGuard.RepeatAfter)
    .executor(task => task.run())
    .build[String, java.lang.Boolean]()

  /** `exchanges`, each of them started only when [[check]] admits its URL. */
  def guarded(exchanges: BoundedHttp.Exchanges): BoundedHttp.Exchanges =
    exchanges.checkedBy(uri => check(uri.toString))

  def check(url: String): Either[String, Unit] =
    val host   = Try(Option(URI.create(url).getHost)).toOption.flatten
    val judged = judge(host)
    judged.left.foreach { why =>
      val key = host.fold("")(h => BoundedHttp.cut(normalized(h)))
      if reported.asMap.putIfAbsent(key, java.lang.Boolean.TRUE) == null then
        logger.error(s"a tenant's $server was not asked: $why")
    }
    judged

  private def judge(host: Option[String]): Either[String, Unit] =
    host match
      case None                                            => Left("the URL has no host")
      case Some(host) if listed.contains(normalized(host)) => Right(())
      case Some(host)                                      =>
        val named = BoundedHttp.cut(host)
        resolve(host) match
          case None | Some(Nil) => Left(s"host '$named' does not resolve")
          case Some(addresses)  =>
            addresses.find(a => !PublicAddress.allowed(a)) match
              case None    => Right(())
              case Some(a) =>
                Left(
                  s"host '$named' resolves to ${a.getHostAddress}, which is not a public " +
                    s"address. If this is an $server you trust, add the host to $setting"
                )

object TenantHostGuard:

  /** How long a refused host's line in the log stands for the next ones. */
  val RepeatAfter: Duration = Duration.ofMinutes(10)

  /** How many refused hosts are remembered. */
  val MaxReported: Long = 1000L
