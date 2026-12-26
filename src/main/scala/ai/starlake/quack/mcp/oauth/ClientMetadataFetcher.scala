package ai.starlake.quack.mcp.oauth

import ai.starlake.quack.edge.BoundedHttp
import com.github.benmanes.caffeine.cache.{Cache, Caffeine, Ticker}

import java.net.{InetAddress, URI}
import java.net.http.HttpRequest
import java.time.Duration
import scala.util.Try

/** Client metadata documents as the authorization endpoint reads them (issue #496, Q29): the client
  * ID's host resolved and every address it resolves to public ([[PublicAddress]]) before the fetch;
  * the fetch through `BoundedHttp` (no redirect, [[ClientMetadata.MaxBytes]], [[TimeoutMs]], a pool
  * of its own of 128 exchanges, 64 per origin); status 200 and `application/json` only; then
  * [[ClientMetadata.parse]]. A document is kept 5 minutes per replica and a failure 10 seconds; a
  * full pool is not remembered. The JDK client cannot be pinned to the address checked, so a DNS
  * rebinding race between the check and the fetch remains (the spec's residual). Resolutions are
  * bounded only by the manager port's connection budget, as each one holds a request.
  *
  * Every failure names the rule that failed, never the document's content or a server's text.
  */
final class ClientMetadataFetcher(
    resolve: String => Option[List[InetAddress]],
    get: String => Either[BoundedHttp.Unanswered, BoundedHttp.Answer],
    ticker: Ticker = Ticker.systemTicker()
):
  import ClientMetadataFetcher.*

  private val documents: Cache[String, ClientMetadata] =
    Caffeine
      .newBuilder()
      .ticker(ticker)
      .expireAfterWrite(Duration.ofSeconds(DocumentSeconds))
      .maximumSize(MaxEntries)
      .build[String, ClientMetadata]()

  private val failures: Cache[String, String] =
    Caffeine
      .newBuilder()
      .ticker(ticker)
      .expireAfterWrite(Duration.ofSeconds(FailureSeconds))
      .maximumSize(MaxEntries)
      .build[String, String]()

  /** The document of `clientId`, or the rule it fails. Blocks (a resolution, a fetch): call it
    * inside `IO.blocking`.
    */
  def of(clientId: String): Either[String, ClientMetadata] =
    Option(documents.getIfPresent(clientId)) match
      case Some(md) => Right(md)
      case None     =>
        Option(failures.getIfPresent(clientId)) match
          case Some(text) => Left(text)
          case None       =>
            fetched(clientId) match
              case Right(md) =>
                documents.put(clientId, md)
                Right(md)
              case Left(Miss.Kept(text)) =>
                failures.put(clientId, text)
                Left(text)
              case Left(Miss.Passing(text)) => Left(text)

  private def fetched(clientId: String): Either[Miss, ClientMetadata] =
    if !ClientIdUrl.valid(clientId) then Left(Miss.Kept(NotClientId))
    else
      resolve(new URI(clientId).getHost) match
        case None | Some(Nil) => Left(Miss.Kept(Unresolved))
        case Some(addresses) if !addresses.forall(PublicAddress.allowed) =>
          Left(Miss.Kept(NotPublic))
        case Some(_) =>
          get(clientId) match
            case Left(BoundedHttp.Unanswered.Busy)          => Left(Miss.Passing(Busy))
            case Left(BoundedHttp.Unanswered.Limited(text)) =>
              Left(Miss.Kept(s"the document could not be read: $text"))
            case Left(BoundedHttp.Unanswered.Failed) => Left(Miss.Kept(Unreachable))
            case Right(a) if a.status != 200         =>
              Left(Miss.Kept(s"the document answered HTTP ${a.status}, not 200"))
            case Right(a) if !a.contentType.exists(isJson) => Left(Miss.Kept(NotJsonType))
            case Right(a) => ClientMetadata.parse(clientId, a.body).left.map(Miss.Kept(_))

object ClientMetadataFetcher:

  val DocumentSeconds = 300L
  val FailureSeconds  = 10L
  val MaxEntries      = 1000L
  val TimeoutMs       = 5000L

  val NotClientId = "the client ID is not the https URL of a metadata document"
  val Unresolved  = "the client's host does not resolve"
  val NotPublic   = "the client's host resolves to an address that is not public"
  val Unreachable = "the document could not be fetched"
  val NotJsonType = "the document is not served as application/json"
  val Busy        = "too many client metadata documents are being fetched; retry"

  /** How a fetch failed: `Kept` is remembered for [[FailureSeconds]], `Passing` is not. */
  private enum Miss:
    case Kept(text: String)
    case Passing(text: String)

  private val exchanges = new BoundedHttp.Exchanges(128)

  /** The fetcher the manager runs: the JDK's resolver and `BoundedHttp`. */
  def live(): ClientMetadataFetcher = new ClientMetadataFetcher(resolveLive, getLive)

  private[quack] def resolveLive(host: String): Option[List[InetAddress]] =
    Try(InetAddress.getAllByName(host).toList).toOption

  private def getLive(url: String): Either[BoundedHttp.Unanswered, BoundedHttp.Answer] =
    Try(
      HttpRequest
        .newBuilder(URI.create(url))
        .header("Accept", "application/json")
        .timeout(Duration.ofMillis(TimeoutMs))
        .GET()
        .build()
    ).toOption match
      case None          => Left(BoundedHttp.Unanswered.Failed)
      case Some(request) =>
        BoundedHttp.fetch(request, ClientMetadata.MaxBytes, TimeoutMs, "client metadata", exchanges)

  /** Whether `contentType`, which the server chose, names `application/json`, with or without
    * parameters. Read up to the first `;`, never by `split`, which answers no part at all for a
    * value made of semicolons.
    */
  private def isJson(contentType: String): Boolean =
    contentType.takeWhile(_ != ';').trim.equalsIgnoreCase("application/json")
