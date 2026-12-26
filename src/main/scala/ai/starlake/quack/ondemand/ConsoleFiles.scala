package ai.starlake.quack.ondemand

import cats.data.{Kleisli, OptionT}
import cats.effect.IO
import org.http4s.{Header, HttpRoutes, Request, Response, StaticFile, Status}
import org.http4s.server.{staticcontent, Router}
import org.typelevel.ci.CIString

/** The admin console under `/ui/`, from the build in the jar (`src/main/resources/ui`, made by
  * `project/UiBuild.scala`).
  *
  *   - `/ui/assets/`: what Vite emits, each file named after its content. Sent compressed to a
  *     browser that takes gzip (the build writes a `.gz` beside each), and kept by it for good. One
  *     this build does not have is a 404, never the page: a console left open over an upgrade loads
  *     its next page from a file that is gone, and has to see that (`ui/src/reloadOnUpgrade.ts`).
  *   - the other files (icons): served as themselves, asked for again each time.
  *   - anything else, `/ui/` and every route of the console: `index.html`, always whole. A jar's
  *     files carry the jar's date, so after a downgrade a `304` would keep a page whose scripts are
  *     gone.
  */
object ConsoleFiles:

  private val Dir = "/ui"

  private val files: HttpRoutes[IO] =
    staticcontent.resourceServiceBuilder[IO](Dir).withPreferGzipped(true).toRoutes

  private def withHeader(name: String, value: String)(r: Response[IO]): Response[IO] =
    r.putHeaders(Header.Raw(CIString(name), value))

  private def cached(policy: String): Response[IO] => Response[IO] =
    withHeader("Cache-Control", policy)

  private def asset(req: Request[IO]): OptionT[IO, Response[IO]] =
    files(req)
      .map(cached("public, max-age=31536000, immutable"))
      .map(withHeader("Vary", "Accept-Encoding"))
      .orElse(OptionT.pure(cached("no-store")(Response[IO](Status.NotFound))))

  private val page: OptionT[IO, Response[IO]] =
    StaticFile.fromResource[IO](s"$Dir/index.html", None).map(cached("no-cache"))

  val routes: HttpRoutes[IO] = Router(Dir -> Kleisli { req =>
    req.pathInfo.segments.map(_.decoded()).toList match
      case "assets" :: _ :: _ => asset(req)
      case List("index.html") => page
      // A name with a dot can be a file; a folder of the jar would answer an empty 200.
      case segments if segments.lastOption.exists(_.contains('.')) =>
        files(req).map(cached("no-cache")).orElse(page)
      case _ => page
  })
