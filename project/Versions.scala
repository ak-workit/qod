object Versions {
  val tapir       = "1.11.10"
  val sttpApispec =
    "0.11.3" // openapi-circe-yaml serializer; must match what tapir 1.11.10 pulls transitively
  val http4s           = "0.23.39"
  val circe            = "0.14.10"
  val arrow            = "18.3.0"
  val grpc             = "1.76.3"
  val scalaLogging     = "3.9.5"
  val logbackClassic   = "1.5.12"
  val slf4j            = "2.0.16" // must match what logback-classic pulls transitively
  val pureconfig       = "0.17.8"
  val javaJwt          = "4.4.0"
  val nimbusJoseJwt    = "9.47"
  val scalaTest        = "3.2.17"
  val jsqlParser       = "5.4.272"
  val circeYaml        = "0.16.1"
  val cats             = "2.13.0"
  // Every io.netty module moves with this one (build.sbt). The TLS library has a version of its own:
  // the one netty-bom names for this Netty, or FlightSQL's TLS handshake fails (FlightEdgeLimitsSpec).
  val netty            = "4.1.142.Final"
  val nettyTcnative    = "2.0.86.Final"
  val fabric8          = "7.1.0"
  val hikariCp         = "6.2.1"
  val jbcrypt          = "0.10.2"
  val postgresql       = "42.7.15"
  val embeddedPostgres = "2.0.7"
  // The PostgreSQL `qod serve` and the demo run, for every platform: Dependencies.scala adds the arm64
  // binaries, build.sbt holds the others `embeddedPostgres` pulls to the same version (DemoPostgresSpec
  // fails when they drift) and stamps it into the jar as /postgres/VERSION. `qod serve` keeps its data
  // folder across upgrades, and a server opens only a folder of its own major. So a minor bump is
  // free, and a major one must move the folders of the majors released before it: EmbeddedMigration
  // moves 14 to this one.
  val embeddedPostgresBinaries = "18.7.0"
  val wireMock                 = "3.9.2"
  val blobstore                = "0.10.1"
  val starlakeJdbc             = "0.7"
  val duckdb                   = "2.0.1.0" // before bumping: docs/duckdb-pin-bump-checklist.md
  val duckdbJdbc               = duckdb
  val micrometer               = "1.15.12"
  val liquibase                = "4.29.2"
  val caffeine                 = "3.1.8"
  val awsSdk                   = "2.42.21"
  // Pulled by other libraries only; build.sbt overrides what they ask for.
  val jackson = "2.18.13"
  val jawn    = "1.7.0"
  val guava   = "33.7.2-jre"
}
