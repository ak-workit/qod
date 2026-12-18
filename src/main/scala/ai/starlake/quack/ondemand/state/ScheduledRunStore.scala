package ai.starlake.quack.ondemand.state

import ai.starlake.quack.ondemand.{PgJdbcUrl, PgTls}

import java.sql.{Connection, DriverManager, Timestamp}
import java.time.Instant
import java.util.Properties

/** The last run slot a replica claimed for each scheduled job (`qodstate_scheduled_run`). */
trait ScheduledRuns:
  /** The last claimed slot of `name`, None before its first boot. */
  def lastRun(name: String): Option[Instant]

  /** Creates `name`'s row at `at` unless it exists. */
  def start(name: String, at: Instant): Unit

  /** Moves `name`'s slot from `from` to `to`; false when another replica moved it first. */
  def claim(name: String, from: Instant, to: Instant): Boolean

/** [[ScheduledRuns]] over the control-plane database. A plain connection per call: a job reads it
  * once a minute, on the HA leader only.
  */
final class ScheduledRunStore(jdbcUrl: String, dbUser: String, dbPassword: String)
    extends ScheduledRuns:

  Class.forName("org.postgresql.Driver")

  private def withConn[A](f: Connection => A): A =
    val props = new Properties()
    props.setProperty("user", dbUser)
    props.setProperty("password", dbPassword)
    props.setProperty("connectTimeout", "10")
    props.setProperty("socketTimeout", "30")
    val c = DriverManager.getConnection(jdbcUrl, props)
    try f(c)
    finally c.close()

  def lastRun(name: String): Option[Instant] =
    withConn { c =>
      val ps = c.prepareStatement("SELECT last_run_at FROM qodstate_scheduled_run WHERE name = ?")
      try
        ps.setString(1, name)
        val rs = ps.executeQuery()
        try if rs.next() then Some(rs.getTimestamp(1).toInstant) else None
        finally rs.close()
      finally ps.close()
    }

  def start(name: String, at: Instant): Unit =
    withConn { c =>
      val ps = c.prepareStatement(
        "INSERT INTO qodstate_scheduled_run (name, last_run_at) VALUES (?, ?) " +
          "ON CONFLICT (name) DO NOTHING"
      )
      try
        ps.setString(1, name)
        ps.setTimestamp(2, Timestamp.from(at))
        ps.executeUpdate()
        ()
      finally ps.close()
    }

  def claim(name: String, from: Instant, to: Instant): Boolean =
    withConn { c =>
      val ps = c.prepareStatement(
        "UPDATE qodstate_scheduled_run SET last_run_at = ? WHERE name = ? AND last_run_at = ?"
      )
      try
        ps.setTimestamp(1, Timestamp.from(to))
        ps.setString(2, name)
        ps.setTimestamp(3, Timestamp.from(from))
        ps.executeUpdate() == 1
      finally ps.close()
    }

object ScheduledRunStore:
  /** A store on the control-plane database named by the default metastore, like `PatStore`'s. `tls`
    * has no default: the configured `pgSslMode` (a config file's included) must reach it.
    */
  def fromDefaultMetastore(meta: Map[String, String], tls: PgTls): ScheduledRunStore =
    def required(k: String) =
      meta.get(k).filter(_.nonEmpty).getOrElse(sys.error(s"defaultMetastore.$k must be set"))
    new ScheduledRunStore(
      PgJdbcUrl.build(required("pgHost"), required("pgPort"), required("dbName"), tls),
      required("pgUser"),
      required("pgPassword")
    )
