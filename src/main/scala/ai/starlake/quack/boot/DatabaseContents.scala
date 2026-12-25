package ai.starlake.quack.boot

import java.sql.Connection
import scala.collection.mutable.ListBuffer

/** What a copied database must hold as much of as the original: the rows of every table, the value
  * of every sequence and the number of each kind of object. Objects of an extension are left out,
  * as another version of it may hold more or fewer.
  */
private[boot] final case class DatabaseContents(
    rows: Map[String, Long],
    sequences: Map[String, Option[Long]],
    objects: Map[String, Long]
):

  /** One line per thing `copy` holds differently; empty when nothing does. */
  def differences(copy: DatabaseContents): List[String] =
    DatabaseContents.compare("table", "rows", rows, copy.rows) ++
      DatabaseContents.compare("sequence", "value", sequences, copy.sequences) ++
      DatabaseContents.compare("number of", "count", objects, copy.objects)

private[boot] object DatabaseContents:

  private val UserSchema = """n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'"""
  private def own(catalog: String, oid: String): String =
    s"NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = '$catalog'::regclass " +
      s"AND d.objid = $oid AND d.deptype = 'e')"

  private val Tables =
    s"""SELECT format('%I.%I', n.nspname, c.relname)
       |  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       | WHERE c.relkind IN ('r', 'p') AND $UserSchema AND ${own("pg_class", "c.oid")}
       | ORDER BY 1""".stripMargin

  private val Sequences =
    s"""SELECT format('%I.%I', n.nspname, s.sequencename), s.last_value
       |  FROM pg_sequences s JOIN pg_namespace n ON n.nspname = s.schemaname
       | WHERE $UserSchema""".stripMargin

  // A partition's own copies of its parent's constraints and triggers are left out, as versions
  // count them differently; so are the NOT NULL constraints PostgreSQL 18 lists and 14 does not.
  private val Objects =
    s"""SELECT 'indexes', count(*) FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid
       |  JOIN pg_namespace n ON n.oid = c.relnamespace
       | WHERE $UserSchema AND ${own("pg_class", "c.oid")}
       |UNION ALL
       |SELECT 'functions', count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
       | WHERE $UserSchema AND ${own("pg_proc", "p.oid")}
       |UNION ALL
       |SELECT 'triggers', count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
       |  JOIN pg_namespace n ON n.oid = c.relnamespace
       | WHERE $UserSchema AND NOT t.tgisinternal AND t.tgparentid = 0
       |UNION ALL
       |SELECT 'views', count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       | WHERE c.relkind IN ('v', 'm') AND $UserSchema AND ${own("pg_class", "c.oid")}
       |UNION ALL
       |SELECT 'constraints', count(*) FROM pg_constraint k
       |  JOIN pg_namespace n ON n.oid = k.connamespace
       | WHERE k.contype IN ('p', 'u', 'f', 'c', 'x') AND k.conparentid = 0 AND $UserSchema
       |   AND ${own("pg_constraint", "k.oid")}""".stripMargin

  def read(conn: Connection): DatabaseContents =
    val st = conn.createStatement()
    try
      def all[A](sql: String)(row: java.sql.ResultSet => A): List[A] =
        val rs  = st.executeQuery(sql)
        val out = ListBuffer.empty[A]
        while rs.next() do out += row(rs)
        out.toList
      val tables = all(Tables)(_.getString(1))
      DatabaseContents(
        rows = tables.map(t => t -> all(s"SELECT count(*) FROM $t")(_.getLong(1)).head).toMap,
        sequences = all(Sequences) { rs =>
          val value = rs.getLong(2)
          rs.getString(1) -> (if rs.wasNull() then None else Some(value))
        }.toMap,
        objects = all(Objects)(rs => rs.getString(1) -> rs.getLong(2)).toMap
      )
    finally st.close()

  private def compare[A](
      kind: String,
      what: String,
      old: Map[String, A],
      copy: Map[String, A]
  ): List[String] =
    def show(v: Option[A]): String = v match
      case None          => "missing"
      case Some(None)    => "unused"
      case Some(Some(x)) => x.toString
      case Some(x)       => x.toString
    (old.keySet ++ copy.keySet).toList.sorted
      .filter(k => old.get(k) != copy.get(k))
      .map(k => s"$kind $k: $what ${show(old.get(k))}, copied ${show(copy.get(k))}")
