package ai.starlake.sql

import ai.starlake.quack.BoundedRun
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import scala.concurrent.duration.*

/** Invariants of the shared lexer that its three consumers (stripper, splitter, classifier) rely
  * on. Behaviour against DuckDB is pinned through those consumers' own specs; non-ASCII is written
  * as escapes.
  */
class SqlLexerSpec extends AnyFlatSpec with Matchers:

  private val samples = List(
    "SELECT 1",
    "SELECT $q$a;b$q$, 'x''y', e'\\'', \"a\"\"b\", `c``d` FROM t -- c\nWHERE /* a /* b */ c */ 1",
    "SELECT 1e'x', .5, 1_000, 1.e5, $1, $, a$q$, a\u20AC$q$ /* x",
    "SELECT 1 /* ' */ AS a\u00A0$q$; ATTACH 'x.db' AS y; SELECT 1 AS b\u00A0$q$ /* ' */",
    "x::int := 1 <> 2 ||/*c*/3--d\r4"
  )

  "tokens" should "cover the input exactly, in order" in:
    samples.foreach { s =>
      val toks = SqlLexer.tokens(s)
      toks.map(_.start) shouldBe (0 +: toks.map(_.end).init)
      toks.last.end shouldBe s.length
      toks.foreach(t => t.end should be > t.start)
    }

  it should "read a dollar quote only where its own tag closes it" in:
    def literals(s: String) =
      SqlLexer
        .tokens(s)
        .filter(_.kind == SqlLexer.Kind.Literal)
        .map(t => s.substring(t.start, t.end))
    literals("$$a$$") shouldBe Vector("$$a$$")
    literals("$t$ $u$ $$ $t$ $u$") shouldBe Vector("$t$ $u$ $$ $t$")
    literals("$t$ $u$ x $u$") shouldBe Vector("$u$ x $u$")
    literals("$t$") shouldBe Vector()
    literals("$t$ $T$") shouldBe Vector()
    literals("$t$t$") shouldBe Vector()
    literals("$t$$t$") shouldBe Vector("$t$$t$")
    literals("$t$ a$t$") shouldBe Vector("$t$ a$t$")
    literals("$1$ x $1$") shouldBe Vector()
    literals("$t$ x '$t$'") shouldBe Vector("$t$ x '$t$", "'")
    literals("$t$ x $t$ y $t$") shouldBe Vector("$t$ x $t$")
    literals("$t$ x $t$ y $t$ z $t$") shouldBe Vector("$t$ x $t$", "$t$ z $t$")

  it should "read a long text of dollar tags nothing closes once" in:
    val tags = List.tabulate(200_000)(i => s"$$t$i$$").mkString(" ")
    val out  = BoundedRun(2.seconds)(SqlLexer.tokens(tags))
    out.exists(_.kind == SqlLexer.Kind.Literal) shouldBe false
    out.last.end shouldBe tags.length
    // the last one closed
    BoundedRun(2.seconds)(SqlLexer.tokens(s"$tags $$z$$ $$z$$"))
      .count(_.kind == SqlLexer.Kind.Literal) shouldBe 1

  "engineView" should "turn a unicode space into a space only where DuckDB's pre-pass does" in:
    // Outside any quote the pre-pass converts it; after the `'` in the comment it believes it is
    // inside a literal and keeps it (pinned to a stand-in that is not a space).
    val v = SqlLexer.engineView("SELECT\u00A01 /* ' */ AS a\u00A0$q$")
    v.charAt(6) shouldBe ' '
    v.charAt(v.indexOf("$q$") - 1) should not be ' '
    v.length shouldBe "SELECT\u00A01 /* ' */ AS a\u00A0$q$".length

  it should "convert those unicode spaces and no other character" in:
    val spaces = Set('\u00A0', '\u202F', '\u205F', '\u2060', '\u3000', '\uFEFF') ++
      ('\u2000' to '\u200B')
    val changed =
      (0 to 0xffff).map(_.toChar).filter(c => SqlLexer.engineView(s"a${c}b") != s"a${c}b")
    changed.toSet shouldBe spaces

  "keptSpacesRestored" should "give back the pre-pass output: kept spaces as themselves, converted ones as spaces" in:
    // what a literal's value is read from: the kept NBSP is in the value of `'a<NBSP>b'`, so
    // query() running that value pre-passes it again and sees a space
    val s = "SELECT\u00A01, 'x\uFEFFy' /* ' */ AS a\u3000$q$"
    val r = SqlLexer.keptSpacesRestored(SqlLexer.engineView(s))
    r.charAt(6) shouldBe ' '
    r.charAt(r.indexOf("$q$") - 1) shouldBe '\u3000'
    r.charAt(r.indexOf("y'") - 1) shouldBe '\uFEFF'
    r.length shouldBe s.length
    SqlLexer.keptSpacesRestored("SELECT 1") shouldBe "SELECT 1"

  it should "leave alone a character whose second half looks like a stand-in" in:
    // U+1F400 to U+1F411, beside a kept NBSP.
    for low <- '\uDC00' to '\uDC11' do
      val s = s"SELECT 'a\u00A0\uD83D$low\u00A0b' AS \"\uD83D$low\""
      SqlLexer.keptSpacesRestored(SqlLexer.engineView(s)) shouldBe s

  it should "not make a whole character of half of one and a kept space" in:
    val s = "SELECT 'a\uD83D\u00A0b'"
    SqlLexer.keptSpacesRestored(SqlLexer.engineView(s)) shouldBe s

  "engineView" should "be a fixpoint on itself and on every slice, so a cut statement lexes as it did in place" in:
    samples.foreach { s =>
      val v = SqlLexer.engineView(s)
      SqlLexer.engineView(v) shouldBe v
      for i <- 0 to v.length do SqlLexer.engineView(v.substring(i)) shouldBe v.substring(i)
    }
