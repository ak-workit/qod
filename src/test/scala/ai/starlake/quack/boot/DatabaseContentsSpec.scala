package ai.starlake.quack.boot

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class DatabaseContentsSpec extends AnyFlatSpec with Matchers:

  private val old = DatabaseContents(
    rows = Map("public.t" -> 3L, "public.u" -> 0L),
    sequences = Map("public.s" -> Some(7L), "public.fresh" -> None),
    objects = Map("indexes" -> 2L, "views" -> 1L)
  )

  "differences" should "be empty for the same contents" in:
    old.differences(old.copy()) shouldBe empty

  it should "name each thing that is missing, added or different" in:
    val copy = DatabaseContents(
      rows = Map("public.t" -> 2L, "public.new" -> 0L),
      sequences = Map("public.s" -> None, "public.fresh" -> None),
      objects = Map("indexes" -> 2L, "views" -> 0L)
    )
    old.differences(copy) shouldBe List(
      "table public.new: rows missing, copied 0",
      "table public.t: rows 3, copied 2",
      "table public.u: rows 0, copied missing",
      "sequence public.s: value 7, copied unused",
      "number of views: count 1, copied 0"
    )
