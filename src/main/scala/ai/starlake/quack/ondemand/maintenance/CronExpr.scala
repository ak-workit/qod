package ai.starlake.quack.ondemand.maintenance

import java.time.{Instant, ZoneOffset, ZonedDateTime}

/** A 5-field cron (minute hour day-of-month month day-of-week), evaluated in UTC. Each field is
  * asterisk, an integer, a step (asterisk-slash-n), a range (`a-b`, inclusive, `a <= b`) or a
  * comma-separated list of those. Day-of-week counts Sunday as 0. Maintenance policies and the
  * token expiry mail (`QOD_PAT_EXPIRY_MAIL_CRON`) use it; the console sends a policy's cron as
  * typed.
  */
final case class CronExpr(
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField
):
  def matches(t: ZonedDateTime): Boolean =
    minute.matches(t.getMinute) && hour.matches(t.getHour) && dom.matches(t.getDayOfMonth) &&
      month.matches(t.getMonthValue) && dow.matches(t.getDayOfWeek.getValue % 7)

  /** The first matching minute strictly after `after`'s minute, looking at most
    * [[CronExpr.MaxLookbackDays]] days ahead; None when no minute matches in that span (a date that
    * never comes, such as 31 February). Walked day by day like [[CronExpr.due]].
    */
  def next(after: Instant): Option[Instant] =
    import java.time.temporal.ChronoUnit.MINUTES
    val from  = ZonedDateTime.ofInstant(after.truncatedTo(MINUTES).plusSeconds(60), ZoneOffset.UTC)
    val hours = (0 to 23).filter(hour.matches)
    val minutes = (0 to 59).filter(minute.matches)
    Iterator
      .iterate(from.toLocalDate)(_.plusDays(1))
      .take(CronExpr.MaxLookbackDays.toInt + 1)
      .filter(day =>
        dom.matches(day.getDayOfMonth) && month.matches(day.getMonthValue) &&
          dow.matches(day.getDayOfWeek.getValue % 7)
      )
      .flatMap(day => hours.iterator.flatMap(h => minutes.iterator.map(m => day.atTime(h, m))))
      .map(_.atZone(ZoneOffset.UTC))
      .find(t => !t.isBefore(from))
      .map(_.toInstant)

enum CronField:
  case Any
  case Exact(n: Int)
  case Step(n: Int)
  case Range(from: Int, to: Int)
  case Many(items: List[CronField])
  def matches(v: Int): Boolean = this match
    case Any         => true
    case Exact(n)    => v == n
    case Step(n)     => n > 0 && v % n == 0
    case Range(a, b) => v >= a && v <= b
    case Many(items) => items.exists(_.matches(v))

object CronExpr:
  def parse(s: String): Either[String, CronExpr] =
    val parts = s.trim.split("\\s+").toList
    if parts.size != 5 then Left(s"cron must have 5 fields, got ${parts.size}")
    else
      def item(p: String): Either[String, CronField] =
        if p == "*" then Right(CronField.Any)
        else if p.startsWith("*/") then
          p.drop(2)
            .toIntOption
            .filter(_ > 0)
            .map(CronField.Step.apply)
            .toRight(s"bad step '$p'")
        else if p.contains("-") then
          p.split("-", -1) match
            case Array(a, b) =>
              (a.toIntOption, b.toIntOption) match
                case (Some(lo), Some(hi)) if lo >= 0 && lo <= hi => Right(CronField.Range(lo, hi))
                case _                                           => Left(s"bad range '$p'")
            case _ => Left(s"bad range '$p'")
        else p.toIntOption.map(CronField.Exact.apply).toRight(s"bad field '$p'")
      def field(p: String): Either[String, CronField] =
        if !p.contains(",") then item(p)
        else
          val items = p.split(",", -1).toList
          if items.exists(_.isEmpty) then Left(s"bad list '$p'")
          else
            items
              .foldRight[Either[String, List[CronField]]](Right(Nil))((i, acc) =>
                for
                  f    <- item(i)
                  rest <- acc
                yield f :: rest
              )
              .map(CronField.Many.apply)
      for
        m  <- field(parts(0)); h <- field(parts(1)); d <- field(parts(2))
        mo <- field(parts(3)); w <- field(parts(4))
      yield CronExpr(m, h, d, mo, w)

  /** How far back a match may lie and still be owed: a year and a day, so a yearly cadence is
    * found. A run that has never happened looks back 48h.
    */
  val MaxLookbackDays: Long = 366

  /** Cadence due-ness: is there a cron-matching minute (shifted by the stagger offset) in the
    * window (lastRun, now]? The window starts the minute after lastRun's (or 48h before now when
    * never run) and reaches back at most [[MaxLookbackDays]]. It is walked day by day, and only a
    * day the date fields match is expanded to its matching hours and minutes, so a weekly, monthly
    * or yearly cadence costs at most a few hundred day checks per tick. Unparseable cron: never due
    * (the handler validates on write; this is defense in depth).
    */
  def due(cron: String, offsetMinutes: Int, lastRun: Option[Instant], now: Instant): Boolean =
    parse(cron) match
      case Left(_)     => false
      case Right(expr) =>
        import java.time.temporal.ChronoUnit.MINUTES
        val floor = lastRun.getOrElse(now.minusSeconds(48L * 3600))
        // Exclusive of lastRun's minute.
        val from = floor.truncatedTo(MINUTES).plusSeconds(60)
        // A match at cron time c fires at c + offset: search cron times in the shifted window.
        val shift = offsetMinutes * 60L
        val end   = ZonedDateTime.ofInstant(now.minusSeconds(shift), ZoneOffset.UTC)
        val start =
          val s   = ZonedDateTime.ofInstant(from.minusSeconds(shift), ZoneOffset.UTC)
          val cap = end.minusDays(MaxLookbackDays)
          if s.isBefore(cap) then cap else s
        if start.isAfter(end) then false
        else
          val hours   = (0 to 23).filter(expr.hour.matches)
          val minutes = (0 to 59).filter(expr.minute.matches)
          Iterator
            .iterate(start.toLocalDate)(_.plusDays(1))
            .takeWhile(!_.isAfter(end.toLocalDate))
            .exists { day =>
              expr.dom.matches(day.getDayOfMonth) && expr.month.matches(day.getMonthValue) &&
              expr.dow.matches(day.getDayOfWeek.getValue % 7) &&
              hours.exists(h =>
                minutes.exists { m =>
                  val t = day.atTime(h, m).atZone(ZoneOffset.UTC)
                  !t.isBefore(start) && !t.isAfter(end)
                }
              )
            }
