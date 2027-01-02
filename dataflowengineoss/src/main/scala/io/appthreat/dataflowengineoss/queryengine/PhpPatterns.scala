package io.appthreat.dataflowengineoss.queryengine

import scala.annotation.tailrec

/** The groups of the regular expressions that PHP programs match with. */
private[queryengine] object PhpPatterns:

  private val Digits = """(?:\\d|\[0-9\])(?:[+*?]|\{[\d,]+\})?[+?]?""".r
  private val Named  = """(?s)\?(?:P?<(\w+)>|'(\w+)')(.*)""".r

  /** Whether the group of `pattern` with this number or name matches digits only. */
  def isNumberGroup(pattern: String, group: String): Boolean =
      // `(?|` gives two groups one number, and after `x` a `#` begins a comment
      !pattern.contains("(?|") && !pattern.reverse.takeWhile(_.isLetter).contains('x') && {
          val all = groups(pattern.toList, inClass = false, Nil).reverse
          val asked = group.toIntOption match
            case Some(number) => all.lift(number - 1).map(_._2).toList
            case None         => all.collect { case (Some(name), body) if name == group => body }
          asked.nonEmpty && asked.forall(Digits.matches)
      }

  /** The name and the text of each group that is captured, the last one first. */
  @tailrec
  private def groups(
    rest: List[Char],
    inClass: Boolean,
    found: List[(Option[String], String)]
  ): List[(Option[String], String)] =
      rest match
        case '\\' :: _ :: more                     => groups(more, inClass, found)
        case '[' :: ']' :: more if !inClass        => groups(more, true, found)
        case '[' :: '^' :: ']' :: more if !inClass => groups(more, true, found)
        case '[' :: more if !inClass               => groups(more, true, found)
        case ']' :: more if inClass                => groups(more, false, found)
        case '(' :: more if !inClass =>
            more.takeWhile(_ != ')').mkString match
              case Named(a, b, body) =>
                  groups(more, inClass, (Option(a).orElse(Option(b)), body) :: found)
              case other if other.startsWith("?") || other.startsWith("*") =>
                  groups(more, inClass, found)
              case body => groups(more, inClass, (None, body) :: found)
        case _ :: more => groups(more, inClass, found)
        case Nil       => found
end PhpPatterns
