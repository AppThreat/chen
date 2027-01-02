package io.shiftleft.semanticcpg.utils

import org.slf4j.LoggerFactory

import java.util.Locale

/** How far the analysis goes before it gives up on one question. What lies beyond a limit is not
  * looked at, so a low one loses flows and a high one costs time and memory.
  *
  * Every limit can be set without a new build, as a system property or in the environment:
  *
  * {{{
  * -Dchen.limit.php-values=512
  * CHEN_LIMIT_PHP_VALUES=512
  * }}}
  *
  * The property comes first. A value that is not a whole number above zero is left out with a
  * warning. The limits are read once.
  */
object Limits:

  private val logger = LoggerFactory.getLogger(getClass)

  /** What one PHP expression is taken to hold: objects, class names and texts, each. */
  val PhpValues: Int = limit("php-values", 256)

  /** The functions and arrays one PHP expression is taken to hold, such as a table of routes. */
  val PhpRegistered: Int = limit("php-registered", 5000)

  /** The expressions looked at for what one PHP expression holds. */
  val PhpSteps: Int = limit("php-steps", 20000)

  /** The variables, properties and calls that one such question is followed through in a row. */
  val PhpDepth: Int = limit("php-depth", 24)

  /** The calls that are looked at for what a PHP parameter holds. */
  val PhpCallers: Int = limit("php-callers", 500)

  /** The methods one PHP call is linked to. */
  val PhpTargets: Int = limit("php-targets", 128)

  /** The functions linked to a PHP call that calls functions back, such as a WordPress hook. */
  val PhpCallbacks: Int = limit("php-callbacks", 2000)

  /** Above this many pairs of a write and a read, a PHP variable is linked within each file only.
    * The globals of a whole site would otherwise connect everything to everything.
    */
  val PhpPairsBetweenFiles: Int = limit("php-pairs-between-files", 500)

  /** The arguments or callees that one step of a data-flow query goes on to in PHP. */
  val PhpAlternatives: Int = limit("php-alternatives", 500)

  /** The functions a Ruby variable may hold. Which of more it holds says little. */
  val RubyFunctions: Int = limit("ruby-functions", 100)

  /** Above this many pairs of a write and a read, a Ruby variable is linked within each file only.
    */
  val RubyPairsBetweenFiles: Int = limit("ruby-pairs-between-files", 5000)

  private def limit(name: String, default: Int): Int =
      read(name, default, sys.props.get, sys.env.get)

  private[utils] def read(
    name: String,
    default: Int,
    property: String => Option[String],
    environment: String => Option[String]
  ): Int =
    val variable = s"CHEN_LIMIT_${name.replace('-', '_').toUpperCase(Locale.ROOT)}"
    property(s"chen.limit.$name").orElse(environment(variable)).map(_.trim).filter(_.nonEmpty)
        .fold(default) { text =>
            text.toIntOption.filter(_ > 0).getOrElse {
                logger.warn(
                  s"The limit $name is not a whole number above zero: $text. Using $default"
                )
                default
            }
        }
end Limits
