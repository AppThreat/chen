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

  /** The methods one PHP call is linked to. A call on an object of unknown class can mean the
    * method of every class that has one, and with more of them most of the links are wrong.
    */
  val PhpTargets: Int = limit("php-targets", 32)

  /** The functions linked to a PHP call that calls functions back, such as a WordPress hook. */
  val PhpCallbacks: Int = limit("php-callbacks", 2000)

  /** Above this many pairs of a write and a read, a PHP variable is linked within each file only.
    * The globals of a whole site would otherwise connect everything to everything.
    */
  val PhpPairsBetweenFiles: Int = limit("php-pairs-between-files", 500)

  /** The arguments, over all callers, that a data-flow query goes on to from a PHP parameter. */
  val PhpAlternatives: Int = limit("php-alternatives", 500)

  /** The arguments, over all callers, that a data-flow query goes on to from a Ruby parameter. */
  val RubyAlternatives: Int = limit("ruby-alternatives", 500)

  /** The functions a Ruby variable may hold. One that is given more is linked to none of them: the
    * block of a method that is called all over a program would join all those places.
    */
  val RubyFunctions: Int = limit("ruby-functions", 25)

  /** How often the functions in Ruby variables are handed on. Each round goes at least one call
    * further.
    */
  val RubyFunctionRounds: Int = limit("ruby-function-rounds", 50)

  /** The ancestors of a Ruby class that are looked at, with the modules it includes. */
  val RubyAncestors: Int = limit("ruby-ancestors", 500)

  /** A Ruby method that a class calls on itself is looked for in the subclasses when no more than
    * this many have it. An object of one subclass would otherwise reach the code of all others.
    */
  val RubyOverrides: Int = limit("ruby-overrides", 8)

  /** A Ruby method that only returns an attribute is not linked from modules and base classes that
    * call it in more places than this, since it leads from each of them to all of its objects.
    */
  val RubyAttributeReads: Int = limit("ruby-attribute-reads", 8)

  /** An object of unknown class is given to the writer `path=` of each Ruby class that has one, but
    * to none when there are more than this.
    */
  val RubyWriters: Int = limit("ruby-writers", 8)

  /** The other names of one Ruby object, and the elements of one array, that a change is followed
    * to.
    */
  val RubyNames: Int = limit("ruby-names", 64)

  /** The reads of each of these names that a change is linked to. */
  val RubyReadsOfName: Int = limit("ruby-reads-of-name", 1000)

  /** The methods that are looked at for a Ruby instance variable before it is set anew. */
  val RubyMethodsSeeing: Int = limit("ruby-methods-seeing", 5000)

  /** The methods in which the exceptions behind one Ruby `rescue` are looked for. */
  val RubyRaisers: Int = limit("ruby-raisers", 1000)

  /** The methods that are looked at for what can run on one Ruby object. Above this, any can. */
  val RubyMethodsOfObject: Int = limit("ruby-methods-of-object", 200)

  /** Above this many pairs of a write and a read, a Ruby variable is linked within each file only.
    */
  val RubyPairsBetweenFiles: Int = limit("ruby-pairs-between-files", 5000)

  /** Above this many pairs of a write and a read, a local variable that Ruby blocks share is not
    * followed from one block into another.
    */
  val RubyPairsInBlocks: Int = limit("ruby-pairs-in-blocks", 50000)

  /** The links between the writes and the reads of one Ruby variable. */
  val RubyLinks: Int = limit("ruby-links", 100000)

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
