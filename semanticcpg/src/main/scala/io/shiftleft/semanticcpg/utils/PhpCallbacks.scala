package io.shiftleft.semanticcpg.utils

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.util.Locale

/** What PHP's functions that call back pass on to the function they are given: `array_map("f", $a)`
  * calls `f` with an element of `$a`, and `do_action("h", $x)` calls every function WordPress has
  * registered for the hook `h` with `$x`.
  *
  * [[io.appthreat.x2cpg.passes.callgraph.PhpCallLinker]] links such a call to the functions it
  * calls back, beside its own target. The argument of the call that binds a parameter of the
  * function called back is then not the one at the parameter's position.
  */
object PhpCallbacks:

  /** Where the result of a call comes from. */
  enum Result:
    /** what the function called back returns: `call_user_func`, `array_map` */
    case OfCallback

    /** the other arguments; the function called back only chooses among them: `array_filter` */
    case OfArguments

    /** both: `preg_replace_callback` */
    case OfBoth

  /** What binds a parameter of the function called back. */
  private enum Passed:
    case Argument(index: Int)

    /** the argument at `offset` plus the parameter's index */
    case Shifted(offset: Int)

    /** an element of the array at `index`, the one at the parameter's own position */
    case ElementsOf(index: Int)

    /** every argument but the function itself */
    case AnyArgument

    /** the result of the call: what the function called before returned. The handlers of an action
      * are not given it, only those of a filter are.
      */
    case PreviousResult

  import Passed.*
  import Result.*

  /** @param function
    *   the position of the function to call back, 0 for the receiver, -1 for the last argument
    */
  final case class Dispatcher private[PhpCallbacks] (
    function: Int,
    result: Result,
    private[PhpCallbacks] val passes: Int => List[Passed]
  )

  private def dispatcher(function: Int, result: Result)(passes: Int => List[Passed]) =
      Dispatcher(function, result, passes)

  /** The position of the function in a call that names a hook instead. */
  val NoFunction: Int = Int.MinValue

  private val Direct =
      dispatcher(1, OfCallback)(_ => List(Shifted(1)))
  private val DirectArray =
      dispatcher(1, OfCallback)(_ => List(ElementsOf(2)))
  private val Action      = dispatcher(NoFunction, OfCallback)(_ => List(Shifted(1)))
  private val ActionArray = dispatcher(NoFunction, OfCallback)(_ => List(ElementsOf(2)))
  private val Filter = dispatcher(NoFunction, OfCallback) {
      case 1 => List(Shifted(1), PreviousResult)
      case _ => List(Shifted(1))
  }
  private val FilterArray = dispatcher(NoFunction, OfCallback) {
      case 1 => List(ElementsOf(2), PreviousResult)
      case _ => List(ElementsOf(2))
  }
  private val Walk = dispatcher(2, OfArguments) {
      case 3 => List(Argument(3))
      case _ => List(Argument(1))
  }
  private val OnFirst  = dispatcher(2, OfArguments)(_ => List(Argument(1)))
  private val Compares = dispatcher(-1, OfArguments)(_ => List(AnyArgument))

  private val dispatchers: Map[String, Dispatcher] = Map(
    "call_user_func"             -> Direct,
    "forward_static_call"        -> Direct,
    "register_shutdown_function" -> Direct,
    "register_tick_function"     -> Direct,
    "call_user_func_array"       -> DirectArray,
    "forward_static_call_array"  -> DirectArray,
    "array_map"                  -> Direct,
    "array_walk"                 -> Walk,
    "array_walk_recursive"       -> Walk,
    "array_filter"               -> OnFirst,
    "array_find"                 -> OnFirst,
    "array_find_key"             -> OnFirst,
    "array_any"                  -> OnFirst,
    "array_all"                  -> OnFirst,
    "usort"                      -> OnFirst,
    "uasort"                     -> OnFirst,
    "uksort"                     -> OnFirst,
    "iterator_apply"             -> dispatcher(2, OfArguments)(_ => List(ElementsOf(3))),
    "array_reduce" -> dispatcher(2, OfCallback) {
        case 1 => List(Argument(3), PreviousResult)
        case _ => List(Argument(1))
    },
    "preg_replace_callback"       -> dispatcher(2, OfBoth)(_ => List(Argument(3))),
    "preg_replace_callback_array" -> dispatcher(1, OfBoth)(_ => List(Argument(2))),
    "array_udiff"                 -> Compares,
    "array_udiff_assoc"           -> Compares,
    "array_diff_uassoc"           -> Compares,
    "array_diff_ukey"             -> Compares,
    "array_uintersect"            -> Compares,
    "array_uintersect_assoc"      -> Compares,
    "array_intersect_uassoc"      -> Compares,
    "array_intersect_ukey"        -> Compares,
    "do_action"                   -> Action,
    "apply_filters"               -> Filter,
    "do_action_ref_array"         -> ActionArray,
    "apply_filters_ref_array"     -> FilterArray
  )

  /** The function whose first argument is the pattern to function map. */
  val PatternMap: String = "preg_replace_callback_array"

  /** The tag of a call that may also call back a function the graph does not have, such as PHP's
    * own `urlencode`, beside the functions it is linked to.
    */
  val UnknownCallbackTag: String = "unknown-callback"

  /** The tag of a call that runs a function of PHP or a library by a value, as in `(F::RUN)($x)`.
    * Its value is the name of the function. A call that may run several has a tag for each, and one
    * that may run something else has none.
    */
  val RunsTag: String = "runs-function"

  /** The functions that the call runs by a value, which the graph does not have. */
  def namesRun(call: Call): List[String] =
      call._taggedByOut.collect { case t: Tag if t.name == RunsTag => t.value }.toList

  def mayCallUnknown(call: Call): Boolean =
      call._taggedByOut.exists {
          case t: Tag => t.name == UnknownCallbackTag
          case _      => false
      }

  /** The functions that register a function for a hook. */
  val HookRegistrations: Set[String] = Set("add_action", "add_filter")

  private def lower(name: String): String = name.toLowerCase(Locale.ROOT)

  /** How `call` calls back, when it is a call to a function that does. */
  def of(call: Call): Option[Dispatcher] =
      if call.name.isEmpty || call.name.charAt(0) == '<' then None
      else
        dispatchers.get(call.name).orElse(dispatchers.get(lower(call.name)))
            .filterNot(_ => call.code.contains("->") && call.argumentOption(0).isDefined)

  /** How `call` calls `method` back, when `method` is not what the call itself names. */
  def of(call: Call, method: Method): Option[Dispatcher] =
      of(call).filter(_ => !method.isExternal && lower(method.name) != lower(call.name))

  /** Whether `method` is WordPress's own function that runs the hooks. What it does is known, and
    * its body finds the functions to run in tables filled at run time.
    */
  private def runsHooks(call: Call, method: Method): Boolean =
      lower(method.name) == lower(call.name) &&
          (method.isExternal || method.filename.replace('\\', '/').endsWith(
            "wp-includes/plugin.php"
          ))

  /** For a filter that no known function is registered for: the value it is given, which is also
    * its result. `None` for every other call.
    */
  def unfilteredValue(call: Call, callees: List[Method]): Option[List[Expression]] =
      of(call).filter(d =>
          d.function == NoFunction && lower(call.name).startsWith("apply_filters") &&
              callees.nonEmpty && callees.forall(runsHooks(call, _))
      ).flatMap(_ => filteredValue(call))

  /** The value a filter of WordPress is given. `None` for every other call. */
  def filteredValue(call: Call): Option[List[Expression]] =
      of(call).filter(d =>
          d.function == NoFunction && lower(call.name).startsWith("apply_filters")
      ).map { d =>
        val value = argument(call, 2).toList
        if d ne FilterArray then value
        else
          value.flatMap(array =>
              elementsOf(array).fold(List(array))(_.collect { case (Some("0"), at, _) => at })
          )
      }

  /** What `call` may return of its arguments when its callees are not followed, if it runs a hook:
    * the value of a filter, and nothing for an action. `None` for every other call.
    */
  def valueOfHook(call: Call): Option[List[Expression]] =
      of(call).filter(_.function == NoFunction).map(_ => filteredValue(call).getOrElse(Nil))

  /** The argument that is, or names, the function to call back. */
  def functionArgument(call: Call, dispatcher: Dispatcher): Option[Expression] =
      dispatcher.function match
        case NoFunction => None
        case -1 =>
            call._argumentOut.collectAll[Expression].filter(_.argumentIndex > 0)
                .maxByOption(_.argumentIndex)
        case index => argument(call, index)

  private def argument(call: Call, index: Int): Option[Expression] =
      call._argumentOut.collectFirst { case e: Expression if e.argumentIndex == index => e }

  /** The expressions of `call` that bind `param`, a parameter of a function it calls back. */
  def argumentsBinding(
    call: Call,
    dispatcher: Dispatcher,
    param: MethodParameterIn
  ): List[Expression] =
    val function = functionArgument(call, dispatcher)
    if param.index == 0 then function.toList
    else
      dispatcher.passes(param.index).flatMap {
          case Argument(index) => argument(call, index)
          case Shifted(offset) if param.isVariadic =>
              call._argumentOut.collect {
                  case e: Expression if e.argumentIndex >= param.index + offset => e
              }
          case Shifted(offset)   => argument(call, param.index + offset)
          case ElementsOf(index) => argument(call, index).toList.flatMap(elementsFor(_, param))
          case PreviousResult    => List(call)
          case AnyArgument =>
              call._argumentOut.collect {
                  case e: Expression if e.argumentIndex > 0 && !function.contains(e) => e
              }
      }.distinct
  end argumentsBinding

  /** What a parameter of the function called back is, of the argument that binds it. */
  enum Part:
    case Whole, AnElement, AKey

  private val OverElements =
      Set("array_map", "array_walk", "usort", "uasort", "array_reduce") ++
          Set("array_find", "array_find_key", "array_any", "array_all")
  private val PassesKeySecond =
      Set("array_walk", "array_find", "array_find_key", "array_any", "array_all")

  /** What `param` holds of `argument`, an argument of `call` that binds it: a row of `$rows` in
    * `array_map(fn($row) => ..., $rows)`. None when it is not known.
    */
  def partOf(call: Call, argument: Expression, param: MethodParameterIn): Option[Part] =
    val name = lower(call.name)
    name match
      case "array_filter" =>
          argumentOf(call, 3).map(_.code.stripPrefix("\\")) match
            case None                         => Some(Part.AnElement)
            case Some("ARRAY_FILTER_USE_KEY") => Some(Part.AKey)
            case Some("ARRAY_FILTER_USE_BOTH") =>
                Some(if param.index == 1 then Part.AnElement else Part.AKey)
            case _ => None
      case "uksort"                                                     => Some(Part.AKey)
      case "array_walk" | "array_reduce" if argument.argumentIndex == 3 => Some(Part.Whole)
      case _ if PassesKeySecond.contains(name) && param.index == 2      => Some(Part.AKey)
      case _ if OverElements.contains(name)                             => Some(Part.AnElement)
      case _ =>
          of(call).filter(_ => !param.isVariadic).map(_.passes(param.index)).collect {
              case passed if passed.forall(p => p.isInstanceOf[Shifted] || p == PreviousResult) =>
                  Part.Whole
          }
  end partOf

  private def argumentOf(call: Call, index: Int): Option[Expression] =
      call._argumentOut.collectFirst { case e: Expression if e.argumentIndex == index => e }

  /** The elements an array written in place passes to `param`, or the whole of any other array. */
  private def elementsFor(array: Expression, param: MethodParameterIn): List[Expression] =
      elementsOf(array) match
        case Some(elements) if !param.isVariadic =>
            elements.collect {
                case (Some(key), target, _)
                    if key == (param.index - 1).toString || key == param.name => target
            }
        case _ => List(array)

  /** The elements of an array written in place, as (literal key, element, value); `None` for an
    * expression that is no such array, or one that unpacks another into it.
    */
  def elementsOf(array: Expression): Option[List[(Option[String], Expression, Expression)]] =
      array match
        case block: Block =>
            val assignments = block._astOut.collect {
                case c: Call if c.name == "<operator>.assignment" => c
            }.toList
            val elements = assignments.flatMap { assignment =>
                (argument(assignment, 1), argument(assignment, 2)) match
                  case (Some(target: Call), Some(value))
                      if target.name == "<operator>.indexAccess" =>
                      Some((argument(target, 2).flatMap(literal), target, value))
                  case _ => None
            }
            val unpacks = elements.exists(_._3 match
              case c: Call => ArgumentBinding.IterableUnpackCalls.contains(c.name)
              case _       => false
            )
            Option.when(elements.size == assignments.size && !unpacks)(elements)
        case _ => None

  /** The value of a literal, without the quotes of a string. */
  def literal(e: Expression): Option[String] =
      e match
        case l: Literal =>
            val code = l.code
            if code.length >= 2 && "\"'".indexOf(code.head) >= 0 && code.last == code.head then
              Some(code.substring(1, code.length - 1).replace("\\\\", "\\"))
            else Some(code)
        case _ => None

  private val MagicCalls = Set("__call", "__callstatic")

  /** Whether a call to a method the class does not have ends in `method`, a `__call`. */
  def isMagicCall(call: Call, method: Method): Boolean =
      MagicCalls.contains(lower(method.name)) && !MagicCalls.contains(lower(call.name)) &&
          of(call).isEmpty
end PhpCallbacks
