package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.passes.reachingdef.PhpDefUse
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{
    ControlStructureTypes,
    EvaluationStrategies,
    Operators
}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isPhp
import io.shiftleft.semanticcpg.utils.PhpCallbacks

import scala.collection.concurrent.TrieMap
import scala.collection.mutable

/** The reads of a PHP variable, or of an element or property of one, that come after a check which
  * leaves it no value of a user's choice:
  *
  * {{{
  * if (!in_array($c, ["ls", "id"], true)) { exit; }
  * system($c);
  * }}}
  *
  * The value is then one that the program names itself, a number, or empty. A check for letters and
  * digits is not enough: `reboot` has nothing else.
  *
  * The statements of a method are read in the order in which they run, with the places that are
  * known to be checked at each point. A write, a reference or an `include` ends what is known, and
  * where two branches meet, what is known in both is kept.
  */
private[queryengine] object PhpCheckedValues:

  private val checkedByGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, TrieMap[Long, Set[Long]]]()
  )

  private val constantsByGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Map[String, List[Expression]]]()
  )

  /** Whether `node` reads a place that holds no value of a user's choice there. */
  def isChecked(node: StoredNode): Boolean =
      node match
        case place: Expression if isPlace(place) && isPhp(place) =>
            val method = place.method
            checkedByGraph.computeIfAbsent(place.graph, _ => TrieMap.empty)
                .getOrElseUpdate(method.id(), checkedReads(method)).contains(place.id())
        case _ => false

  private def checkedReads(method: Method): Set[Long] =
      if method.ast.isControlStructure.controlStructureTypeExact(
          ControlStructureTypes.GOTO
        ).nonEmpty
      then Set.empty
      else new CheckedReads(method, constantArrays(method.graph)).found

  /** The values of the constants of the project, by name. */
  private def constantArrays(graph: overflowdb.Graph): Map[String, List[Expression]] =
      constantsByGraph.computeIfAbsent(
        graph,
        g =>
            Cpg(using g).method.nameExact("<clinit>").block.astChildren.collectAll[Call]
                .nameExact(Operators.assignment).flatMap { c =>
                    c.argumentOption(1).collect { case i: Identifier => i.name }
                        .zip(c.argumentOption(2))
                }.l.groupMap(_._1)(_._2)
      )

  private val Accesses = Set(Operators.indexAccess, Operators.fieldAccess)

  /** `$c`, `$_GET["c"]`, `$this->c` */
  private def isPlace(e: Expression): Boolean =
      e match
        case i: Identifier => i.code == "$" + i.name
        case c: Call if Accesses.contains(c.name) =>
            c.argumentOption(1).exists(isPlace) && c.argumentOption(2).exists {
                case _: Literal         => true
                case f: FieldIdentifier => !f.code.contains("$")
                case _                  => false
            }
        case _ => false

  private def isArrayLiteral(e: Expression): Boolean =
      e match
        case b: Block => b.astChildren.l match
              case writes :+ (last: Identifier) =>
                  writes.nonEmpty && writes.forall {
                      case w: Call =>
                          w.name == Operators.assignment && w.argumentOption(1).exists {
                              case to: Call => to.name == Operators.indexAccess &&
                                  to.argumentOption(1).exists(_.code == last.code)
                              case _ => false
                          }
                      case _ => false
                  }
              case _ => false
        case _ => false

  private def isText(e: Expression): Boolean =
      e.isInstanceOf[Literal] && e.code.headOption.exists(c => c == '"' || c == '\'')

  /** Whether all elements are written out. A number is equal to a text that begins with it in older
    * versions of PHP, unless they are compared strictly.
    */
  private def hasFixedValues(array: Expression, strictly: Boolean): Boolean =
      isArrayLiteral(array) && array.astChildren.collectAll[Call].forall(w =>
          w.argumentOption(2).exists(v => if strictly then v.isInstanceOf[Literal] else isText(v))
      )

  private def hasFixedKeys(array: Expression): Boolean =
      isArrayLiteral(array) && array.astChildren.collectAll[Call].forall(w =>
          w.argumentOption(1).collect { case to: Call => to }.flatMap(_.argumentOption(2))
              .exists(_.isInstanceOf[Literal])
      )

  /** What a part of a method writes: variables by name, perhaps any variable, perhaps properties of
    * any object.
    */
  private final case class Writes(names: Set[String], anyVariable: Boolean, properties: Boolean):
    def ++(other: Writes): Writes =
        Writes(
          names ++ other.names,
          anyVariable || other.anyVariable,
          properties || other.properties
        )

  private val NoWrites = Writes(Set.empty, anyVariable = false, properties = false)

  private val Equal    = Set(Operators.equals, "<operator>.identical")
  private val NotEqual = Set(Operators.notEquals, "<operator>.notIdentical")
  private val Strict   = Set("<operator>.identical", "<operator>.notIdentical")

  private val Increments = Set(
    Operators.preIncrement,
    Operators.postIncrement,
    Operators.preDecrement,
    Operators.postDecrement
  )

  private val NumberChecks =
      Set("ctype_digit", "is_bool", "is_float", "is_int", "is_integer", "is_null", "is_numeric")

  private val NumberFilters = Set("FILTER_VALIDATE_INT", "FILTER_VALIDATE_FLOAT")

  /** Code that runs with the variables of the method and may write any of them. */
  private val WritesAnyVariable = Set(
    "eval",
    "extract",
    "include",
    "include_once",
    "parse_str",
    "require",
    "require_once"
  )

  /** `/^\d+$/`, `/^[0-9]{1,3}$/` or `/^(asc|desc)$/i` */
  private val FixedPattern =
      """([/#~@!%])\^(?:(?:\\d|\[0-9\])(?:[+*]|\{[\d,]+\})?|\((?:\?:)?[\w-]+(?:\|[\w-]+)*\))(?:\$|\\z)\1[iuDs]*""".r

  private val Reference = """(?<!&)&\s*\$(\w+)""".r
  private val Root      = """\$(\w+).*""".r

  /** Deeper expressions are left alone, since the walk runs on threads with a small stack. */
  private val MaxDepth = 200

  private final class TooDeep extends RuntimeException(null, null, false, false)

  private final class CheckedReads(method: Method, constants: Map[String, List[Expression]]):

    /** The code of the places that are checked, or nothing after an `exit`. */
    private type State = Option[Set[String]]

    private val reads = mutable.Set.empty[Long]
    private var depth = 0

    /** What is known at each `break` out of the `switch` statements around it. */
    private var breaks: List[mutable.ListBuffer[State]] = Nil

    // another name of a variable, or other code, may write it at any time
    private val shared: Set[String] =
      val calls = method.call.l
      val byReference = (calls.iterator.map(_.code) ++
          method.ast.isMethodRef.flatMap(_._refOut).collectAll[Method].map(_.code))
          .filter(_.contains("&"))
          .flatMap(Reference.findAllMatchIn(_).map(_.group(1)))
      val declared = calls.iterator.filter(_.name == "global").argument.isIdentifier.name ++
          method.ast.isLocal.code.filter(_.startsWith("static ")).map(
            _.stripPrefix("static ").stripPrefix("$")
          )
      (byReference ++ declared).toSet

    /** What writes each variable: an assignment, or a call such as `array_push($ok, $x)`. */
    private lazy val writers: Map[String, List[Call]] =
        method.call.l.flatMap(c => writesOf(c).names.map(_ -> c)).groupMap(_._1)(_._2)

    private lazy val writesAnyVariable: Boolean = method.call.exists(writesOf(_).anyVariable)

    lazy val found: Set[Long] =
        try
          val start: State = Some(Set.empty)
          run(method.block, start)
          reads.toSet
        catch case _: TooDeep => Set.empty

    private def meet(a: State, b: State): State =
        (a, b) match
          case (Some(x), Some(y)) => Some(x.intersect(y))
          case _                  => a.orElse(b)

    private def without(state: State, writes: Writes): State =
        state.map(_.filterNot { place =>
            writes.anyVariable || writes.properties && place.contains("->") || (place match
              case Root(name) => writes.names.contains(name)
              case _          => true
            )
        })

    private def rootOf(e: Expression): Option[String] =
        e match
          case i: Identifier                        => Some(i.name)
          case c: Call if Accesses.contains(c.name) => c.argumentOption(1).flatMap(rootOf)
          case _                                    => None

    private def isWrite(call: Call): Boolean =
        call.name.startsWith(Operators.assignment) || Increments.contains(call.name)

    private def isBuiltin(call: Call): Boolean =
        call.methodFullName == call.name && !call._callOut.exists {
            case m: Method => !m.isExternal
            case _         => false
        }

    private def isFunction(call: Call, name: String): Boolean =
        call.name == name && isBuiltin(call)

    /** What the call itself writes, without its arguments. */
    private def writesOf(call: Call): Writes =
        if isWrite(call) then
          call.argumentOption(1) match
            case Some(target) =>
                val isNamedAtRunTime = target.ast.isIdentifier.exists(_.code.startsWith("$$")) ||
                    target.code.startsWith("${")
                Writes(
                  rootOf(target).toSet,
                  isNamedAtRunTime || rootOf(target).isEmpty,
                  target.ast.isCallTo(Operators.fieldAccess).nonEmpty
                )
            case None => NoWrites
        else if call.name.startsWith("<operator>") then NoWrites
        else if WritesAnyVariable.contains(call.name) && !call.argument.exists(
            PhpDefUse.isWrittenBy(call, _)
          )
        then
          Writes(Set.empty, anyVariable = true, properties = true)
        else
          val byReference = call._callOut.collect { case m: Method => m }.flatMap(_.parameter)
              .filter(_.evaluationStrategy == EvaluationStrategies.BY_REFERENCE)
              .flatMap(p =>
                  call.argument.filter(a =>
                      a.argumentIndex == p.index || p.isVariadic && a.argumentIndex > p.index ||
                          a.argumentName.contains(p.name)
                  )
              ).l
          val written = call.argument.filter(a => PhpDefUse.isWrittenBy(call, a)).l
          Writes(
            (byReference ++ written).flatMap(rootOf).toSet,
            anyVariable = false,
            properties = !isBuiltin(call)
          )

    private def writesIn(node: AstNode): Writes =
        node.ast.collectAll[Call].foldLeft(NoWrites)((all, call) => all ++ writesOf(call))

    private def text(e: Expression): Option[String] =
        Option.when(isPlace(e) && !rootOf(e).exists(shared.contains))(e.code)

    /** The array that is written out for `e`: itself, a variable with no other value or a constant.
      */
    private def arraysOf(e: Expression): List[Expression] =
        e match
          case i: Identifier
              if !writesAnyVariable && !shared.contains(i.name) && !method.parameter.exists(
                _.name == i.name
              ) =>
              writers.getOrElse(i.name, Nil) match
                case List(only)
                    if only.name == Operators.assignment &&
                        only.argumentOption(1).exists(_.isInstanceOf[Identifier]) =>
                    only.argumentOption(2).toList
                case _ => Nil
          case c: Call if c.name == Operators.fieldAccess && !c.code.contains("$") =>
              c.argumentOption(2).toList.flatMap(f => constants.getOrElse(f.code, Nil))
          case _ => List(e)

    private def isListOfValues(e: Expression, strictly: Boolean): Boolean =
        e match
          case c: Call if isFunction(c, "array_keys") && c.argument.size == 1 =>
              c.argumentOption(1).exists(isListOfKeys)
          case _ =>
              val arrays = arraysOf(e)
              arrays.nonEmpty && arrays.forall(hasFixedValues(_, strictly))

    private def isListOfKeys(e: Expression): Boolean =
      val arrays = arraysOf(e)
      arrays.nonEmpty && arrays.forall(hasFixedKeys)

    /** The places that are checked when the condition has come out as `truth`. */
    private def known(condition: Expression, truth: Boolean): Set[String] =
      def argument(i: Int): Option[Expression] = condition match
        case c: Call => c.argumentOption(i)
        case _       => None
      def both(one: Boolean): Set[String] =
        val sides = List(1, 2).map(i => argument(i).map(known(_, truth)).getOrElse(Set.empty))
        if truth == one then sides(0) ++ sides(1) else sides(0).intersect(sides(1))
      condition match
        case c: Call if c.name == Operators.logicalNot =>
            argument(1).map(known(_, !truth)).getOrElse(Set.empty)
        case c: Call if c.name == Operators.logicalAnd => both(true)
        case c: Call if c.name == Operators.logicalOr  => both(false)
        case c: Call if Equal.contains(c.name) || NotEqual.contains(c.name) =>
            val areEqual = Equal.contains(c.name) == truth
            (argument(1), argument(2)) match
              case (Some(a), Some(b)) =>
                  knownOfEqual(a, b, areEqual, Strict.contains(c.name)) ++
                      knownOfEqual(b, a, areEqual, Strict.contains(c.name))
              case _ => Set.empty
        case c: Call if !c.name.startsWith("<operator>") && isBuiltin(c) =>
            if truth then checkedBy(c)
            else if c.name == "isset" && c.argument.size == 1 then argument(1).flatMap(text).toSet
            else Set.empty
        // `if (!$c)`: nothing, zero or an empty text
        case place if !truth => text(place).toSet
        case _               => Set.empty
    end known

    private def knownOfEqual(
      a: Expression,
      b: Expression,
      areEqual: Boolean,
      strictly: Boolean
    ): Set[String] =
      val code = b.code.toLowerCase.stripPrefix("\\")
      a match
        case check: Call if !isPlace(check) =>
            code match
              case "true"  => if areEqual then known(check, true) else Set.empty
              case "false" => if areEqual then Set.empty else known(check, true)
              // the position of a value that was found can be a number too
              case "1" if check.name == "preg_match" && areEqual  => known(check, true)
              case "0" if check.name == "preg_match" && !areEqual => known(check, true)
              case _                                              => Set.empty
        case _ if !areEqual                                               => Set.empty
        case _ if isText(b)                                               => text(a).toSet
        case _ if code == "false" || code == "null"                       => text(a).toSet
        case _ if strictly && (b.isInstanceOf[Literal] || code == "true") => text(a).toSet
        case _                                                            => Set.empty
    end knownOfEqual

    /** The places that the function has checked when it returns true. */
    private def checkedBy(call: Call): Set[String] =
      def argument(i: Int): Option[Expression] = call.argumentOption(i)
      val isCheck = call.name match
        case "in_array" | "array_search" =>
            val strictly = argument(3).exists(_.code.toLowerCase == "true")
            argument(2).exists(isListOfValues(_, strictly))
        case "array_key_exists" | "key_exists" => argument(2).exists(isListOfKeys)
        case "filter_var" =>
            call.argument.size == 2 &&
            argument(2).exists(f => NumberFilters.contains(f.code.stripPrefix("\\")))
        case "preg_match" =>
            argument(1).flatMap(PhpCallbacks.literal).exists(FixedPattern.matches)
        case "empty" => call.argument.size == 1
        case name    => NumberChecks.contains(name)
      call.name match
        case "isset" =>
            call.argument.collectAll[Call].filter(c =>
                c.name == Operators.indexAccess && c.argumentOption(1).exists(isListOfKeys)
            ).flatMap(_.argumentOption(2)).flatMap(text).toSet
        case "preg_match" if isCheck => argument(2).flatMap(text).toSet
        case _ if isCheck            => argument(1).flatMap(text).toSet
        case _                       => Set.empty
    end checkedBy

    /** `state` with what the condition says, which has been evaluated before. */
    private def after(state: State, condition: Expression, truth: Boolean): State =
        state.map { places =>
          val news = known(condition, truth)
          if news.isEmpty then places
          else places ++ without(Some(news), writesIn(condition)).getOrElse(Set.empty)
        }

    private def runAll(nodes: List[AstNode], state: State): State =
        nodes.foldLeft(state)((now, node) => run(node, now))

    /** Runs a statement or an expression, and returns what is known after it. */
    private def run(node: AstNode, state: State): State =
        if state.isEmpty && breaks.isEmpty then state
        else
          depth += 1
          if depth > MaxDepth then throw new TooDeep
          val result = node match
            case place: Expression if isPlace(place) =>
                if state.exists(_.contains(place.code)) then reads.add(place.id())
                place.astChildren.collectAll[Expression].foldLeft(state)((s, e) => run(e, s))
            case c: Call             => runCall(c, state)
            case c: ControlStructure => runControl(c, state)
            case r: Return =>
                runAll(r.astChildren.l, state)
                None
            case _: Method | _: TypeDecl => state
            case other                   => runAll(other.astChildren.l, state)
          depth -= 1
          result

    private def runCall(call: Call, state: State): State =
      def argument(i: Int) = call.argumentOption(i)
      (call.name, argument(1), argument(2)) match
        case (Operators.logicalAnd | Operators.logicalOr, Some(a), Some(b)) =>
            val goesOn = call.name == Operators.logicalAnd
            val first  = run(a, state)
            meet(run(b, after(first, a, goesOn)), after(first, a, !goesOn))
        case (Operators.conditional, Some(a), Some(b)) =>
            val first = run(a, state)
            val other = after(first, a, truth = false)
            meet(run(b, after(first, a, truth = true)), argument(3).fold(other)(run(_, other)))
        case ("<operator>.elvis", Some(a), Some(b)) =>
            val first = run(a, state)
            meet(first, run(b, after(first, a, truth = false)))
        case ("<operator>.coalesce", Some(a), Some(b)) =>
            val first = run(a, state)
            meet(first, run(b, first))
        case _ if isWrite(call) =>
            val value = argument(2).fold(state)(run(_, state))
            // the place that is written is not read
            val indexes = argument(1).toList.flatMap(indexesOf)
            val written = without(runAll(indexes, value), writesOf(call))
            val fixed = Option.when(
              call.name == Operators.assignment && argument(2).exists(_.isInstanceOf[Literal])
            )(argument(1)).flatten.collect { case i: Identifier => i }.flatMap(text)
            written.map(_ ++ fixed)
        case ("exit", _, _) if isBuiltin(call) =>
            runAll(call.astChildren.l, state)
            None
        case _ =>
            // an argument that the call writes stands for its new value as well
            val writes = writesOf(call)
            val parts = call.astChildren.l.flatMap {
                case e: Expression if rootOf(e).exists(writes.names.contains) => indexesOf(e)
                case other                                                    => List(other)
            }
            without(runAll(parts, state), writes)
      end match
    end runCall

    private def indexesOf(target: Expression): List[Expression] =
        target match
          case c: Call if Accesses.contains(c.name) =>
              c.argumentOption(1).toList.flatMap(indexesOf) ++ c.argumentOption(2)
          case _: Identifier => Nil
          case other         => List(other)

    private def runControl(node: ControlStructure, state: State): State =
      val parts = node.astChildren.l
      node.controlStructureType match
        case ControlStructureTypes.IF =>
            parts match
              case (condition: Expression) :: body :: rest =>
                  val first = run(condition, state)
                  val other = after(first, condition, truth = false)
                  meet(run(body, after(first, condition, truth = true)), runAll(rest, other))
              case _ => without(state, writesIn(node))
        case ControlStructureTypes.SWITCH | ControlStructureTypes.MATCH =>
            parts match
              case (condition: Expression) :: (body: Block) :: Nil =>
                  runCases(
                    condition,
                    body.astChildren.l,
                    run(condition, state),
                    node.controlStructureType == ControlStructureTypes.MATCH
                  )
              case _ => without(state, writesIn(node))
        case ControlStructureTypes.BREAK | ControlStructureTypes.CONTINUE =>
            breaks.foreach(_.addOne(state))
            None
        case ControlStructureTypes.THROW =>
            runAll(parts, state)
            None
        case ControlStructureTypes.WHILE =>
            val always = without(state, writesIn(node))
            parts match
              case (condition: Expression) :: body =>
                  runAll(body, after(run(condition, always), condition, truth = true))
              case _ =>
            always
        // parts of a loop or of a `try` can follow any other
        case _ =>
            val always = without(state, writesIn(node))
            parts.foreach(run(_, always))
            always
      end match
    end runControl

    private def runCases(
      condition: Expression,
      body: List[AstNode],
      before: State,
      isMatch: Boolean
    ): State =
      val left       = mutable.ListBuffer.empty[State]
      val outer      = breaks
      var now: State = None
      var hasDefault = false
      if !isMatch then breaks = left :: outer
      body.foreach {
          case target: JumpTarget =>
              val label = target.code.stripPrefix("case ")
              hasDefault ||= target.name == "default"
              val isFixed = target.code.startsWith("case ") && !label.contains("$") &&
                  (label.startsWith("\"") && label.endsWith("\"") && !label.contains("\" ") ||
                      isMatch && ConstantLabel.matches(label))
              val entered =
                  if isFixed then before.map(_ ++ text(condition)) else before
              now = meet(now, entered)
          case statement =>
              now = run(statement, now)
              if isMatch then
                left.addOne(now)
                now = None
      }
      breaks = outer
      val end = left.foldLeft(now)(meet)
      if hasDefault || isMatch then end else meet(end, before)
    end runCases
  end CheckedReads

  private val ConstantLabel = """-?[\w.\\]+(::\w+)?""".r
end PhpCheckedValues
