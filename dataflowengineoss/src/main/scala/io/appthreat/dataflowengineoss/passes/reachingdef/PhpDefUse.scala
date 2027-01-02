package io.appthreat.dataflowengineoss.passes.reachingdef

import io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics.Sources
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{ControlStructureTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding

import scala.annotation.tailrec
import scala.collection.Set

/** The definitions of a PHP method that reach a use without naming the same variable or element.
  *
  * PHP decides some names when it runs. `$a[$k] = $v` may write the element `$a["id"]`,
  * `extract($a)` and `$$k = $v` may write any variable, and `compact("id")` reads the variable
  * `$id` without writing its name as one. [[UsageAnalyzer]] compares the code of a use with the
  * code of a definition, and none of these compare equal.
  *
  * Such a definition says only that the variable may have been written. It is left out where the
  * use is certain to see a later value: the variable or element is assigned by name on every path
  * to the use, and the uncertain write cannot run again after that assignment.
  *
  * @param in
  *   the definitions that reach each node, the solution of the reaching definition problem
  */
private[reachingdef] class PhpDefUse(
  method: Method,
  in: Map[StoredNode, Set[Definition]],
  numberToNode: Map[Definition, StoredNode]
):
  import PhpDefUse.*

  /** What may be written: the elements under a path, or the variables with certain names. */
  private sealed trait Write:
    /** the definition in the solution that stands for the write */
    def definition: StoredNode

  /** `target = value` or `$a[] = value`; `overwrites` when nothing of the old value stays. */
  private case class ToPath(
    definition: StoredNode,
    call: Call,
    path: Path,
    overwrites: Boolean
  ) extends Write

  /** A write of variables chosen at run time. `names` gives the value written to a variable. */
  private case class ToVariables(
    definition: StoredNode,
    call: Call,
    keepsExisting: Boolean,
    names: String => Option[StoredNode]
  ) extends Write

  private val numbers: Map[StoredNode, Definition] = numberToNode.map(_.swap)

  private val calls: List[Call] = method.call.filter(numbers.contains).l

  private val pathWrites: List[ToPath] = calls.flatMap { call =>
    val target = call.argumentOption(1)
    if call.name.startsWith(Operators.assignment) then
      target.flatMap(t =>
          pathOf(t).map(ToPath(t, call, _, call.name == Operators.assignment))
      )
    else if call.name == "array_push" then
      target.flatMap(t => pathOf(t).map(ToPath(t, call, _, overwrites = false)))
    else None
  }

  private val writesOf: Map[String, List[ToPath]] = pathWrites.groupBy(_.path.variable)

  /** What leaves nothing of the old value: `$a["x"] = v` and `unset($a["x"])`, by variable. */
  private val replacements: Map[String, List[ToPath]] =
    val unsets = calls.filter(_.name == Unset).flatMap(call =>
        call.argument.flatMap(a => pathOf(a).map(ToPath(a, call, _, overwrites = true)))
    )
    (pathWrites.filter(_.overwrites) ++ unsets).groupBy(_.path.variable)

  /** The replacements of a single element of an array or a property of an object that is read in
    * the method. A property that is written under a second name of the object is written by another
    * definition.
    */
  private val partReplacements: Map[String, List[ToPath]] =
    lazy val propertiesRead =
        calls.filter(c => isRead(c) && givesWhatWasWritten(c)).flatMap(pathOf).toSet
    replacements.map((variable, writes) =>
        variable -> writes.filter(w =>
            isElement(w.path) || w.path.keys.nonEmpty && propertiesRead.exists(
              w.path.isCertainPrefixOf
            )
        )
    ).filter(_._2.nonEmpty)

  private val variableWrites: List[ToVariables] = calls.flatMap { call =>
      if call.name.startsWith(Operators.assignment) then
        call.argumentOption(1).filter(isNamedAtRunTime).map { target =>
          val names = constantNames(target, call)
          ToVariables(
            target,
            call,
            keepsExisting = false,
            name => Option.when(names.forall(_.contains(name)))(target)
          )
        }
      else if call.name == "extract" then extracted(call)
      else if ParseStr.contains(call.name) && call.argument.size == 1 then
        Some(ToVariables(call, call, keepsExisting = false, _ => Some(call)))
      else None
  }

  /** `extract($a, flags, prefix)`. The names are known when the array is written in place. */
  private def extracted(call: Call): Option[ToVariables] =
      call.argumentOption(1).map { array =>
        val flags = call.argumentOption(2).map(_.code).getOrElse("")
        val prefix = Option.when(flags.contains("EXTR_PREFIX_ALL"))(
          call.argumentOption(3).flatMap(literalValue).map(_ + "_")
        ).flatten
        val elements = array match
          case block: Block => PhpDefUse.literalElements(block)
          case _            => None
        def value(name: String): Option[StoredNode] =
            elements match
              case Some(byKey) => byKey.get(name)
              case None        => Some(call)
        ToVariables(
          call,
          call,
          keepsExisting = flags.contains("EXTR_SKIP"),
          name =>
              prefix match
                case Some(p) => Option.when(name.startsWith(p))(name.drop(p.length)).flatMap(value)
                case None    => value(name)
        )
      }

  /** The variables a `$$name` may stand for: those its literal assignments give, `None` for any. */
  private def constantNames(expr: Expression, at: StoredNode): Option[scala.Predef.Set[String]] =
      expr match
        case i: Identifier =>
            val assigned = in(at).iterator.map(numberToNode).collect {
                case d: Identifier if d.name == i.name && !isNamedAtRunTime(d) => d
            }.toList
            val values = assigned.map(d =>
                d.inCall.find(_.name == Operators.assignment).filter(_ => d.argumentIndex == 1)
                    .flatMap(_.argumentOption(2)).flatMap(literalValue)
            )
            Option.when(values.nonEmpty && values.forall(_.isDefined))(values.flatten.toSet)
        case _ => None

  /** Whether the method has anything for this class to answer. */
  private val hasUncertainWrites: Boolean =
      variableWrites.nonEmpty || pathWrites.exists(w =>
          w.path.keys.size > 1 || w.path.keys.contains(None)
      )

  /** `$a[$k]`, read or written. */
  private def hasUncertainReads: Boolean =
      calls.exists(c =>
          c.name == Operators.indexAccess && c.argumentOption(2).exists(!_.isInstanceOf[Literal])
      )

  /** The definitions that `use` at `node` may see beyond those whose code matches. */
  def reaching(node: StoredNode, use: StoredNode): List[StoredNode] =
      use match
        case expr: Expression if isNamedAtRunTime(expr) =>
            val names = constantNames(expr, node)
            val live  = in(node)
            pathWrites.filter(w =>
                w.path.keys.isEmpty && names.forall(_.contains(w.path.variable)) &&
                    live.contains(numbers(w.definition))
            ).map(_.definition)
        case expr: Expression =>
            val whole = pathOf(outermost(expr))
            pathOf(expr).toList.flatMap(reachingPath(node, use, _, whole))
        case p: MethodParameterOut => reachingPath(node, use, Path(p.name, Nil), None)
        case _                     => Nil

  /** @param whole
    *   the path the source reads, of which `path` is the beginning
    */
  private def reachingPath(
    node: StoredNode,
    use: StoredNode,
    path: Path,
    whole: Option[Path]
  ): List[StoredNode] =
    lazy val live  = in(node)
    lazy val named = writesOf.getOrElse(path.variable, Nil)
    def isLive(w: Write): Boolean =
        w.definition != use && numbers.get(w.definition).exists(live.contains)
    def replacedAfter(call: Call): Boolean =
        replacements.getOrElse(path.variable, Nil).exists(w =>
            w.call != call && w.path.isCertainPrefixOf(path) && isLive(w) &&
                dominates(w.call, node) && !order.after(w.call).contains(call)
        )

    val fromElements =
        if path.keys.isEmpty && !named.exists(_.path.keys.size > 1) && !named.exists(w =>
              w.path.keys.contains(None)
          ) && !path.keys.contains(None) && !hasPrefixWrites(named, path)
        then Nil
        else
          named.filter(w =>
              w.path.keys.nonEmpty && w.path.overlaps(path) &&
                  whole.forall(w.path.overlaps) && isLive(w) && !replacedAfter(w.call)
          ).map(_.definition)

    val fromVariables =
        if variableWrites.isEmpty || Sources.superglobals.contains(path.variable) ||
          NeverWrittenByName.contains(path.variable)
        then Nil
        else
          variableWrites.filter(w =>
              isLive(w) && !replacedAfter(w.call) &&
                  !(w.keepsExisting && isAssignedBefore(path.variable, w.call))
          ).flatMap(_.names(path.variable)).filter(_ != use)

    fromElements ++ fromVariables
  end reachingPath

  /** Whether `use` at `node` reads an element or a property that has been written by name, or
    * removed, on every path since `definition`: nothing of `$a = $_GET` is in `$a["x"]` after
    * `$a["x"] = 1`.
    */
  def isReplaced(definition: StoredNode, use: StoredNode, node: StoredNode): Boolean =
      use match
        case read: Expression if partReplacements.nonEmpty =>
            pathOf(outermost(read)).exists { path =>
                partReplacements.getOrElse(path.variable, Nil).exists(w =>
                    w.path.isCertainPrefixOf(path) && (
                      if w.definition == definition then w.call.name == Unset
                      else
                        w.call != node && dominates(w.call, node) && isOver(definition, w.call)
                    )
                )
            }
        case _ => false

  /** Whether `definition` is made before `call` runs, and not again after it. */
  private def isOver(definition: StoredNode, call: Call): Boolean =
    val at = definition match
      case e: Expression if pathOf(e).isDefined => e.inCall.nextOption()
      case c: Call                              => Some(c)
      case _                                    => None
    definition.isInstanceOf[MethodParameterIn] ||
    at.exists(c => c != call && !order.after(call).contains(c))

  private def hasPrefixWrites(named: List[ToPath], path: Path): Boolean =
      named.exists(w => w.path.keys.nonEmpty && w.path.keys.size < path.keys.size)

  private def isAssignedBefore(variable: String, call: Call): Boolean =
      method.parameter.name.contains(variable) ||
          writesOf.getOrElse(variable, Nil).exists(w =>
              w.overwrites && w.path.keys.isEmpty && dominates(w.call, call)
          )

  /** The variables that `compact` and `get_defined_vars` read. */
  def variablesRead(call: Call): List[StoredNode] =
      if call.name != "compact" && call.name != "get_defined_vars" then Nil
      else
        val written = call.argument.l
        val names =
            if call.name == "get_defined_vars" then None
            else
              val literals = written.flatMap(_.ast.isLiteral).flatMap(literalValue).toSet
              Option.when(written.forall(a => a.isInstanceOf[Literal] || a.isInstanceOf[Block]))(
                literals
              )
        val live = in(call).iterator.map(numberToNode).toList
        val byName = live.collect {
            case p: MethodParameterIn if p.name != "this" && names.forall(_.contains(p.name)) => p
            case i: Identifier
                if names.forall(_.contains(i.name)) && isWriteTarget(i) &&
                    !isNamedAtRunTime(i) => i
        }
        val elements = pathWrites.filter(w =>
            w.path.keys.nonEmpty && names.forall(_.contains(w.path.variable)) &&
                numbers.get(w.definition).exists(in(call).contains)
        ).map(_.definition)
        val uncertain = names.toList.flatten.flatMap(n =>
            variableWrites.filter(w => numbers.get(w.definition).exists(in(call).contains))
                .flatMap(_.names(n))
        )
        (byName ++ elements ++ uncertain).distinct

  private def isWriteTarget(i: Identifier): Boolean =
      i.argumentIndex == 1 && i.inCall.exists(c =>
          c.name.startsWith(Operators.assignment) || c.name == "array_push"
      ) || i.inCall.exists(c => !c.name.startsWith("<operator"))

  private val order = new CfgOrder

  private def dominates(call: Call, node: StoredNode): Boolean =
      node match
        // an output parameter follows the last statements, of which there may be several
        case _: MethodParameterOut | _: MethodReturn => false
        case n: CfgNode if n.method == method        => order.dominatorsOf(n).contains(call)
        case _                                       => false

  val isTrivial: Boolean =
      !hasUncertainWrites && !hasUncertainReads && partReplacements.isEmpty && !calls.exists(c =>
          c.name == "compact" || c.name == "get_defined_vars"
      ) && !method.ast.isIdentifier.exists(isNamedAtRunTime)
end PhpDefUse

private[dataflowengineoss] object PhpDefUse:

  private val declaredByGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Option[scala.Predef.Set[String]]]()
  )

  /** The properties that the classes of the project declare, or None where no class has a `__get`.
    */
  private def declaredBesideMagic(graph: overflowdb.Graph): Option[scala.Predef.Set[String]] =
      declaredByGraph.computeIfAbsent(
        graph,
        graph =>
          val cpg = Cpg(using graph)
          Option.when(cpg.method.nameExact("__get").nonEmpty)(cpg.member.name.toSet)
      )

  /** Whether the read of a property, or of an element in it, calls no `__get`, which may give
    * something else.
    */
  @tailrec
  private def givesWhatWasWritten(read: Expression): Boolean =
      read match
        case access: Call if access.name == Operators.fieldAccess =>
            declaredBesideMagic(access.graph).forall(declared =>
                access.argumentOption(2).exists {
                    case field: FieldIdentifier => declared.contains(field.canonicalName)
                    case _                      => false
                }
            ) && (access.argumentOption(1) match
              case Some(inner: Call) => givesWhatWasWritten(inner)
              case _                 => true
            )
        case access: Call if access.name == Operators.indexAccess =>
            access.argumentOption(1) match
              case Some(inner) => givesWhatWasWritten(inner)
              case None        => false
        case _ => true

  private val ParseStr           = scala.Predef.Set("parse_str", "mb_parse_str")
  private val NeverWrittenByName = scala.Predef.Set("this", "GLOBALS")
  private val Unset              = "unset"

  /** `$a["b"][$k]->c`: a variable and the elements and properties read from it, `None` for a key
    * that is not a constant.
    */
  final case class Path(variable: String, keys: List[Option[String]]):

    /** Whether one of the two can be a part of the other, or both the same. */
    def overlaps(other: Path): Boolean =
        variable == other.variable && keys.zip(other.keys).forall {
            case (Some(a), Some(b)) => a == b
            case _                  => true
        }

    def isCertainPrefixOf(other: Path): Boolean =
        variable == other.variable && keys.forall(_.isDefined) && other.keys.startsWith(keys)

  /** Whether the path leads to an element of an array by constant keys, and not to a property,
    * which an object may have under a second name.
    */
  private def isElement(path: Path): Boolean =
      path.keys.nonEmpty && path.keys.forall(_.exists(!_.startsWith("->")))

  def pathOf(expr: StoredNode): Option[Path] =
      expr match
        case i: Identifier if !isNamedAtRunTime(i) => Some(Path(i.name, Nil))
        case c: Call if c.name == Operators.indexAccess =>
            c.argumentOption(1).flatMap(pathOf).map(p => p.copy(keys = p.keys :+ keyOf(c)))
        case c: Call if c.name == Operators.fieldAccess =>
            c.argumentOption(1).flatMap(pathOf).map(p => p.copy(keys = p.keys :+ keyOf(c)))
        case _ => None

  /** The element or property that the access reads, if it is known. */
  private def keyOf(access: Call): Option[String] =
      access.argumentOption(2).flatMap {
          case f: FieldIdentifier if access.name == Operators.fieldAccess =>
              Some(s"->${f.canonicalName}")
          case key if access.name == Operators.indexAccess => literalValue(key)
          case _                                           => None
      }

  /** The elements that lead from `base`, any expression, to `part`, an access into it. */
  def keysBetween(base: Expression, part: Expression): List[Option[String]] =
    @tailrec
    def from(at: Expression, keys: List[Option[String]]): List[Option[String]] =
        at match
          case access: Call if access != base =>
              access.argumentOption(1) match
                case Some(inner) => from(inner, keyOf(access) :: keys)
                case None        => keys
          case _ => keys
    from(part, Nil)

  def literalValue(expr: StoredNode): Option[String] =
      expr match
        case l: Literal =>
            val code = l.code
            if code.length >= 2 && (code.head == '"' || code.head == '\'') && code.last == code.head
            then Some(code.substring(1, code.length - 1))
            else Some(code)
        case _ => None

  /** The element read furthest into `e`: `$a["b"]["c"]` for `$a["b"]` in it. */
  def outermost(e: Expression): Expression =
      if e.argumentIndex != 1 then e
      else
        e.inCall.find(c => c.name == Operators.indexAccess || c.name == Operators.fieldAccess)
            .fold(e)(outermost)

  /** The element that `outer` begins in the enclosing function and `inner` in a closure, when the
    * first is written and may be the second.
    */
  def sameElement(outer: Identifier, inner: Identifier): Option[(Expression, Expression)] =
    val write = outermost(outer)
    val read  = outermost(inner)
    if write == outer || write.argumentIndex != 1 ||
      !write.inCall.exists(_.name.startsWith(Operators.assignment))
    then None
    else
      for
        w <- pathOf(write)
        r <- pathOf(read)
        if w.overlaps(r)
      yield (write, read)

  /** The elements of an array written in place, by key, when every key is a literal. */
  private def literalElements(block: Block): Option[scala.Predef.Map[String, StoredNode]] =
    val calls = block.astChildren.isCall.l
    val keyed = calls.filter(_.name == Operators.assignment).flatMap(_.argumentOption(1))
        .collect { case target: Call => target }
        .flatMap(t => t.argumentOption(2).flatMap(literalValue).map(_ -> t))
    val unpacks = calls.exists(_.argumentOption(2).exists {
        case c: Call => ArgumentBinding.IterableUnpackCalls.contains(c.name)
        case _       => false
    })
    Option.when(keyed.size == calls.size && !unpacks)(keyed.toMap)

  /** What a read of an element sees of `$a = ["x" => 1, "y" => ["z" => 2]]`: only the element, and
    * nothing when the array has none of that key. The same goes for a property of `$a = (object)
    * ["x" => 1]`. Any other definition is seen as it is.
    */
  def elementSeen(definition: StoredNode, read: StoredNode): Option[StoredNode] =
    def find(
      at: StoredNode,
      value: Option[Expression],
      keys: List[Option[String]]
    ): Option[StoredNode] =
        (value, keys) match
          case (Some(array: Block), Some(key) :: rest) if !key.startsWith("->") =>
              findIn(array, key, at, rest)
          case (Some(ObjectOf(array)), Some(s"->$property") :: rest) =>
              findIn(array, property, at, rest)
          case _ => Some(at)
    def findIn(
      array: Block,
      key: String,
      at: StoredNode,
      rest: List[Option[String]]
    ): Option[StoredNode] =
        literalElements(array) match
          case Some(elements) => elements.get(key).flatMap(e => find(e, assignedTo(e), rest))
          case None           => Some(at)
    (definition, read) match
      case (i: Identifier, access: Call)
          if access.name == Operators.indexAccess || access.name == Operators.fieldAccess =>
          pathOf(outermost(access)).filter(_.variable == i.name).fold(Some(i)) { path =>
              find(i, assignedTo(i), path.keys)
          }
      case _ => Some(definition)
  end elementSeen

  /** The array in `(object) [...]`. */
  private object ObjectOf:
    def unapply(value: Expression): Option[Block] =
        value match
          case cast: Call
              if cast.name == Operators.cast &&
                  cast.argumentOption(1).exists(_.code.equalsIgnoreCase("object")) =>
              cast.argumentOption(2).collect { case array: Block => array }
          case _ => None

  /** The value that `target = value` assigns. */
  private def assignedTo(target: StoredNode): Option[Expression] =
      target match
        case e: Expression if e.argumentIndex == 1 =>
            e.inCall.find(_.name == Operators.assignment).flatMap(_.argumentOption(2))
        case _ => None

  /** `$k` in `$a[$k] = v` */
  def isWrittenKey(node: Expression): Boolean =
      node.argumentIndex == 2 && !node.isInstanceOf[Literal] &&
          node.inCall.exists(isWrittenElement) && ArgumentBinding.isPhp(node)

  private val ChangesOperand = Set(
    Operators.postIncrement,
    Operators.postDecrement,
    Operators.preIncrement,
    Operators.preDecrement,
    // `$a[] = v`
    "array_push"
  )

  /** `$a[$k]` in `$a[$k] = v`, `$a[$k]++`, `$a[$k][] = v` and in `$a[$k]["x"] = v` */
  @tailrec
  def isWrittenElement(access: Call): Boolean =
      access.name == Operators.indexAccess && access.argumentIndex == 1 &&
          (access._argumentIn.nextOption() match
            case Some(outer: Call)
                if outer.name.startsWith(Operators.assignment) ||
                    ChangesOperand.contains(outer.name) => true
            case Some(outer: Call) => isWrittenElement(outer)
            case _                 => false
          )

  /** `$o->p = v`, also of a part of the property, and of an object in an array: `$a[0]->p = v`. */
  def isPropertyWrite(target: StoredNode): Boolean =
      pathOf(target).exists(_.keys.flatten.exists(_.startsWith("->")))

  /** Whether `node` is the variable, or a part of it, in a place where nothing is assigned to it.
    */
  def isReadOf(node: Expression, variable: String): Boolean =
      pathOf(node).exists(_.variable == variable) && assignedBy(node).isEmpty

  /** Whether `node` is a variable, or a part of one, in a place where nothing is assigned to it. */
  def isRead(node: Expression): Boolean = pathOf(node).isDefined && assignedBy(node).isEmpty

  private def assignedBy(target: Expression): Option[Call] =
      if target.argumentIndex != 1 then None
      else target.inCall.find(_.name.startsWith(Operators.assignment))

  /** Whether a definition of a parameter passed by value is not visible to the caller. */
  def staysInCallee(definition: StoredNode, param: List[MethodParameterIn]): Boolean =
      definition match
        case target: Expression
            if target.argumentIndex == 1 && target.inCall.exists(c =>
                c.name.startsWith(Operators.assignment) || c.name == "array_push"
            ) =>
            target match
              case _: Identifier => true
              case access: Call  =>
                  // `$p["k"] = v` on an object with ArrayAccess is visible
                  access.name == Operators.indexAccess && !isPropertyWrite(access) &&
                  param.exists(p => ArrayTypes.contains(p.typeFullName.toLowerCase))
              case _ => false
        // `sort($p)` sorts the array of the callee
        case i: Identifier => i.inCall.exists(isWrittenBy(_, i))
        case _             => false

  /** Whether a function of PHP gives the argument, a variable, another value. */
  def isWrittenBy(call: Call, argument: Expression): Boolean =
      call.methodFullName == call.name &&
          WritesVariable.get(call.name).exists(_ == argument.argumentIndex)

  /** The functions of PHP that give one of their arguments, a variable, another value, and that do
    * not change an object.
    */
  private val WritesVariable = scala.Predef.Map(
    "preg_match"     -> 3,
    "preg_match_all" -> 3,
    "parse_str"      -> 2,
    "similar_text"   -> 3,
    "str_ireplace"   -> 4,
    "str_replace"    -> 4
  ) ++ List(
    "array_multisort",
    "array_pop",
    "array_push",
    "array_shift",
    "array_splice",
    "array_unshift",
    "arsort",
    "asort",
    "end",
    "krsort",
    "ksort",
    "natcasesort",
    "natsort",
    "next",
    "prev",
    "reset",
    "rsort",
    "settype",
    "shuffle",
    "sort",
    "uasort",
    "uksort",
    "usort"
  ).map(_ -> 1)

  private val ArrayTypes = scala.Predef.Set("any", "array", "?array", "mixed", "iterable")

  /** The expressions whose value a statement hands on: a `throw`'s operand, a `match`'s results. */
  def valuesOf(statement: ControlStructure): List[Expression] =
      statement.controlStructureType match
        case ControlStructureTypes.THROW =>
            statement.astChildren.collectAll[Expression].l.takeRight(1)
        case ControlStructureTypes.MATCH =>
            statement.astChildren.collectAll[Block].l.lastOption.toList
                .flatMap(_.astChildren.collectAll[Expression])
        case _ => Nil

  /** What takes the value of a `match`: the variable it is assigned to, or the call, `return` or
    * `yield` it is an operand of.
    */
  def takerOf(statement: ControlStructure): Option[StoredNode] =
      if statement.controlStructureType != ControlStructureTypes.MATCH then None
      else
        Option(statement.astParent).flatMap {
            case c: Call if c.name.startsWith(Operators.assignment) => c.argumentOption(1)
            case c: Call                                            => Some(c)
            case r: Return                                          => Some(r)
            case GeneratorYield(y)                                  => Some(y)
            case _                                                  => None
        }

  /** `$$name`, `${expr}`: a variable whose name is a value. php2atom writes `$$x` as the identifier
    * `x` with the code `$$x`, so its name alone does not tell it from `$x`.
    */
  def isNamedAtRunTime(node: StoredNode): Boolean =
      node match
        case i: Identifier => i.code.startsWith("$$")
        case c: Call =>
            c.code.startsWith("$$") || (c.code.startsWith("$") && c.name == "<operator>.concat")
        case _ => false
end PhpDefUse
