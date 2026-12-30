package io.appthreat.x2cpg.passes.callgraph

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{EvaluationStrategies, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.PhpCallbacks

import java.util.Locale
import scala.collection.mutable

/** What a PHP expression may hold, as far as it decides which function a call runs. */
private[callgraph] enum PhpValue:
  /** An object: of exactly this class, or of it or a subclass. */
  case Instance(cls: TypeDecl, exact: Boolean)

  /** A string: the name of a function, method or class. */
  case Text(value: String)

  /** A closure, or `f(...)`. */
  case Function(method: Method)

  /** What a call to a function with a `yield` returns. */
  case Generator(function: Method)

  /** An array, by the keys that are literals. */
  case Elements(entries: List[(Option[String], Expression)])

  /** Something a library returns or holds. */
  case External

  /** Something nothing in the project says more about: a parameter no call passes, or a property no
    * assignment sets.
    */
  case Open

  /** Something that was not worked out: an expression this file does not read, or what lies beyond
    * a limit. It says only that the other values found may not be all there are.
    */
  case Unknown
end PhpValue

/** The values of expressions, for [[PhpCallLinker]]: the objects and functions that the project's
  * assignments, arguments and `return` statements put into variables, properties and arrays.
  *
  * The order of the statements is not looked at: a variable holds what any assignment in its
  * function gives it. Properties are told apart by name and class, not by object.
  *
  * Every answer is kept. One question follows at most [[PhpValues.MaxDepth]] steps through
  * variables, properties and calls, and visits at most [[PhpValues.MaxSteps]] expressions; what
  * lies beyond is `Unknown`.
  */
private[callgraph] class PhpValues(cpg: Cpg, classes: PhpValues.Classes):

  import PhpValue.*
  import PhpValues.*

  private type Values = Set[PhpValue]
  private val Nothing: Values  = Set.empty
  private val NotKnown: Values = Set(Unknown)

  private val known      = mutable.HashMap.empty[Long, Values]
  private val variables  = mutable.HashMap.empty[(Long, String), Values]
  private val properties = mutable.HashMap.empty[(String, Set[Long]), Values]
  private var steps      = 0
  private var truncated  = false
  private var nested     = 0
  private val unfinished = mutable.HashSet.empty[Any]

  /** Evaluates once per key. An answer cut short by a limit, or by a value that depends on itself,
    * is kept only for the question that was asked first, so that it does not stand for a question
    * with more steps left.
    */
  private def memoised[K](cache: mutable.Map[K, Values], key: K, depth: Int)(
    compute: => Values
  ): Values =
      cache.get(key) match
        case Some(result) => result
        // the value depends on itself, which adds nothing to it
        case None if unfinished.contains(key) =>
            truncated = true
            Nothing
        case None if depth > MaxDepth || nested > MaxNesting || steps > MaxSteps =>
            truncated = true
            NotKnown
        case None =>
            val outermost      = nested == 0
            val outerTruncated = truncated
            if outermost then steps = 0
            truncated = false
            steps += 1
            nested += 1
            unfinished += key
            val result =
                try
                  val all = compute
                  if all.sizeIs > MaxValues then all.take(MaxValues) + Unknown else all
                finally
                  nested -= 1
                  unfinished -= key
            if !truncated || outermost then cache(key) = result
            truncated = truncated || outerTruncated
            if outermost then
              truncated = false
              steps = 0
            result

  def of(e: Expression, depth: Int): Values =
      e match
        case l: Literal =>
            val code = l.code
            if code.nonEmpty && (code.head == '"' || code.head == '\'') then
              PhpCallbacks.literal(l).map(Text(_)).toSet
            else Nothing
        case t: TypeRef    => classNames(t)
        case r: MethodRef  => orNotKnown(r._refOut.collectAll[Method].map(Function(_)).toSet)
        case i: Identifier => ofVariable(i.method, i.name, depth)
        case b: Block      => memoised(known, b.id(), depth)(ofBlock(b, depth))
        case c: Call       => memoised(known, c.id(), depth)(ofCall(c, depth + 1))
        case _             => NotKnown

  private def orNotKnown(found: Values): Values = if found.isEmpty then NotKnown else found

  private def classNames(t: TypeRef): Values =
      if Keywords.contains(lower(t.typeFullName)) then
        classes.named(t.typeFullName, t.method).map(td => Text(td.fullName)).toSet
      else Set(Text(t.typeFullName))

  // ---- what is written where ----

  private type Target = (Long, String)

  private val variableWrites = mutable.HashMap.empty[Target, mutable.ListBuffer[Expression]]
  private val variableElements =
      mutable.HashMap.empty[Target, mutable.ListBuffer[(Option[String], Expression)]]
  private val propertyWrites =
      mutable.HashMap.empty[String, mutable.ListBuffer[(Call, Expression)]]
  private val propertyElements =
      mutable.HashMap.empty[String, mutable.ListBuffer[(Call, (Option[String], Expression))]]
  private val globalsOf      = mutable.HashMap.empty[Long, Set[String]]
  private val globalWrites   = mutable.HashMap.empty[String, mutable.ListBuffer[Expression]]
  private val checkedAgainst = mutable.HashMap.empty[Target, mutable.ListBuffer[Expression]]

  /** What is also written in ways that are not looked at: through a reference, or by a name that is
    * computed.
    */
  private val variablesByReference     = mutable.HashSet.empty[Target]
  private val propertiesByReference    = mutable.HashSet.empty[String]
  private val methodsNamingAtRunTime   = mutable.HashSet.empty[Long]
  private val propertiesNamedAtRunTime = mutable.ListBuffer.empty[Call]

  /** The functions of the project that take a parameter by reference, with its positions. */
  private val referenceParameters: Map[String, Set[Int]] =
      cpg.parameter.filter(_.evaluationStrategy == EvaluationStrategies.BY_REFERENCE).l
          .groupMap(p => lower(p.method.name))(_.index).view.mapValues(_.toSet).toMap

  private val capturedByReference: Set[String] =
      cpg.local.filter(l => l.closureBindingId.isDefined && l.code.startsWith("&")).name.toSet

  private def referenced(target: Expression): Unit =
      target match
        case i: Identifier => variablesByReference += ((methodId(i), i.name))
        case c: Call if c.name == Operators.fieldAccess =>
            memberName(c).foreach(propertiesByReference += _)
        case c: Call if c.name == Operators.indexAccess => c.argumentOption(1).foreach(referenced)
        // `foreach ($a as &$v)`
        case c: Call if c.name == "current" =>
            c.argumentOption(0).collect { case i: Identifier => i }.foreach { iterator =>
                iterator.method.ast.isIdentifier.nameExact(iterator.name).filter(
                  _.argumentIndex == 1
                ).inCall.nameExact(Operators.assignment).flatMap(_.argumentOption(2)).foreach {
                    case i: Identifier                  => referenced(i)
                    case c: Call if c.name != "current" => referenced(c)
                    case _                              =>
                }
            }
        case _ =>

  private def noteReferences(c: Call): Unit =
      if c.name == Operators.addressOf then c.argumentOption(1).foreach(referenced)
      // `$b = &$a`, which the frontend writes as an assignment of `$a`
      else if c.name == Operators.assignment then
        if TakesReference.findFirstIn(c.code).isDefined then c.argument.foreach(referenced)
      else if c.name == "extract" || ParsesVariables.contains(c.name) && c.argument.size == 1 then
        methodsNamingAtRunTime += methodId(c)
      else if !c.name.startsWith("<operator") then
        if WritesArguments.contains(c.name) then c.argument.foreach(referenced)
        else
          referenceParameters.get(lower(c.name)).foreach(positions =>
              c.argument.filter(a => positions.contains(a.argumentIndex)).foreach(referenced)
          )

  locally {
      cpg.call.nameExact("global").foreach { c =>
          globalsOf.updateWith(methodId(c))(names =>
              Some(names.getOrElse(Set.empty) ++ c.argument.isIdentifier.name)
          )
      }
      cpg.call.foreach { c =>
        if c.name.startsWith(Operators.assignment) || c.name == CoalesceAssignment then
          for target <- c.argumentOption(1); value <- c.argumentOption(2) do write(target, value)
        else if c.name == "array_push" then
          c.argumentOption(1).foreach(target =>
              c.argument.filter(_.argumentIndex > 1).foreach(writeElement(target, None, _))
          )
        else if c.name == Operators.instanceOf then
          (c.argumentOption(1), c.argumentOption(2)) match
            case (Some(i: Identifier), Some(cls)) =>
                checkedAgainst.getOrElseUpdate(
                  (methodId(i), i.name),
                  mutable.ListBuffer.empty
                ) += cls
            case _ =>
        noteReferences(c)
      }
  }

  /** An expression in the body of a class, such as an attribute's argument, is in no method. */
  private def methodId(node: CfgNode): Long = Option(node.method).fold(-1L)(_.id())

  private def isGlobal(method: Method, name: String): Boolean =
      method != null && method.name == GlobalMethod ||
          method != null && globalsOf.get(method.id()).exists(_.contains(name))

  private def write(target: Expression, value: Expression): Unit =
      target match
        case i: Identifier if i.code.startsWith("$$") => methodsNamingAtRunTime += methodId(i)
        case i: Identifier =>
            variableWrites.getOrElseUpdate(
              (methodId(i), i.name),
              mutable.ListBuffer.empty
            ) += value
            if isGlobal(i.method, i.name) then
              globalWrites.getOrElseUpdate(i.name, mutable.ListBuffer.empty) += value
        case c: Call if c.name == Operators.fieldAccess =>
            memberName(c) match
              case Some(p) =>
                  propertyWrites.getOrElseUpdate(p, mutable.ListBuffer.empty) += ((c, value))
              case None => propertiesNamedAtRunTime += c
        case c: Call if c.name == Operators.indexAccess =>
            c.argumentOption(1).foreach {
                case i: Identifier if i.name == "GLOBALS" =>
                    literalAt(c).foreach(name =>
                        globalWrites.getOrElseUpdate(name, mutable.ListBuffer.empty) += value
                    )
                case base => writeElement(base, literalAt(c), value)
            }
        case _ =>

  private def writeElement(base: Expression, key: Option[String], value: Expression): Unit =
      base match
        case i: Identifier =>
            variableElements.getOrElseUpdate(
              (methodId(i), i.name),
              mutable.ListBuffer.empty
            ) += ((key, value))
        case c: Call if c.name == Operators.fieldAccess =>
            memberName(c).foreach(p =>
                propertyElements.getOrElseUpdate(
                  p,
                  mutable.ListBuffer.empty
                ) += ((c, (key, value)))
            )
        case _ =>

  private def literalAt(access: Call): Option[String] =
      access.argumentOption(2).flatMap(PhpCallbacks.literal)

  private def memberName(access: Call): Option[String] =
      access.argumentOption(2).collect { case f: FieldIdentifier => f.canonicalName }

  // ---- variables ----

  def ofVariable(method: Method, name: String, depth: Int): Values =
      if method == null then NotKnown
      else if name == This then classes.enclosing(method).map(Instance(_, exact = false)).toSet
      else memoised(variables, (method.id(), name), depth)(computeVariable(method, name, depth + 1))

  private def computeVariable(method: Method, name: String, depth: Int): Values =
    val key      = (method.id(), name)
    val written  = variableWrites.get(key).toList.flatten
    val elements = variableElements.get(key).toList.flatten
    val global   = isGlobal(method, name)
    val param    = parametersOf(method).get(name)

    val assigned = written.flatMap(of(_, depth)).toSet ++
        Option.when(elements.nonEmpty)(Elements(elements))
    val passed = param.fold(Nothing)(ofParameter(_, depth))
    val shared =
        if global && (method.name != GlobalMethod || written.isEmpty) then
          globalWrites.get(name) match
            case Some(values) => values.toList.flatMap(of(_, depth)).toSet
            // set by code outside the project: WordPress's `global $wpdb`
            case None => Set(External)
        else Nothing
    val captured =
        if written.isEmpty && param.isEmpty && !global then
          classes.outer(method) match
            case Some(outer)              => ofVariable(outer, name, depth)
            case None if elements.isEmpty => NotKnown
            case None                     => Nothing
        else Nothing
    val writtenElsewhere =
        variablesByReference.contains(key) || capturedByReference.contains(name) ||
            methodsNamingAtRunTime.contains(method.id()) ||
            method.name == GlobalMethod && globalWrites.get(name).exists(_.size > written.size)

    val all = assigned ++ passed ++ shared ++ captured ++
        Option.when(writtenElsewhere)(Unknown)
    if all.exists(_.isInstanceOf[Instance]) then all
    else
      // `if ($x instanceof C)` is written for the objects that are one
      val checked = checkedAgainst.get(key).toList.flatten.flatMap(of(_, depth)).collect {
          case Text(cls) => classes.named(cls, method)
      }.flatten
      if checked.isEmpty then all
      else (all - Open) ++ checked.map(Instance(_, exact = false))
  end computeVariable

  private val parameterCache = mutable.LongMap.empty[Map[String, MethodParameterIn]]

  private def parametersOf(method: Method): Map[String, MethodParameterIn] =
      parameterCache.getOrElseUpdate(
        method.id(),
        method.parameter.filter(_.index > 0).map(p => p.name -> p).toMap
      )

  private def ofParameter(param: MethodParameterIn, depth: Int): Values =
      declaredClass(param.typeFullName, param.method).getOrElse {
          val (arguments, areAll) = argumentsFor(param, depth)
          if arguments.isEmpty then Set(Open)
          else arguments.flatMap(of(_, depth)).toSet ++ Option.when(!areAll)(Unknown)
      }

  private val classesInType = mutable.HashMap.empty[String, List[String]]

  /** The objects of a declared type, `None` when the type says nothing about a class. */
  private def declaredClass(typeName: String, method: Method): Option[Values] =
    val named = classesInType.getOrElseUpdate(
      typeName,
      typeName.split("[|&]").map(_.trim.stripPrefix("?")).filter(_.nonEmpty).toList
          .filterNot(m => Untyped.contains(lower(m)))
    )
    Option.when(named.nonEmpty) {
        named.flatMap { cls =>
            classes.named(cls, method) match
              case Nil   => List(External)
              case found => found.map(Instance(_, exact = false))
        }.toSet
    }

  private lazy val callsByName: Map[String, List[Call]] =
      cpg.call.filterNot(_.name.startsWith("<")).l.groupBy(c => lower(c.name))

  /** The texts of the project that may be the name of a function called back. */
  private lazy val textsInCode: Set[String] =
      cpg.literal.flatMap(PhpCallbacks.literal).map(t => lower(t.drop(t.lastIndexOf(':') + 1)))
          .toSet

  /** The calls that are linked to a method, and one more than are looked at if there are more. */
  private def callersOf(method: Method): List[Call] =
      callerCache.getOrElseUpdate(
        method.id(),
        method._callIn.collectAll[Call].take(MaxCallers + 1).toList
      )

  private val callerCache = mutable.LongMap.empty[List[Call]]

  /** What the project's calls pass to a parameter, and whether that is all it is given. A call that
    * hands the function on as a value is not looked for, nor the default value.
    */
  private def argumentsFor(param: MethodParameterIn, depth: Int): (List[Expression], Boolean) =
    val method = param.method
    val direct = callersOf(method)
    if direct.nonEmpty || method.typeDecl.isEmpty then
      argumentCache.getOrElseUpdate(param.id(), argumentsOf(direct, param))
    else
      val candidates = callsByName.getOrElse(lower(method.name), Nil)
      val calls =
          if candidates.sizeIs > MaxCallers then Nil
          else candidates.filter(classes.callees(_, depth).contains(method))
      argumentsOf(calls, param)

  private val argumentCache = mutable.LongMap.empty[(List[Expression], Boolean)]

  private def argumentsOf(
    calls: List[Call],
    param: MethodParameterIn
  ): (List[Expression], Boolean) =
    val arguments = calls.take(MaxCallers).map(_.argumentOption(param.index))
    val areAll = calls.sizeIs <= MaxCallers && arguments.forall(_.isDefined) &&
        !textsInCode.contains(lower(param.method.name))
    (arguments.flatten, areAll)

  // ---- properties ----

  private def ofProperty(access: Call, depth: Int): Values =
      memberName(access).fold(NotKnown) { name =>
        val holders = access.argumentOption(1).fold(Nothing)(ownersOf(_, access.method, depth))
        val owners  = holders.collect { case Instance(td, _) => td }
        if owners.nonEmpty then
          memoised(properties, (name, owners.map(_.id())), depth)(
            propertyOf(name, owners, depth + 1)
          ) ++ Option.when(holders.exists(h => !h.isInstanceOf[Instance]))(Unknown)
        else orNotKnown(holders.intersect(Set(Open, External)))
      }

  /** The class before a `::`, or the objects before a `->`. */
  private def ownersOf(base: Expression, method: Method, depth: Int): Values =
    def named(name: String): Values =
        classes.named(name, method) match
          case Nil   => Set(External)
          case found => found.map(Instance(_, exact = false)).toSet
    base match
      case t: TypeRef                               => named(t.typeFullName)
      case i: Identifier if !i.code.startsWith("$") => named(i.name)
      case other                                    => of(other, depth)

  private def propertyOf(name: String, owners: Set[TypeDecl], depth: Int): Values =
    // `None` when the object is not known
    def isOwn(access: Call): Option[Boolean] =
        access.argumentOption(1).flatMap { base =>
          val holders = ownersOf(base, access.method, depth)
          val known   = holders.collect { case Instance(td, _) => td }
          if known.exists(td => owners.exists(classes.related(_, td))) then Some(true)
          else Option.when(known.nonEmpty && known.size == holders.size)(false)
        }
    val writes        = propertyWrites.get(name).toList.flatten.map(w => isOwn(w._1) -> w._2)
    val elementWrites = propertyElements.get(name).toList.flatten.map(w => isOwn(w._1) -> w._2)
    val written       = writes.collect { case (Some(true), value) => value }
    val elements      = elementWrites.collect { case (Some(true), element) => element }
    def writtenElsewhere =
        writes.exists(_._1.isEmpty) || elementWrites.exists(_._1.isEmpty) ||
            propertiesByReference.contains(name) ||
            propertiesNamedAtRunTime.exists(!isOwn(_).contains(false))
    if written.isEmpty && elements.isEmpty then Set(Open)
    else
      val found = written.flatMap(of(_, depth)).toSet ++
          Option.when(elements.nonEmpty)(Elements(elements))
      if writtenElsewhere then found + Unknown else found
  end propertyOf

  // ---- calls ----

  private def ofBlock(block: Block, depth: Int): Values =
    val assignments = block._astOut.collect {
        case c: Call if c.name == Operators.assignment => c
    }.toList
    assignments.flatMap(_.argumentOption(2)).collectFirst {
        case c: Call if c.name == Operators.alloc => c
    } match
      case Some(alloc) => created(alloc, depth)
      case None =>
          PhpCallbacks.elementsOf(block) match
            case Some(elements) => Set(Elements(elements.map((key, _, value) => (key, value))))
            case None           => NotKnown

  /** `new C`, `new static`, `new $name`. */
  private def created(alloc: Call, depth: Int): Values =
      alloc.argument.headOption match
        case Some(name) =>
            of(name, depth).flatMap {
                case Text(cls)       => instances(cls, alloc.method)
                case Instance(td, _) => Set(Instance(td, exact = true))
                case other           => Set(other)
            }
        case None => instances(alloc.code.stripSuffix(".<alloc>()"), alloc.method)

  private def instances(cls: String, method: Method): Values =
      classes.named(cls, method) match
        case Nil   => Set(External)
        case found => found.map(Instance(_, exact = lower(cls) != "static")).toSet

  private def ofCall(call: Call, depth: Int): Values =
    def argument(index: Int): Values = call.argumentOption(index).fold(Nothing)(of(_, depth))
    def anyArgument: Values          = call.argument.l.flatMap(of(_, depth)).toSet
    call.name match
      case Operators.assignment  => argument(2)
      case Operators.conditional => argument(2) ++ argument(3)
      case CoalesceAssignment | "<operator>.elvis" | "<operator>.coalesce" => anyArgument
      case Operators.cast                                                  => argument(2)
      case "clone" | "<operator>.errorSuppress" | Operators.addressOf      => argument(1)
      case "<operator>.concat"                  => joined(argument(1), argument(2))
      case Operators.fieldAccess                => ofProperty(call, depth)
      case Operators.indexAccess                => ofElement(call, depth)
      case name if name.startsWith("<operator") => NotKnown
      case _ if call.argument.isIdentifier.exists(isPlaceholder) =>
          classes.callees(call, depth).map(Function(_)).toSet
      case "fromCallable" => classes.functions(argument(1)).map(Function(_)).toSet
      case "bind" if call.code.contains("Closure::") => argument(1)
      case "bindTo"                                  => argument(0)
      case "current" if call.methodFullName == "Iterator.current" =>
          elementsOf(argument(0), None, depth)
      case name if KeepsElements.contains(name) =>
          anyArgument.map(v => if v.isInstanceOf[Elements] || v == Open then v else Unknown)
      case _ => returned(call, depth)
    end match
  end ofCall

  private def isPlaceholder(i: Identifier): Boolean = i.name == "..." && i.code == "..."

  private def joined(left: Values, right: Values): Values =
      if !(left ++ right).forall(_.isInstanceOf[Text]) then NotKnown
      else
        orNotKnown((for
          case Text(a) <- left.iterator
          case Text(b) <- right.iterator
        yield Text(a + b)).toSet)

  private def ofElement(access: Call, depth: Int): Values =
      access.argumentOption(1) match
        case Some(i: Identifier) if i.name == "GLOBALS" =>
            orNotKnown(
              literalAt(access).flatMap(globalWrites.get).toList.flatten.flatMap(of(_, depth)).toSet
            )
        case Some(base) => elementsOf(of(base, depth), literalAt(access), depth)
        case None       => NotKnown

  /** The element of a literal key, or every element when the key is not known. */
  private def elementsOf(arrays: Values, key: Option[String], depth: Int): Values =
      arrays.flatMap {
          case Elements(entries) =>
              val matching = entries.filter((k, _) => key.isEmpty || k.isEmpty || k == key)
              if matching.isEmpty then NotKnown
              else matching.flatMap((_, value) => of(value, depth))
          case Open => Set(Open)
          case _    => NotKnown
      }

  /** What the functions a call runs return. */
  private def returned(call: Call, depth: Int): Values =
    val callees = classes.callees(call, depth)
    if callees.isEmpty then Set(External)
    else
      callees.take(MaxValues).flatMap { m =>
          if isGenerator(m) then Set(Generator(m))
          else
            declaredClass(m.methodReturn.typeFullName, m).getOrElse(
              returnsOf(m).flatMap(of(_, depth)).toSet
            )
      }.toSet ++ Option.when(callees.sizeIs > MaxValues)(Unknown)

  private val generators: mutable.Set[Long] =
      cpg.controlStructure.collect { case GeneratorYield(y) => methodId(y) }.to(mutable.Set)

  private def isGenerator(m: Method): Boolean = generators.contains(m.id())

  private val returnCache = mutable.HashMap.empty[Long, List[Expression]]

  private def returnsOf(m: Method): List[Expression] =
      returnCache.getOrElseUpdate(
        m.id(),
        m.ast.isReturn.filter(_.method == m).flatMap(_.astChildren).collectAll[Expression].l
      )
end PhpValues

private[callgraph] object PhpValues:

  /** What the values need to know about the project's classes and calls. */
  trait Classes:
    /** the classes a name means in a method, `self`, `static` and `parent` included */
    def named(name: String, method: Method): List[TypeDecl]

    /** the classes `$this` has in a method */
    def enclosing(method: Method): List[TypeDecl]

    /** whether one class is the other or inherits from it */
    def related(a: TypeDecl, b: TypeDecl): Boolean

    /** the method a closure is written in */
    def outer(method: Method): Option[Method]
    def callees(call: Call, depth: Int): List[Method]

    /** the functions that values are, or name */
    def functions(found: Iterable[PhpValue]): List[Method]

  private val MaxDepth   = 16
  private val MaxSteps   = 2000
  private val MaxNesting = 200
  private val MaxValues  = 32
  private val MaxCallers = 100

  private val This               = "this"
  private val GlobalMethod       = "<global>"
  private val CoalesceAssignment = "<operator>.assignmentCoalesce"
  private val Keywords           = Set("self", "static", "parent")

  /** Functions that return the elements of the arrays they are given. */
  private val KeepsElements =
      Set("array_merge", "array_replace", "array_filter", "array_reverse", "array_values")

  private val ParsesVariables = Set("parse_str", "mb_parse_str")

  private val TakesReference = "=\\s*&\\s*\\$".r

  /** Functions of PHP that write to a variable they are given. */
  private val WritesArguments =
      Set("preg_match", "preg_match_all", "settype", "sscanf", "exec", "array_walk") ++
          ParsesVariables

  /** Types that say nothing about a class. */
  private val Untyped = Set(
    "any",
    "mixed",
    "object",
    "callable",
    "iterable",
    "array",
    "string",
    "int",
    "float",
    "bool",
    "null",
    "void",
    "never",
    "true",
    "false",
    "closure",
    "double",
    "<empty>"
  )

  private def lower(name: String): String = name.stripPrefix("\\").toLowerCase(Locale.ROOT)
end PhpValues
