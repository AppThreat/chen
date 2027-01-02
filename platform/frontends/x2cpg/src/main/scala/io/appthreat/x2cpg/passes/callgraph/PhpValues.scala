package io.appthreat.x2cpg.passes.callgraph

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{EvaluationStrategies, ModifierTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, Limits, PhpCallbacks, PhpConstants}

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
  * A function that a call runs is looked at for that call, in a [[Context]]: `make("A")` with
  * `function make($c) { return new $c; }` is an `A`, although another call passes "B". Where the
  * call does not say what a parameter holds, it holds what any call in the project passes.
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

  /** The call a function is looked at for, and the call that one is looked at for, if any.
    *
    * @param self
    *   the objects or classes the method is called on, empty when they are not known
    */
  private final class Context(
    val method: Method,
    val call: Call,
    val self: Set[Instance],
    outer: Option[Context]
  ):
    val calls: List[Long] = call.id() :: outer.fold(Nil)(_.calls)

    /** What an argument of the call holds. */
    def argument(e: Expression, depth: Int): Values = of(e, depth, outer)

  private type In = Option[Context]

  private def callsOf(in: In): List[Long] = in.fold(Nil)(_.calls)

  private val knownInCall = mutable.HashMap.empty[(Long, List[Long]), Values]
  private val variablesInCall =
      mutable.HashMap.empty[(Long, String, List[Long]), Values]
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
                  if all.sizeIs <= MaxValues then all
                  else
                    val kept = mostTelling(all)
                    if kept.sizeIs < all.size then kept + Unknown else all
                finally
                  nested -= 1
                  unfinished -= key
            if !truncated || outermost then cache(key) = result
            truncated = truncated || outerTruncated
            if outermost then
              truncated = false
              steps = 0
            result

  /** As many values as are kept. Functions and arrays are kept apart from the others: an
    * application registers its routes and handlers as `[$this, "show"]` or `"show"` in one table,
    * which has hundreds of them. The names of classes are kept apart too, for `new $name`. Of the
    * others, the objects whose class a `new` names come first, then the other objects, and last the
    * texts, of which a variable may hold any number.
    */
  private def mostTelling(all: Values): Values =
    val (registered, others) = all.toList.partition {
        case _: Function | _: Elements => true
        case text: Text                => classes.functions(List(text)).nonEmpty
        case _                         => false
    }
    val (classNames, rest) = others.partition {
        case Text(name) => classes.isClass(name)
        case _          => false
    }
    val telling = rest.sortBy {
        case Instance(_, exact) => if exact then 0 else 1
        case _: Text            => 3
        case _                  => 2
    }
    (registered.take(MaxRegistered) ++ classNames.take(MaxValues) ++ telling.take(MaxValues)).toSet

  /** Forgets every answer. They may have been given before all handlers of the hooks were known. */
  def forget(): Unit =
      List(knownInCall, variablesInCall, known, variables, properties).foreach(_.clear())

  def of(e: Expression, depth: Int): Values = of(e, depth, None)

  private def of(e: Expression, depth: Int, in: In): Values =
      e match
        case l: Literal =>
            val code = l.code
            if code.nonEmpty && (code.head == '"' || code.head == '\'') then
              PhpCallbacks.literal(l).map(Text(_)).toSet
            else Nothing
        case t: TypeRef    => classNames(t, in)
        case r: MethodRef  => orNotKnown(r._refOut.collectAll[Method].map(Function(_)).toSet)
        case i: Identifier => ofVariable(i.method, i.name, depth, in)
        case b: Block =>
            madeByName(b, in).getOrElse(memoisedIn(b, depth, in)(ofBlock(b, depth, in)))
        case c: Call => memoisedIn(c, depth, in)(ofCall(c, depth + 1, in))
        case _       => NotKnown

  private def memoisedIn(e: Expression, depth: Int, in: In)(compute: => Values): Values =
      if in.isEmpty then memoised(known, e.id(), depth)(compute)
      else memoised(knownInCall, (e.id(), callsOf(in)), depth)(compute)

  /** The expressions that say what they are first, so that they are looked at when the steps do not
    * suffice for all.
    */
  private def simplestFirst(expressions: List[Expression]): List[Expression] =
      if expressions.sizeIs < 2 then expressions
      else
        expressions.sortBy {
            case _: Call       => 2
            case _: Identifier => 1
            case _             => 0
        }

  /** Whether a value says what it is. */
  private def isSettled(value: PhpValue): Boolean =
      value match
        case Unknown | Open | External => false
        case _                         => true

  private def orNotKnown(found: Values): Values = if found.isEmpty then NotKnown else found

  private def classNames(t: TypeRef, in: In): Values =
      if Keywords.contains(lower(t.typeFullName)) then
        val objects = classesMeant(t.typeFullName, t.method, in)
        objects.flatMap { o =>
          val below = if o.exact then Nil else classes.subclasses(o.cls)
          val all   = if below.nonEmpty && isAbstract(o.cls) then below else o.cls :: below
          all.map(td => Text(td.fullName))
        }
      else Set(Text(t.typeFullName))

  /** The classes a name means: for `static` the one the method is called on, where that is known,
    * and any subclass otherwise.
    */
  private def classesMeant(name: String, method: Method, in: In): Set[Instance] =
    val isStatic = lower(name) == Static
    in.filter(c => isStatic && isWithin(method, c)).map(_.self).filter(_.nonEmpty).getOrElse(
      classes.named(name, method).map(new Instance(_, exact = !isStatic)).toSet
    )

  private def isAbstract(td: TypeDecl): Boolean =
      td.modifier.modifierType.contains(ModifierTypes.ABSTRACT)

  /** Whether the method is the one of the context, or a closure written in it. */
  private def isWithin(method: Method, context: Context): Boolean =
      method == context.method ||
          method != null && method.typeDecl.isEmpty &&
          classes.outer(method).exists(isWithin(_, context))

  // ---- what is written where ----

  private type Target = (Long, String)

  private val variableWrites = mutable.HashMap.empty[Target, mutable.ListBuffer[Expression]]
  private val variableElements =
      mutable.HashMap.empty[Target, mutable.ListBuffer[(Option[String], Expression)]]
  private val propertyWrites =
      mutable.HashMap.empty[String, mutable.ListBuffer[(Call, Expression)]]
  private val propertyElements =
      mutable.HashMap.empty[String, mutable.ListBuffer[(Call, (Option[String], Expression))]]

  /** The arrays inside of arrays that an element is written to: `$a["x"]` in `$a["x"][] = $f`. */
  private val innerArrays =
      mutable.LongMap.empty[mutable.ListBuffer[(Option[String], Expression)]]
  private val globalsOf      = mutable.HashMap.empty[Long, Set[String]]
  private val globalWrites   = mutable.HashMap.empty[String, mutable.ListBuffer[Expression]]
  private val checkedAgainst = mutable.HashMap.empty[Target, mutable.ListBuffer[Expression]]

  /** The values of the constants, by the class in lower case, empty for `const` and `define`
    * outside of one, and the name.
    */
  private val constants = mutable.HashMap.empty[(String, String), mutable.ListBuffer[Expression]]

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
        else if c.name == "define" then
          for
            name <- c.argumentOption(1).flatMap(PhpCallbacks.literal); value <- c.argumentOption(2)
          do writeConstant("", name, value)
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

  private def writeConstant(cls: String, name: String, value: Expression): Unit =
      constants.getOrElseUpdate((cls, name), mutable.ListBuffer.empty) += value

  private def write(target: Expression, value: Expression): Unit =
      target match
        case i: Identifier if i.code.startsWith("$$") => methodsNamingAtRunTime += methodId(i)
        case i: Identifier =>
            if i.method != null && i.method.name == ConstantsMethod then
              // `N\<clinit>` has those of a namespace, outside of any class
              val cls = i.method.fullName.stripSuffix(ConstantsMethod) match
                case named if named.endsWith("::") => named.stripSuffix("::")
                case _                             => ""
              writeConstant(lower(cls), i.name, value)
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
        case c: Call if c.name == Operators.indexAccess =>
            if !innerArrays.contains(c.id()) then
              c.argumentOption(1).foreach(writeElement(_, literalAt(c), c))
            innerArrays.getOrElseUpdate(c.id(), mutable.ListBuffer.empty) += ((key, value))
        case _ =>

  private def literalAt(access: Call): Option[String] =
      access.argumentOption(2).flatMap(PhpCallbacks.literal)

  private def memberName(access: Call): Option[String] =
      access.argumentOption(2).collect { case f: FieldIdentifier => f.canonicalName }

  // ---- variables ----

  def ofVariable(method: Method, name: String, depth: Int): Values =
      ofVariable(method, name, depth, None)

  private def ofVariable(method: Method, name: String, depth: Int, in: In): Values =
      if method == null then NotKnown
      else if name == This then
        in.filter(isWithin(method, _)).map(_.self).filter(_.nonEmpty).getOrElse(
          classes.enclosing(method).map(Instance(_, exact = false)).toSet
        ).toSet
      else if in.isEmpty then
        memoised(variables, (method.id(), name), depth)(
          computeVariable(method, name, depth + 1, in)
        )
      else
        memoised(variablesInCall, (method.id(), name, callsOf(in)), depth)(
          computeVariable(method, name, depth + 1, in)
        )

  private def computeVariable(method: Method, name: String, depth: Int, in: In): Values =
    val key      = (method.id(), name)
    val written  = simplestFirst(variableWrites.get(key).toList.flatten)
    val elements = variableElements.get(key).toList.flatten
    val global   = isGlobal(method, name)
    val param    = parametersOf(method).get(name)

    val assigned = written.flatMap(of(_, depth, in)).toSet ++
        Option.when(elements.nonEmpty)(Elements(elements))
    val passed = param.fold(Nothing)(ofParameter(_, depth, in))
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
            case Some(outer)              => ofVariable(outer, name, depth, in)
            case None if elements.isEmpty => NotKnown
            case None                     => Nothing
        else Nothing
    val writtenElsewhere =
        variablesByReference.contains(key) || capturedByReference.contains(name) ||
            methodsNamingAtRunTime.contains(method.id()) ||
            method.name == GlobalMethod &&
            globalWrites.get(name).exists(_.size > written.size) && !isOwn(method, name, written)

    val all = assigned ++ passed ++ shared ++ captured ++
        Option.when(writtenElsewhere)(Unknown)
    val objects = all.collect { case Instance(td, _) => td }
    // `if ($x instanceof C)` is written for the objects that are one
    def checked = checkedAgainst.get(key).toList.flatten.flatMap(of(_, depth, in)).collect {
        case Text(cls) => classes.named(cls, method)
    }.flatten
    // and so is `if (is_c($x))`, also where the objects found are others
    val told = classesTold.getOrElse(key, Nil)
        .filterNot(td => objects.exists(classes.related(_, td)))
    val more = if objects.isEmpty then checked ++ told else told
    if more.isEmpty || all.nonEmpty && all.forall(isSettled) then all
    else (all - Open) ++ more.map(Instance(_, exact = false))
  end computeVariable

  /** Whether the code of a file always gives the variable a value of its own, and nothing else can
    * change it: the file includes no other, and no function declares the variable `global` and
    * writes it. Scripts that run on their own often use the same names.
    */
  private def isOwn(file: Method, name: String, written: List[Expression]): Boolean =
      !including.contains(file.id()) && written.exists(PhpConstants.isAlwaysDefined) &&
          globalWrites(name).forall(value =>
              Option(value.method).forall(_.name == GlobalMethod)
          )

  /** The methods that include a file. */
  private lazy val including: Set[Long] =
      cpg.call.filter(c => Includes.contains(c.name)).map(methodId).toSet

  /** The functions that only tell whether their parameter is an object of a class, by name, with
    * the position of the parameter and the class: WordPress's `is_wp_error`.
    */
  private lazy val classTests: Map[String, (Int, List[TypeDecl])] =
      cpg.call.nameExact(Operators.instanceOf).flatMap { test =>
        val method = test.method
        for
          tested <- test.argumentOption(1).collect { case i: Identifier => i }
          cls    <- test.argumentOption(2).collect { case t: TypeRef => t }
          if isFunction(method)
          param <- parametersOf(method).get(tested.name)
          if !variableWrites.contains((method.id(), tested.name))
          returned = returnsOf(method)
          if returned.nonEmpty && returned.forall(isResultOf(test, _))
        yield lower(method.name) -> (param.index, classes.named(cls.typeFullName, method))
      }.toMap

  /** Whether it is a function with a name, not a method, a closure or the code of a file. */
  private def isFunction(method: Method): Boolean =
      method != null && !method.name.startsWith("<") && !method.fullName.contains("::") &&
          !method.fullName.contains("->")

  /** Whether an expression is the test, or a variable that holds nothing else. */
  private def isResultOf(test: Call, e: Expression): Boolean =
      e match
        case i: Identifier =>
            variableWrites.get((methodId(i), i.name)).exists(_.forall(_ == test))
        case other => other == test

  /** The classes that calls to the [[classTests]] name for a variable. */
  private lazy val classesTold: Map[Target, List[TypeDecl]] =
      classTests.toList.flatMap { case (name, (index, found)) =>
          callsByName.getOrElse(name, Nil).filter(_.argumentOption(0).isEmpty)
              .flatMap(_.argumentOption(index))
              .collect { case i: Identifier => (methodId(i), i.name) -> found }
      }.groupMap(_._1)(_._2).view.mapValues(_.flatten.distinct).toMap

  private val parameterCache = mutable.LongMap.empty[Map[String, MethodParameterIn]]

  private def parametersOf(method: Method): Map[String, MethodParameterIn] =
      parameterCache.getOrElseUpdate(
        method.id(),
        method.parameter.filter(_.index > 0).map(p => p.name -> p).toMap
      )

  private def ofParameter(param: MethodParameterIn, depth: Int, in: In): Values =
      declaredClass(param.typeFullName, param.method).getOrElse {
          in.filter(_.method == param.method).flatMap(passedIn(_, param, depth)) match
            case Some(passed) if passed.forall(isSettled) => passed
            case passed => passed.getOrElse(Nothing) ++ ofParameterInAnyCall(param, depth)
      }

  /** What the call of the context passes, `None` when that is not written there. */
  private def passedIn(context: Context, param: MethodParameterIn, depth: Int): Option[Values] =
    val arguments = ArgumentBinding.argumentsBinding(context.call, param).toList
    Option.when(arguments.nonEmpty && !param.isVariadic && !arguments.exists(isUnpack))(
      arguments.flatMap(context.argument(_, depth)).toSet
    )

  private def isUnpack(e: Expression): Boolean =
      e match
        case c: Call => ArgumentBinding.IterableUnpackCalls.contains(c.name)
        case _       => false

  private def ofParameterInAnyCall(param: MethodParameterIn, depth: Int): Values =
    val (arguments, areAll) = argumentsFor(param, depth)
    if arguments.isEmpty then Set(Open)
    else arguments.flatMap(of(_, depth)).toSet ++ Option.when(!areAll)(Unknown)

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

  private def ofProperty(access: Call, depth: Int, in: In): Values =
      memberName(access).fold(NotKnown) { name =>
        val holders =
            access.argumentOption(1).fold(Nothing)(ownersOf(_, access.method, depth, in))
        val owners = holders.collect { case Instance(td, _) => td }
        if name == "value" && owners.nonEmpty && owners.forall(isEnum) then
          backingValues(access.argumentOption(1), owners, depth)
        else if owners.nonEmpty then
          memoised(properties, (name, owners.map(_.id())), depth)(
            propertyOf(name, owners, depth + 1)
          ) ++ Option.when(holders.exists(h => !h.isInstanceOf[Instance]))(Unknown)
        else orNotKnown(holders.intersect(Set(Open, External)))
      }

  /** What a constant holds: `C::NAME`, `static::NAME` or `NAME`. The case of an enumeration is an
    * object of it, whatever its backing value.
    */
  private def ofConstant(access: Call, depth: Int, in: In): Values =
    def valuesOf(cls: String, name: String): Option[Values] =
        constants.get((cls, name)).map(written =>
            PhpConstants.readBy(access, written.toList).flatMap(of(_, depth)).toSet
        )

    def inherited(td: TypeDecl, name: String, seen: Set[TypeDecl]): Values =
        if seen.contains(td) then Nothing
        else if isCase(td, name) then Set(Instance(td, exact = true))
        else
          valuesOf(lower(td.fullName), name).getOrElse(
            td.inheritsFromTypeFullName.toList.flatMap(classes.named(_, access.method))
                .flatMap(inherited(_, name, seen + td)).toSet
          )

    if access.code.drop(access.code.lastIndexOf("::") + 2).startsWith("$") &&
      access.code.contains("::") || access.code.contains("->")
    then Nothing
    else
      (access.argumentOption(1), memberName(access)) match
        case (Some(i: Identifier), Some(name)) if i.name == GlobalMethod =>
            valuesOf("", name.drop(name.lastIndexOf('\\') + 1)).getOrElse(Nothing)
        case (Some(cls), Some(name)) if !cls.code.startsWith("$") =>
            val written = cls match
              case t: TypeRef    => t.typeFullName
              case i: Identifier => i.name
              case other         => other.code
            classesMeant(written, access.method, in).flatMap { o =>
                inherited(o.cls, name, Set.empty) ++
                    (if o.exact then Nothing
                     else
                       classes.subclasses(o.cls).flatMap(inherited(_, name, Set.empty)).toSet
                    )
            }
        case _ => Nothing
    end if
  end ofConstant

  private def isEnum(td: TypeDecl): Boolean = td.code.startsWith("enum ")

  /** `E::A->value` is what the enumeration gives the case `A`, and `$e->value` that of any case. */
  private def backingValues(base: Option[Expression], enums: Set[TypeDecl], depth: Int): Values =
    val named = base.collect { case c: Call => c }.flatMap(memberName)
        .filter(name => enums.exists(isCase(_, name)))
    orNotKnown(enums.flatMap { td =>
      val cases = named.toList match
        case Nil  => td.member.filter(m => isCase(td, m.name)).name.l
        case some => some
      cases.flatMap(name => constants.get((lower(td.fullName), name)).toList.flatten)
          .flatMap(of(_, depth))
    })

  private def isCase(td: TypeDecl, name: String): Boolean =
      isEnum(td) &&
          td.member.exists(m => m.name == name && m.code.startsWith("case "))

  /** The class before a `::`, or the objects before a `->`. */
  private def ownersOf(base: Expression, method: Method, depth: Int, in: In = None): Values =
    def named(name: String): Values =
        classes.named(name, method) match
          case Nil   => Set(External)
          case found => found.map(Instance(_, exact = false)).toSet
    base match
      case t: TypeRef                               => named(t.typeFullName)
      case i: Identifier if !i.code.startsWith("$") => named(i.name)
      case other                                    => of(other, depth, in)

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

  private def allocOf(block: Block): Option[Call] =
      block._astOut.collect { case c: Call if c.name == Operators.assignment => c }
          .flatMap(_.argumentOption(2))
          .collectFirst { case c: Call if c.name == Operators.alloc => c }

  /** The object of a `new C` that names its class, which takes no steps to find. */
  private def madeByName(block: Block, in: In): Option[Values] =
      allocOf(block).filter(_.argument.isEmpty).map(created(_, 0, in))

  private def ofBlock(block: Block, depth: Int, in: In): Values =
      allocOf(block) match
        case Some(alloc) => created(alloc, depth, in)
        case None =>
            PhpCallbacks.elementsOf(block) match
              case Some(elements) => Set(Elements(elements.map((key, _, value) => (key, value))))
              case None           => NotKnown

  /** `new C`, `new static`, `new $name`. */
  private def created(alloc: Call, depth: Int, in: In): Values =
      alloc.argument.headOption match
        case Some(name) =>
            val inCall = of(name, depth, in)
            // the call does not say which class it is, so it may be any that the project names
            val names =
                if in.isEmpty || inCall.forall(isSettled) then inCall
                else inCall ++ of(name, depth)
            names.flatMap {
                case Text(cls)   => instances(cls, alloc.method, in)
                case i: Instance => Set(i)
                case other       => Set(other)
            }
        case None => instances(alloc.code.stripSuffix(".<alloc>()"), alloc.method, in)

  private def instances(cls: String, method: Method, in: In): Values =
      classesMeant(cls, method, in) match
        case none if none.isEmpty => Set(External)
        case found                => found.toSet

  private def ofCall(call: Call, depth: Int, in: In): Values =
    def argument(index: Int): Values =
        call.argumentOption(index).fold(Nothing)(of(_, depth, in))
    def anyArgument: Values = call.argument.l.flatMap(of(_, depth, in)).toSet
    call.name match
      case Operators.alloc       => created(call, depth, in)
      case Operators.assignment  => argument(2)
      case Operators.conditional => argument(2) ++ argument(3)
      case CoalesceAssignment | "<operator>.elvis" | "<operator>.coalesce" => anyArgument
      case Operators.cast                                                  => argument(2)
      case "clone" | "<operator>.errorSuppress" | Operators.addressOf      => argument(1)
      case "<operator>.concat" => joined(List(argument(1), argument(2)))
      case "encaps"            => joined(call.argument.l.map(of(_, depth, in)))
      case Operators.fieldAccess =>
          val constant = ofConstant(call, depth, in)
          if constant.isEmpty then ofProperty(call, depth, in) else constant
      case Operators.indexAccess                => ofElement(call, depth, in)
      case name if name.startsWith("<operator") => NotKnown
      case _ if call.argument.isIdentifier.exists(isPlaceholder) =>
          classes.callees(call, depth).map(Function(_)).toSet
      case "fromCallable" =>
          val named = argument(1)
          // the name of a function that the project does not have stays a name
          classes.functions(named).map(Function(_)).toSet ++ named.filter(v =>
              v.isInstanceOf[Text] && classes.functions(List(v)).isEmpty
          )
      case "bind" if call.code.contains("Closure::") => argument(1)
      case "bindTo"                                  => argument(0)
      case "current" if call.methodFullName == "Iterator.current" =>
          elementsOf(argument(0), None, depth, in)
      case name if KeepsElements.contains(name) =>
          anyArgument.map(v => if v.isInstanceOf[Elements] || v == Open then v else Unknown)
      case _ =>
          PhpCallbacks.filteredValue(call) match
            case Some(value) => filtered(call, value, depth, in)
            case None        => returned(call, depth, in)
    end match
  end ofCall

  /** What a filter of WordPress returns: the value it is given, or what a handler makes of it. */
  private def filtered(call: Call, value: List[Expression], depth: Int, in: In): Values =
    val (handlers, areAll) = classes.handlers(call, depth)
    value.flatMap(of(_, depth, in)).toSet ++
        handlers.take(MaxValues).flatMap(returnedBy(_, call, depth, in)) ++
        Option.when(!areAll || handlers.sizeIs > MaxValues)(Unknown)

  private def isPlaceholder(i: Identifier): Boolean = i.name == "..." && i.code == "..."

  private def joined(parts: List[Values]): Values =
      if !parts.forall(_.forall(_.isInstanceOf[Text])) then NotKnown
      else
        orNotKnown(
          parts.foldLeft(Set("")) { (written, part) =>
              if written.sizeIs > MaxValues then Set.empty
              else for a <- written; case Text(b) <- part yield a + b
          }.map(Text(_))
        )

  private def ofElement(access: Call, depth: Int, in: In): Values =
      access.argumentOption(1) match
        case Some(i: Identifier) if i.name == "GLOBALS" =>
            orNotKnown(
              literalAt(access).flatMap(globalWrites.get).toList.flatten.flatMap(of(_, depth)).toSet
            )
        case Some(base) =>
            val arrays  = of(base, depth, in)
            val written = literalAt(access).map(Set(_))
            val isChoice = arrays.exists {
                case Elements(entries) => entries.count(_._1.isDefined) > 1
                case _                 => false
            }
            val keys =
                if written.isEmpty && isChoice then keysPassed(access, depth, in) else written
            elementsOf(arrays, keys, depth, in, isWritten = written.isDefined)
        case None => NotKnown

  /** The texts a key may be in a function looked at for one call. */
  private def keysPassed(access: Call, depth: Int, in: In): Option[Set[String]] =
      in.flatMap(_ => access.argumentOption(2)).map(of(_, depth, in)).filter(keys =>
          keys.nonEmpty && keys.forall(_.isInstanceOf[Text])
      ).map(_.collect { case Text(key) => key })

  /** The elements of these keys, or every element when the key is not known.
    *
    * @param isWritten
    *   whether the key is a literal in the access itself
    */
  private def elementsOf(
    arrays: Values,
    keys: Option[Set[String]],
    depth: Int,
    in: In,
    isWritten: Boolean = true
  ): Values =
      arrays.flatMap {
          case Elements(entries) =>
              val matching =
                  entries.filter((k, _) => keys.isEmpty || k.isEmpty || keys.get.contains(k.get))
              // none is written under a key that was passed: the array has others too
              if matching.isEmpty && !isWritten then
                NotKnown ++ entries.flatMap((_, value) => ofEntry(value, depth, in))
              else if matching.isEmpty then NotKnown
              else matching.flatMap((_, value) => ofEntry(value, depth, in))
          case Open => Set(Open)
          case _    => NotKnown
      }

  /** What an array holds under one of its keys, where `value` is what was written there. */
  private def ofEntry(value: Expression, depth: Int, in: In): Values =
      innerArrays.get(value.id()) match
        case Some(entries) => Set(Elements(entries.toList))
        case None          => of(value, depth, in)

  /** What the functions a call runs return. */
  private def returned(call: Call, depth: Int, in: In): Values =
    val callees = classes.callees(call, depth)
    if callees.isEmpty then Set(External)
    else
      callees.take(MaxValues).flatMap(returnedBy(_, call, depth, in)).toSet ++
          Option.when(callees.sizeIs > MaxValues)(Unknown)

  private def returnedBy(m: Method, call: Call, depth: Int, in: In): Values =
      if isGenerator(m) then Set(Generator(m))
      else
        val context       = contextOf(m, call, depth, in)
        def valuesOfThose = returnsOf(m).flatMap(of(_, depth, context)).toSet
        declaredClass(m.methodReturn.typeFullName, m) match
          case None                                => valuesOfThose
          case Some(declared) if context.isDefined =>
              // the call may say which subclass of the declared one it is
              val found = valuesOfThose
              if found.nonEmpty && found.forall(_.isInstanceOf[Instance]) then found else declared
          case Some(declared) => declared

  /** The context to look at a function in for a call, `None` when its result does not depend on the
    * call, or when the calls are nested too deeply or the question has taken many steps already. It
    * is then looked at for all calls together, which takes fewer steps.
    */
  private def contextOf(m: Method, call: Call, depth: Int, in: In): In =
      Option.when(
        steps <= MaxStepsInCalls && callsOf(in).sizeIs < MaxContexts && !callsOf(in).contains(
          call.id()
        ) &&
            !PhpCallbacks.isMagicCall(call, m) && dependsOnCall(m)
      )(new Context(m, call, calledOn(m, call, depth, in), in))

  /** The objects, or for `C::m()` the class, a method is called on. */
  private def calledOn(m: Method, call: Call, depth: Int, in: In): Set[Instance] =
      if m.typeDecl.isEmpty || PhpCallbacks.of(call, m).isDefined then Set.empty
      else
        classes.writtenClass(call) match
          case Some(cls) if Keywords.contains(lower(cls)) =>
              // `self::m()` and `parent::m()` hand on the class too
              in.filter(isWithin(call.method, _)).fold(Set.empty)(_.self)
          case Some(cls) if m.modifier.modifierType.exists(_ == ModifierTypes.STATIC) =>
              // `P::m()` of an abstract `P` can only make an object of a subclass
              classes.named(cls, call.method).map(td =>
                  new Instance(td, exact = !isAbstract(td))
              ).toSet
          case Some(_) => Set.empty
          case None =>
              val on      = call.argumentOption(0).fold(Nothing)(of(_, depth, in))
              val objects = on.collect { case i: Instance => i }
              if objects.size == on.size then objects else Set.empty

  private val dependent = mutable.LongMap.empty[Boolean]

  /** Whether what a function returns is made of its parameters, of `static` or of `$this`. */
  private def dependsOnCall(m: Method): Boolean =
      dependent.getOrElseUpdate(
        m.id(), {
            val names = parametersOf(m).keySet
            val seen  = mutable.Set.empty[String]
            val queue = mutable.Queue.from(returnsOf(m))
            var found = queue.exists {
                case i: Identifier => i.name == This
                case _             => false
            }
            while !found && queue.nonEmpty do
              queue.dequeue().ast.foreach {
                  case i: Identifier if names.contains(i.name) => found = true
                  case i: Identifier if seen.add(i.name) =>
                      val key = (m.id(), i.name)
                      queue ++= variableWrites.get(key).toList.flatten
                      queue ++= variableElements.get(key).toList.flatten.map(_._2)
                  case t: TypeRef if lower(t.typeFullName) == Static => found = true
                  // `self::` and `parent::` hand `static` on to the method they call
                  case c: Call if HandsOnStatic.exists(c.code.startsWith) => found = true
                  case _                                                  =>
              }
            found
        }
      )

  private val generators: mutable.Set[Long] =
      cpg.controlStructure.collect { case GeneratorYield(y) => methodId(y) }.to(mutable.Set)

  private def isGenerator(m: Method): Boolean = generators.contains(m.id())

  private val returnCache = mutable.HashMap.empty[Long, List[Expression]]

  private def returnsOf(m: Method): List[Expression] =
      returnCache.getOrElseUpdate(
        m.id(),
        simplestFirst(
          m.ast.isReturn.filter(_.method == m).flatMap(_.astChildren).collectAll[Expression].l
        )
      )
end PhpValues

private[callgraph] object PhpValues:

  /** What the values need to know about the project's classes and calls. */
  trait Classes:
    /** the classes a name means in a method, `self`, `static` and `parent` included */
    def named(name: String, method: Method): List[TypeDecl]

    /** whether a class of the project has the name */
    def isClass(name: String): Boolean

    /** the classes `$this` has in a method */
    def enclosing(method: Method): List[TypeDecl]

    /** whether one class is the other or inherits from it */
    def related(a: TypeDecl, b: TypeDecl): Boolean

    /** the method a closure is written in */
    def outer(method: Method): Option[Method]
    def callees(call: Call, depth: Int): List[Method]

    /** the subclasses of a class that objects can be made of */
    def subclasses(td: TypeDecl): List[TypeDecl]

    /** the class or keyword written before the `::` of a call */
    def writtenClass(call: Call): Option[String]

    /** the handlers of a WordPress hook, and whether there can be no others */
    def handlers(call: Call, depth: Int): (List[Method], Boolean)

    /** the functions that values are, or name */
    def functions(found: Iterable[PhpValue]): List[Method]
  end Classes

  private val Includes   = Set("include", "include_once", "require", "require_once")
  private def MaxDepth   = Limits.PhpDepth
  private def MaxSteps   = Limits.PhpSteps
  private val MaxNesting = 200
  private def MaxValues  = Limits.PhpValues
  private def MaxCallers = Limits.PhpCallers

  /** The most functions and arrays that one expression is taken to hold. */
  private def MaxRegistered = Limits.PhpRegistered

  /** The steps after which no function is looked at for a single call any more. */
  private def MaxStepsInCalls = MaxSteps / 2

  /** The most calls a function is looked at for one within the other. */
  private val MaxContexts = 3

  private val This               = "this"
  private val Static             = "static"
  private val HandsOnStatic      = List("static.<alloc>", "static::", "self::", "parent::")
  private val GlobalMethod       = "<global>"
  private val ConstantsMethod    = "<clinit>"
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
