package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import JsShapes.*

/** Which calls answer with a boolean or a number.
  *
  * A name such as `has`, `test` or `some` says so for the builtins of strings, arrays, sets and
  * objects. A function of the project by such a name has to show it in what it returns, and a
  * library that uses the name for something else is left alone: a flow through a call taken for a
  * predicate is dropped, and so is a flow from one of its arguments to another.
  */
object PredicateCalls:

  private val Predicates = Set(
    "hasOwn",
    "hasOwnProperty",
    "has",
    "includes",
    "startsWith",
    "endsWith",
    "test",
    "isFinite",
    "isInteger",
    "isSafeInteger",
    "isNaN",
    "isArray",
    "some",
    "every",
    "indexOf",
    "lastIndexOf",
    "localeCompare",
    "contains"
  )

  /** Packages whose function of a predicate's name, imported on its own, is that predicate. */
  private val UtilityPackages =
      Seq("lodash", "lodash-es", "underscore", "ramda", "isarray", "lodash.includes")

  /** Packages that use `some` and `every` for work whose answer is not the call's value. */
  private val AsyncPackages = Seq("async", "async-es", "neo-async", "bluebird", "rxjs")

  private val StaticOwners = Seq("Array", "Number", "Object", "Reflect")

  private val Comparisons = Set(
    Operators.equals,
    Operators.notEquals,
    Operators.lessThan,
    Operators.greaterThan,
    Operators.lessEqualsThan,
    Operators.greaterEqualsThan,
    Operators.logicalNot,
    Operators.instanceOf,
    Operators.minus,
    Operators.multiplication,
    Operators.division,
    Operators.modulo,
    "<operator>.identity",
    "<operator>.notIdentity",
    "<operator>.in"
  )

  def isPredicate(ctx: JsContext, call: Call): Boolean =
    val name = callName(call)
    if name == "search" then
      // `text.search(/re/)` is a position; other packages' `search` returns what was found
      receiverOf(call).isDefined && call.argument.filter(_.argumentIndex == 1).headOption.exists(
        a => a.isInstanceOf[Literal] && a.code.startsWith("/")
      )
    else if !Predicates.contains(name) then false
    else
      val own = projectFunctions(ctx, call)
      if own.nonEmpty then own.forall(returnsBooleanOrNumber(_, 3))
      else
        receiverOf(call) match
          // the frontend gives a static builtin (`Number.isFinite(x)`) no receiver
          case None if StaticOwners.exists(o => call.code.startsWith(s"$o.")) => true
          case None           => isBuiltinName(ctx, call, name)
          case Some(receiver) => !usesNameForSomethingElse(ctx, call, name, receiver)

  /** A bare call: a global, or a utility imported under its own name. Anything else (a test
    * framework's `test`, an operator of rxjs, a function passed in) may return anything.
    */
  private def isBuiltinName(ctx: JsContext, call: Call, name: String): Boolean =
      ctx.modules.resolve(call.method.filename, call.name) match
        case Some(imp) =>
            imp.packageName.exists(p => UtilityPackages.exists(JsModules.packageMatches(p, _)))
        case None => name == "isNaN" || name == "isFinite"

  private def usesNameForSomethingElse(
    ctx: JsContext,
    call: Call,
    name: String,
    receiver: Expression
  ): Boolean =
      name match
        // jQuery and cheerio: the elements that contain a match
        case "has" => isElementSet(ctx, receiver, 6)
        // yup's `schema.test(name, message, fn)`, a test runner's `t.test(name, fn)`
        case "test" => call.argument.filter(_.argumentIndex >= 1).exists(isFunction)
        // Cypress: `cy.contains(text)` is the element found
        case "contains" => rootName(receiver, 6).contains("cy")
        case "some" | "every" | "includes" =>
            rootName(receiver, 6).exists { root =>
                (root == "Promise" && name == "some") ||
                ctx.modules.resolve(call.method.filename, root).flatMap(_.packageName)
                    .exists(p => AsyncPackages.exists(JsModules.packageMatches(p, _)))
            }
        case _ => false

  private def isFunction(e: Expression): Boolean =
      e match
        case _: MethodRef => true
        case id: Identifier =>
            JsValues.origin(id) match
              case _: MethodRef => true
              case _            => false
        case _ => false

  /** The name a chain of calls and member reads starts at: `$` of `$("ul").find("li")`. */
  private def rootName(e: Expression, depth: Int): Option[String] =
      if depth <= 0 then None
      else
        JsValues.origin(e) match
          case id: Identifier => Some(id.name)
          case c: Call if c.name == "require" =>
              e match
                case id: Identifier => Some(id.name)
                case _              => None
          case c: Call =>
              receiverOf(c).map(rootName(_, depth - 1)).getOrElse(Some(callName(c)))
          case _ => None

  private def isElementSet(ctx: JsContext, e: Expression, depth: Int): Boolean =
      depth > 0 && {
          val file = e.method.filename
          def isLibrary(name: String) =
              name.startsWith("$") || name == "jQuery" ||
                  ctx.modules.resolve(file, name).flatMap(_.packageName)
                      .exists(p => p == "jquery" || p == "cheerio")
          e match
            case id: Identifier if isLibrary(id.name) => true
            case c: Call if c.name == Operators.fieldAccess =>
                fieldName(c).exists(_.startsWith("$")) ||
                fieldBase(c).exists(isElementSet(ctx, _, depth - 1))
            case _ =>
                JsValues.origin(e) match
                  case c: Call if c.name == "<operator>.fieldAccess" =>
                      c != e && isElementSet(ctx, c, depth - 1)
                  case c: Call =>
                      isLibrary(callName(c)) || isLoadedDocument(ctx, c) || receiverOf(c).exists(
                        r =>
                            isElementSet(ctx, r, depth - 1) || rootName(r, 3).contains("cheerio")
                      )
                  case _ => false
      }

  /** A call of what `cheerio.load(html)` returns. */
  private def isLoadedDocument(ctx: JsContext, call: Call): Boolean =
      receiverOf(call).isEmpty && (call.method :: call.method.file.method.nameExact(":program").l)
          .flatMap(JsIndexes.assignedValues(_, call.name))
          .exists {
              case load: Call if callName(load) == "load" =>
                  receiverOf(load).collect { case id: Identifier => id.name }
                      .flatMap(ctx.modules.resolve(load.method.filename, _))
                      .flatMap(_.packageName).contains("cheerio")
              case _ => false
          }

  /** The project functions a call may run, where the graph or the file tells. */
  private def projectFunctions(ctx: JsContext, call: Call): List[Method] =
    val resolved = call._callOut.collect { case m: Method if !m.isExternal => m }.toList
    if resolved.nonEmpty then resolved else namedFunctions(ctx, call)

  /** The same, by name, for a call no edge resolves. */
  private def namedFunctions(ctx: JsContext, call: Call): List[Method] =
    val file = call.method.filename
    val name = callName(call)
    receiverOf(call) match
      case None =>
          val declared = JsIndexes.methodsInFile(ctx.cpg.graph, file, call.name)
          if declared.nonEmpty then declared else assignedFunctions(call)
      case Some(id: Identifier) if id.name == "this" =>
          enclosingTypeDecl(call.method).toList.flatMap(classMethods(_).filter(_.name == name))
      case Some(id: Identifier) =>
          ctx.modules.resolve(file, id.name).filter(_.module.startsWith(".")).toList.flatMap {
              imp =>
                val base = JsModules.withoutScriptExtension(
                  JsModules.resolveRelative(file, imp.module)
                )
                JsIndexes.internalMethodsByName(ctx.cpg.graph, name)
                    .filter(m => m.filename == base || m.filename.startsWith(base + "."))
          }
      case _ => Nil
  end namedFunctions

  /** `const test = (x) => x`, whose method is anonymous. */
  private def assignedFunctions(call: Call): List[Method] =
      (call.method :: call.method.file.method.nameExact(":program").l)
          .flatMap(JsIndexes.assignedValues(_, call.name))
          .collect { case ref: MethodRef => ref }.flatMap(callbackMethod)

  /** Whether every value a function returns is a boolean or a number. A function that returns
    * nothing is no predicate either: it is called for what it does with its arguments.
    */
  private def returnsBooleanOrNumber(m: Method, depth: Int): Boolean =
    // the annotation the code writes: the recovered type of a plain function follows only some of
    // what it returns
    val declared = m.code.matches("(?s)^[^{]*\\)\\s*:\\s*(boolean|number)\\s*(\\{|=>).*")
    val returns  = DataLinkBridge.returnedValues(m)
    declared ||
    (returns.nonEmpty && returns.forall(booleanOrNumber(_, depth)))

  private def booleanOrNumber(e: Expression, depth: Int): Boolean =
      depth > 0 && (e match
        case l: Literal => l.code.matches("true|false|null|undefined|-?\\d+(\\.\\d+)?")
        case id: Identifier =>
            id.name == "undefined" || (JsIndexes.assignedValues(id.method, id.name) match
              case Nil    => false
              case values => values.forall(booleanOrNumber(_, depth - 1))
            )
        case c: Call if Comparisons.contains(c.name) => true
        case c: Call
            if c.name == Operators.logicalAnd || c.name == Operators.logicalOr ||
                c.name == Operators.addition =>
            c.argument.forall(booleanOrNumber(_, depth - 1))
        case c: Call if c.name == Operators.conditional =>
            c.argument.filter(_.argumentIndex > 1).forall(booleanOrNumber(_, depth - 1))
        case c: Call if c.name == "<operator>.await" =>
            c.argument.forall(booleanOrNumber(_, depth - 1))
        case c: Call if c.name == Operators.fieldAccess =>
            fieldName(c).exists(Set("length", "size").contains)
        case c: Call =>
            Predicates.contains(callName(c)) && c._callOut.forall {
                case m: Method if !m.isExternal => returnsBooleanOrNumber(m, depth - 1)
                case _                          => true
            } || Set("Boolean", "Number", "parseInt", "parseFloat").contains(c.name)
        case _ => false
      )
end PredicateCalls
