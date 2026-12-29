package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.{ControlStructureTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

import JsShapes.*
import JsTags.*

/** Validation by a guard: a value used only where a check of it has passed.
  *
  * {{{
  * const destination = ALLOWED.includes(next) ? next : "/";
  * if (!LOCAL_PATH.test(candidate)) return "/";  ...use candidate...
  * if (!isHelpTopic(topic)) throw data("Unknown topic", { status: 404 });  ...use topic...
  * return url.origin === location.origin ? url.href : "/";
  * }}}
  *
  * The dataflow engine follows values, not branches: the `next` in the ternary's first branch is
  * the same value as the request's. Here each guard over a variable is found, the code that runs
  * only once it has passed - a branch of the `if` or the ternary whose condition it is, the right
  * operand of `&&`, or what follows an `if` whose other branch leaves the function - and the
  * variable's reads there are tagged `sanitizer`, so a flow through them is dropped by reachables.
  *
  * A guard is a check that admits only values the code names:
  *   - membership in a constant collection: `LIST.includes(x)`, `SET.has(x)`, `Object.hasOwn(MAP,
  *     x)`, `x in MAP`, `LIST.indexOf(x) !== -1`. The collection is spelled out in the code, here
  *     or in a module of the project, and nothing changes it ([[JsConstants]]);
  *   - a regular expression anchored at both ends: `/^[\w-]+$/.test(x)`, without the `m` flag or a
  *     `.*` that lets any text through;
  *   - equality with a constant, or of a URL's origin or host with a constant or the page's own: `x
  *     \=== "a"`, `new URL(x).origin === location.origin`;
  *   - a function whose every return is such a check of its parameter (`isHelpTopic(x)`);
  *   - `list.every(check)`, or a `list.some(x => !check(x))` that is false, for the list.
  *
  * A value picked by a guard is checked too: what `filter`, `find` and `findLast` return for such a
  * function, `list[list.findIndex(check)]`, and `list.flatMap(x => check(x) ? [x] : [])`.
  *
  * Prefix checks (`x.startsWith("/")`) are not guards: `//evil.example` starts with a slash.
  */
object GuardBridge:

  def run(ctx: JsContext): Unit =
    val predicates: Predicates = mutable.HashMap.empty
    val guards = ctx.cpg.call.l.flatMap(c => guardOf(ctx, c, predicates, 2).map(c -> _))
    val guarded = guards.flatMap { case (c, (names, positive)) =>
        regions(c, positive).flatMap(r => readsIn(r, names, c))
    }
    ctx.tagger.tag(guarded.distinctBy(_.id()).iterator, SANITIZER)
    // The engine carries a ternary's result from the checked variable in its condition - the
    // guarded branch need not be on the path at all - so a ternary that can only produce the
    // checked value or a constant (`ALLOWED.includes(x) ? x : "/"`) is itself the sanitiser.
    val choices = guards.flatMap { case (c, (names, positive)) =>
        checkedChoice(ctx, c, names, positive)
    }
    ctx.tagger.tag(choices.distinctBy(_.id()).iterator, SANITIZER)
    tagChosen(ctx, predicates)

  private val Choosing  = Set("filter", "find", "findLast")
  private val HostParts = Set("origin", "host", "hostname")

  /** The values a guard picks out of a list: whatever comes out has passed it. */
  private def tagChosen(ctx: JsContext, predicates: Predicates): Unit =
    val chosen = ctx.cpg.call.filter(c => Choosing.contains(callName(c))).l
        .filter(admitsOnlyChecked(ctx, _, predicates, 2, true))
    val indexed = ctx.cpg.call.nameExact(Operators.indexAccess).l
        .filter(isCheckedIndex(ctx, _, predicates))
    ctx.tagger.tag((chosen ++ indexed).iterator, SANITIZER)
    ctx.cpg.call.filter(c => callName(c) == "flatMap").l.foreach { c =>
        choosingFunction(ctx, c).filterNot(readsHost(ctx, _)).foreach { check =>
          val returns = DataLinkBridge.returnedValues(check)
          val admits = elementParameter(check).exists { p =>
              returns.nonEmpty && returns.forall(yieldsOnlyChecked(ctx, _, p, false, predicates))
          }
          if admits then
            val ternaries = returns.collect {
                case r: Call if r.name == Operators.conditional => r
            }
            ctx.tagger.tag((c :: ternaries).iterator, SANITIZER)
        }
    }
  end tagChosen

  /** `names[names.findIndex(check)]`, or the same through a local: the element that passed, or
    * nothing.
    */
  private def isCheckedIndex(ctx: JsContext, access: Call, predicates: Predicates): Boolean =
      !isAssignmentTarget(access) && access.argumentOption(1).exists {
          case list: Identifier =>
              access.argumentOption(2).map(JsValues.origin(_)).exists {
                  case find: Call
                      if Set("findIndex", "findLastIndex").contains(callName(find)) =>
                      receiverOf(find).exists {
                          case of: Identifier => of.name == list.name
                          case _              => false
                      } && !changedAfter(list.name, find) &&
                      admitsOnlyChecked(ctx, find, predicates, 2, true)
                  case _ => false
              }
          case _ => false
      }

  /** Whether the value a `flatMap` callback returns holds nothing but checked elements and
    * constants: `[]`, `[x]` where `x` has passed, and a ternary of those.
    */
  private def yieldsOnlyChecked(
    ctx: JsContext,
    value: Expr,
    element: String,
    passed: Boolean,
    predicates: Predicates
  ): Boolean =
      value match
        case c: Call if c.name == Operators.conditional =>
            def when(truth: Boolean) = passed || c.argumentOption(1)
                .exists(checkedBy(ctx, _, truth, predicates, 2).contains(element))
            c.argumentOption(2)
                .exists(yieldsOnlyChecked(ctx, _, element, when(true), predicates)) &&
            c.argumentOption(3)
                .exists(yieldsOnlyChecked(ctx, _, element, when(false), predicates))
        // `[]` is lowered to the call that makes an array
        case c: Call if c.name == "__ecma.Array.factory" => true
        case b: Block if b.code.trim.startsWith("[") =>
            b.astChildren.isCall.filterNot(_.name == Operators.assignment).l
                .flatMap(_.argument.filter(_.argumentIndex == 1).l)
                .forall {
                    case id: Identifier => passed && id.name == element
                    case other          => isConstantExpr(other)
                }
        case _ => false

  /** The function a call on a list is given. Only a function written there, one of the project by
    * that name, or a method of this class: a parameter or a value of unknown make is not it.
    */
  private def choosingFunction(ctx: JsContext, call: Call): Option[Method] =
      // a method of the project by the name of an array's may return anything
      if receiverOf(call).isEmpty || call._callOut.exists {
            case m: Method => !m.isExternal
            case _         => false
        }
      then None
      else
        call.argumentOption(1).flatMap {
            case ref: MethodRef => callbackMethod(ref)
            case id: Identifier =>
                val assigned = JsIndexes.assignedValues(id.method, id.name)
                if id.method.parameter.nameExact(id.name).nonEmpty then None
                else if assigned.isEmpty then namedPredicate(ctx, id.method.filename, id.name)
                else if assigned.forall(_.isInstanceOf[MethodRef]) then callbackMethod(id)
                else None
            case fa: Call if fa.name == Operators.fieldAccess => callbackMethod(fa)
            case _                                            => None
        }

  /** The name of the element a callback receives, where it is a plain parameter that the callback
    * does not assign.
    */
  private def elementParameter(m: Method): Option[String] =
      firstParam(m).map(_.name).filter(JsIndexes.assignedValues(m, _).isEmpty)

  /** A guard takes the host of a value for all of it, but `job.host === 'build-1'` says nothing of
    * `job.command`, and a URL with a known host can still hold anything in its path.
    */
  private def readsHost(ctx: JsContext, check: Method): Boolean =
      (check :: check.ast.isCall.l.flatMap(predicateFunction(ctx, _)))
          .exists(_.ast.isCall.exists(c => fieldName(c).exists(HostParts)))

  /** Whether the function given to `call` answers `truth` only of elements that have passed a
    * guard.
    */
  private def admitsOnlyChecked(
    ctx: JsContext,
    call: Call,
    predicates: Predicates,
    depth: Int,
    truth: Boolean
  ): Boolean =
      depth > 0 && choosingFunction(ctx, call).exists { check =>
          firstParam(check).exists { value =>
              checkedParameter(ctx, check, predicates, depth - 1, truth).contains(value.index)
          } && !readsHost(ctx, check)
      }

  /** The ternary a guard decides, when the branch the guard admits yields only the checked value
    * and the other only a constant.
    */
  private def checkedChoice(
    ctx: JsContext,
    guard: Call,
    names: Set[String],
    positive: Boolean
  ): Option[Call] =
    def yieldsChecked(e: Expression): Boolean =
        stripCasts(e) match
          case id: Identifier => names.contains(id.name)
          case fa: Call if fa.name == Operators.fieldAccess =>
              fieldBase(fa).exists(b => yieldsChecked(b))
          case _ => false
    def isConstant(e: Expression): Boolean = isConstantExpr(e) || isConstantSide(ctx, e)
    // through `!`: the polarity flips
    def decided(e: AstNode, pos: Boolean, hops: Int): Option[(Call, Boolean)] =
        if hops > 4 then None
        else
          e.astParent match
            case not: Call if not.name == Operators.logicalNot => decided(not, !pos, hops + 1)
            case cond: Call if cond.name == Operators.conditional && isArg(cond, e, 1) =>
                Some(cond -> pos)
            case _ => None
    decided(guard, positive, 0).filter { (cond, pos) =>
      val (admitted, other) = if pos then (2, 3) else (3, 2)
      cond.argument.filter(_.argumentIndex == admitted).exists(yieldsChecked) &&
      cond.argument.filter(_.argumentIndex == other).forall(isConstant)
    }.map(_._1)
  end checkedChoice

  // ---------------------------------------------------------------------------------------------
  // Guards
  // ---------------------------------------------------------------------------------------------

  /** The variables a call checks, and whether the call being true means they passed. */
  private def guardOf(
    ctx: JsContext,
    c: Call,
    predicates: Predicates,
    depth: Int
  ): Option[(Set[String], Boolean)] =
    def arg(i: Int)      = c.argument.filter(_.argumentIndex == i).headOption
    def checked(e: Expr) = Some(rootNames(e)).filter(_.nonEmpty)
    def list = receiverOf(c).map(stripCasts).collect {
        case id: Identifier if !id.name.startsWith("_tmp_") => Set(id.name)
    }
    def isOfKeys(e: Expr) = JsConstants.isConstantCollection(ctx, e, JsConstants.Part.Keys)
    def isOfElements(e: Expr) =
        JsConstants.isConstantCollection(ctx, e, JsConstants.Part.Elements)
    callName(c) match
      case "test" if receiverOf(c).exists(isAnchoredRegex) =>
          arg(1).flatMap(checked).map(_ -> true)
      case "includes" if receiverOf(c).exists(isOfElements) =>
          arg(1).flatMap(checked).map(_ -> true)
      case "has" if receiverOf(c).exists(isOfKeys) =>
          arg(1).flatMap(checked).map(_ -> true)
      case "hasOwn"
          if c.code.startsWith("Object.hasOwn(") &&
              arg(1).exists(isOfKeys) =>
          arg(2).flatMap(checked).map(_ -> true)
      case "hasOwnProperty" if receiverOf(c).exists(isOfKeys) =>
          arg(1).flatMap(checked).map(_ -> true)
      // every element passed, so the list is checked
      case "every" if admitsOnlyChecked(ctx, c, predicates, depth, true) => list.map(_ -> true)
      // no element failed, once `some` of a negated check is false
      case "some" if admitsOnlyChecked(ctx, c, predicates, depth, false) => list.map(_ -> false)
      case "<operator>.in" if arg(2).exists(isOfKeys) =>
          arg(1).flatMap(checked).map(_ -> true)
      case Operators.equals | Operators.notEquals | "<operator>.identity" |
          "<operator>.notIdentity" =>
          val positive = c.name == Operators.equals || c.name == "<operator>.identity"
          (arg(1), arg(2)) match
            case (Some(a), Some(b)) =>
                indexCheck(ctx, a, b, positive).orElse(indexCheck(ctx, b, a, positive)).orElse(
                  if isConstantSide(ctx, b) then comparedNames(a).map(_ -> positive)
                  else if isConstantSide(ctx, a) then comparedNames(b).map(_ -> positive)
                  else None
                )
            case _ => None
      case Operators.greaterThan | Operators.greaterEqualsThan | Operators.lessThan =>
          (arg(1), arg(2)) match
            // `-1` is a negation, not a literal
            case (Some(i: Call), Some(n))
                if callName(i) == "indexOf" &&
                    receiverOf(i).exists(isOfElements) =>
                val found = (c.name, n.code) match
                  case (Operators.greaterThan, "-1")      => Some(true)
                  case (Operators.greaterEqualsThan, "0") => Some(true)
                  case (Operators.lessThan, "0")          => Some(false)
                  case _                                  => None
                for
                  positive <- found
                  names    <- i.argument.filter(_.argumentIndex == 1).headOption.flatMap(checked)
                yield names -> positive
            case _ => None
      case _ if depth > 0 && !c.name.startsWith("<operator>") =>
          // a predicate function of the project: its checked parameter, by index
          // what a predicate checks depends on how many more predicates may be followed, so the
          // depth is part of the key: the answer is then the same whichever call asks first
          predicateFunction(ctx, c).flatMap { m =>
              predicates
                  .getOrElseUpdate(
                    (m.id(), depth - 1),
                    checkedParameter(ctx, m, predicates, depth - 1, true)
                  )
                  .flatMap(arg).flatMap(checked).map(_ -> true)
          }
      case _ => None
    end match
  end guardOf

  private type Expr = Expression

  private type Predicates = mutable.HashMap[(Long, Int), Option[Int]]

  /** `LIST.indexOf(x) !== -1` (or `=== -1`, its negation). */
  private def indexCheck(
    ctx: JsContext,
    call: Expr,
    other: Expr,
    equal: Boolean
  ): Option[(Set[String], Boolean)] =
      (call, other) match
        case (i: Call, n)
            if callName(i) == "indexOf" && n.code == "-1" &&
                receiverOf(i).exists(
                  JsConstants.isConstantCollection(ctx, _, JsConstants.Part.Elements)
                ) =>
            i.argument.filter(_.argumentIndex == 1).headOption.map(rootNames)
                .filter(_.nonEmpty).map(_ -> !equal)
        case _ => None

  /** The parameter index whose value every return of `m` checks: the value has passed a guard
    * whenever the function answers `truth`.
    */
  private def checkedParameter(
    ctx: JsContext,
    m: Method,
    predicates: Predicates,
    depth: Int,
    truth: Boolean
  ): Option[Int] =
    // a return of the other answer's constant admits nothing
    val silent = if truth then Set("false", "null", "undefined", "0") else Set("true")
    val returns = DataLinkBridge.returnedValues(m).filterNot {
        case l: Literal => silent.contains(l.code)
        case _          => false
    }
    // a promise or a generator is truthy whatever it would answer, and falling off the end of a
    // function answers false without a check
    if isDeferred(m) || returns.isEmpty || (!truth && !endsInReturn(m)) then None
    else
      val perReturn = returns.map(checkedBy(ctx, _, truth, predicates, depth))
      params(m).find(p =>
          perReturn.forall(_.contains(p.name)) &&
              !JsIndexes.assignedValues(m, p.name).exists(_.method.id() == m.id())
      ).map(_.index)
  end checkedParameter

  private def isDeferred(m: Method): Boolean =
      m.code.matches(
        "(?s)^(export\\s+(default\\s+)?)?((public|private|protected|static)\\s+)*(async\\b|function\\s*\\*|\\*).*"
      )

  private def endsInReturn(m: Method): Boolean =
      m.block.astChildren.filterNot(_.isInstanceOf[Local]).l.lastOption
          .exists(_.isInstanceOf[Return])

  /** The variables that have passed a guard when `e` is `truth`. Of `a || b` being true only what
    * both sides check, of `a && b` what either does, and the other way round when false.
    */
  private def checkedBy(
    ctx: JsContext,
    e: Expr,
    truth: Boolean,
    predicates: Predicates,
    depth: Int
  ): Set[String] =
    def of(x: Expr, t: Boolean) = checkedBy(ctx, x, t, predicates, depth)
    e match
      case c: Call if c.name == Operators.logicalNot =>
          c.argument.l.headOption.map(of(_, !truth)).getOrElse(Set.empty)
      case c: Call if c.name == Operators.logicalAnd || c.name == Operators.logicalOr =>
          val sides = c.argument.l.map(of(_, truth))
          if (c.name == Operators.logicalAnd) == truth then sides.flatten.toSet
          else sides.reduceOption(_.intersect(_)).getOrElse(Set.empty)
      case c: Call =>
          guardOf(ctx, c, predicates, depth).filter(_._2 == truth).map(_._1)
              .getOrElse(Set.empty)
      case _ => Set.empty
  end checkedBy

  /** The project function a call names: the resolved callee, else one of that name in the file or
    * imported by it.
    */
  private def predicateFunction(ctx: JsContext, c: Call): Option[Method] =
      c._callOut.collectFirst { case m: Method if !m.isExternal => m }.orElse {
          val file = c.method.filename
          ctx.predicateFunctions.getOrElseUpdate((file, c.name), namedPredicate(ctx, file, c.name))
      }.filter(m => !m.isExternal && params(m).nonEmpty)

  /** The function `name` that a call in `file` refers to: one of the file, else one it imports. */
  private def namedPredicate(ctx: JsContext, file: String, name: String): Option[Method] =
    JsStats.computed("predicateFunction")
    JsIndexes.methodsInFile(ctx.cpg.graph, file, name).headOption.orElse(
      ctx.modules.resolve(file, name).filter(_.module.startsWith(".")).flatMap { imp =>
        val base =
            JsModules.withoutScriptExtension(JsModules.resolveRelative(file, imp.module))
        JsIndexes.internalMethodsByName(ctx.cpg.graph, imp.imported)
            .find(m => m.filename == base || m.filename.startsWith(base + "."))
      }
    )

  /** A regular expression literal, or a local holding one, that matches whole strings only. */
  private def isAnchoredRegex(e: Expr): Boolean =
      stripCasts(JsValues.origin(stripCasts(e))) match
        case l: Literal => JsConstants.isAnchoredPattern(l.code)
        case made: Expression if made.code.matches("(?s)^(new )?RegExp\\(.*") =>
            // `new RegExp(pattern, flags)` with both spelled out
            val parts = made match
              case c: Call if c.name == "RegExp" => c.argument.filter(_.argumentIndex >= 1).l
              case other =>
                  other.ast.isCall.nameExact("<operator>.new").l
                      .flatMap(_.argument.filter(_.argumentIndex >= 1).l)
            def unescaped(p: String) = p.replace("\\\\", "\\")
            parts.map(literalValue) match
              case Some(pattern) :: Nil => JsConstants.anchored(unescaped(pattern), "")
              case Some(pattern) :: Some(flags) :: Nil =>
                  JsConstants.anchored(unescaped(pattern), flags)
              case _ => false
        case _ => false

  /** A side of a comparison that the attacker does not choose: a literal, a constant, the page's
    * own origin or host, or configuration.
    */
  private def isConstantSide(ctx: JsContext, e: Expr): Boolean =
      stripCasts(e) match
        case _: Literal => true
        case id: Identifier =>
            isScreamingCase(id.name) &&
            JsConstants.isConstantName(ctx, id.name, id.method, JsConstants.Part.Value)
        case c: Call if c.name == Operators.fieldAccess =>
            memberPath(c).exists { path =>
              val owners = Set("location", "window", "self", "globalThis", "document")
              (path.lastOption.exists(HostParts) && path.dropRight(1).forall(owners.contains)) ||
              path.headOption.contains("process") || c.code.startsWith("import.meta.env.") ||
              (path.lastOption.exists(isScreamingCase) &&
                  c.method.parameter.nameExact(path.head).isEmpty)
            }
        case _ => false

  /** The variables a compared value stands for: a variable, or a URL's origin or host. */
  private def comparedNames(e: Expr): Option[Set[String]] =
      stripCasts(e) match
        case id: Identifier => Some(Set(id.name))
        case c: Call        => hostBase(c).map(rootNames).filter(_.nonEmpty)
        case _              => None

  /** The base of `x.origin` or `x.host` where `x` is a URL (or, for `origin`, a message event), so
    * that the check speaks for the whole of it. Of any other object it speaks for that member only.
    */
  private def hostBase(c: Call): Option[Expr] =
      fieldName(c).filter(HostParts).flatMap { part =>
          fieldBase(c).filter { base =>
            val name = memberPath(base).flatMap(_.lastOption).getOrElse("")
            name.matches(
              "(?i).*(url|uri|location|link|href|target|dest|redirect|parsed|referr).*"
            ) ||
            (part == "origin" && name.matches("(?i)e|ev|evt|event|msg|message")) ||
            (stripCasts(base) match
              case id: Identifier =>
                  JsIndexes.assignedValues(id.method, id.name).exists(isUrlConstruction)
              case other => isUrlConstruction(other)
            )
          }
      }

  /** The variables an expression is a value of: itself, a URL made from it, or a normalised copy
    * (`x.trim()`, `x.toLowerCase()`, `String(x)`).
    *
    * The value a variable was assigned can name the variable again (`url = new URL(url, base)`), so
    * each expression is looked into once.
    */
  private def rootNames(e: Expr): Set[String] =
    val seen = mutable.HashSet.empty[Long]
    def of(e: Expr): Set[String] =
      val value = stripCasts(e)
      if !seen.add(value.id()) then Set.empty
      else
        value match
          case id: Identifier if !id.name.startsWith("_tmp_") =>
              Set(id.name) ++ (JsValues.origin(id) match
                case u if isUrlConstruction(u) => urlArgument(u).map(of).getOrElse(Set.empty)
                case _                         => Set.empty
              )
          case c: Call if hostBase(c).isDefined => hostBase(c).map(of).getOrElse(Set.empty)
          case c: Call
              if Set("trim", "toLowerCase", "toUpperCase", "normalize").contains(callName(c)) =>
              receiverOf(c).map(of).getOrElse(Set.empty)
          case c: Call if c.name == "String" =>
              c.argument.filter(_.argumentIndex == 1).headOption.map(of).getOrElse(Set.empty)
          case u if isUrlConstruction(u) => urlArgument(u).map(of).getOrElse(Set.empty)
          case _                         => Set.empty
    of(e)
  end rootNames

  private def isScreamingCase(name: String): Boolean = JsConstants.isScreamingCase(name)

  private def stripCasts(e: Expr): Expr = JsConstants.stripCasts(e)

  private def isUrlConstruction(e: Expr): Boolean = e.code.startsWith("new URL(")

  /** The string a `new URL(raw, base)` parses - lowered to a block around the `new` call. */
  private def urlArgument(e: Expr): Option[Expr] =
      e.ast.isCall.nameExact("<operator>.new").headOption
          .orElse(Option(e).collect { case c: Call => c })
          .flatMap(_.argument.filter(_.argumentIndex == 1).headOption)

  // ---------------------------------------------------------------------------------------------
  // Where a guard holds
  // ---------------------------------------------------------------------------------------------

  /** The AST subtrees that run only once the guard has held: walking up from it through `!`, `&&`
    * and `||` to the `if` or the ternary it decides, tracking whether the enclosing expression
    * being true (`pos`) or false (`neg`) implies the guard held.
    */
  private def regions(guard: Call, positive: Boolean): List[AstNode] =
    val found = mutable.ListBuffer.empty[AstNode]
    // the fewest hops each node was climbed from: a variable narrowed by its own value
    // (`ok = ok && more`) leads back to all its reads, which would otherwise multiply per hop
    val climbed = mutable.HashMap.empty[(Long, Boolean, Boolean), Int]
    def climb(e: AstNode, pos: Boolean, neg: Boolean, hops: Int): Unit =
      if hops > 8 || (!pos && !neg) then return
      val key = (e.id(), pos, neg)
      if climbed.get(key).exists(_ <= hops) then return
      climbed.update(key, hops)
      JsStats.visited("guardRegions")
      e.astParent match
        case not: Call if not.name == Operators.logicalNot => climb(not, neg, pos, hops + 1)
        case and: Call if and.name == Operators.logicalAnd =>
            if isArg(and, e, 1) && pos then
              and.argument.filter(_.argumentIndex == 2).foreach(found += _)
            climb(and, pos, false, hops + 1)
        case or: Call if or.name == Operators.logicalOr =>
            if isArg(or, e, 1) && neg then
              or.argument.filter(_.argumentIndex == 2).foreach(found += _)
            climb(or, false, neg, hops + 1)
        case cond: Call if cond.name == Operators.conditional && isArg(cond, e, 1) =>
            if pos then cond.argument.filter(_.argumentIndex == 2).foreach(found += _)
            if neg then cond.argument.filter(_.argumentIndex == 3).foreach(found += _)
        case cs: ControlStructure
            if cs.controlStructureType == ControlStructureTypes.IF && cs.condition.exists(
              _.id() == e.id()
            ) =>
            val thenBranch = cs.astChildren.order(2).headOption
            val elseBranch = cs.astChildren.order(3).headOption
            if pos then thenBranch.foreach(found += _)
            if neg then elseBranch.foreach(found += _)
            if (neg && thenBranch.exists(exits)) || (pos && elseBranch.exists(exits)) then
              found ++= following(cs)
        // `const ok = check(x)` - where `ok` is tested
        case a: Call if a.name == Operators.assignment && isArg(a, e, 2) =>
            a.argumentOption(1).collect { case v: Identifier => v }
                .filter(holdsOnlyTheCheck(_, a)).foreach { v =>
                    a.method.ast.isIdentifier.nameExact(v.name)
                        .filterNot(_.id() == v.id()).filterNot(isAssignmentTarget)
                        .foreach(use => climb(use, pos, neg, hops + 1))
                }
        case _ =>
      end match
    end climb
    climb(guard, positive, !positive, 0)
    found.toList
  end regions

  /** Whether every other value `v` is given is `false` or narrows `v` (`ok = ok && more`), so that
    * `v` being true still means the check passed.
    */
  private def holdsOnlyTheCheck(v: Identifier, assignment: Call): Boolean =
    def narrows(e: Expr): Boolean =
        e match
          case id: Identifier                            => id.name == v.name
          case l: Literal                                => l.code == "false"
          case c: Call if c.name == Operators.logicalAnd => c.argument.l.exists(narrows)
          case _                                         => false
    JsIndexes.assignedValues(v.method, v.name)
        .filterNot(_.astParent.id() == assignment.id())
        .forall(narrows)

  /** Whether `name` is assigned or changed in place after `at`, in the method of `at`. */
  private def changedAfter(name: String, at: Call): Boolean =
    def isAfter(n: CfgNode) =
        n.lineNumber.zip(at.lineNumber).exists((a, b) => a.intValue > b.intValue)
    val mutators = Set("push", "unshift", "splice", "fill", "copyWithin")
    at.method.ast.isCall.exists { c =>
        isAfter(c) && (
          (mutators.contains(callName(c)) &&
              receiverOf(c).flatMap(memberPath).contains(List(name))) ||
              (isAssignment(c.name) && c.argumentOption(1).exists {
                  case id: Identifier => id.name == name
                  case t: Call if t.name == Operators.indexAccess =>
                      t.argumentOption(1).flatMap(memberPath).contains(List(name))
                  case _ => false
              })
        )
    }

  private def isArg(parent: Call, child: AstNode, index: Int): Boolean =
      parent.argument.filter(_.argumentIndex == index).exists(_.id() == child.id())

  /** Calls that never return: they throw a response or a redirect (SvelteKit `error`/`redirect`,
    * Next.js `notFound`/`redirect`/`permanentRedirect`/`forbidden`/`unauthorized`).
    */
  private val Throwing =
      Set("error", "redirect", "notFound", "permanentRedirect", "forbidden", "unauthorized")

  /** True when a branch always leaves: it returns, throws, or ends in doing so. */
  private def exits(branch: AstNode): Boolean =
      branch match
        case _: Return                                                                => true
        case c: Call if c.name == "<operator>.throw"                                  => true
        case c: Call if Throwing.contains(c.name) && c.code.startsWith(s"${c.name}(") => true
        case b: Block =>
            b.astChildren.filterNot(_.isInstanceOf[Local]).l.lastOption.exists(exits)
        case _ => false

  /** The statements after `node` in its block. */
  private def following(node: AstNode): List[AstNode] =
      node.astParent match
        case b: Block =>
            val order = node.order
            b.astChildren.filter(_.order > order).l
        case _ => Nil

  /** The reads of `names` in a region, in the guard's method, that no assignment after the guard
    * can have changed.
    */
  private def readsIn(region: AstNode, names: Set[String], guard: Call): List[Identifier] =
    val method = guard.method
    val reassigned = names.filter(n =>
        JsIndexes.assignedValues(method, n).exists(v =>
            v.lineNumber.zip(guard.lineNumber).exists((a, b) => a.intValue > b.intValue)
        )
    )
    // `every` and `some` speak of a list, which a later write into it undoes
    val ofAList = Set("every", "some").contains(callName(guard))
    val live    = (names -- reassigned).filterNot(n => ofAList && changedAfter(n, guard))
    if live.isEmpty then Nil
    else
      (region match
        case id: Identifier => List(id)
        case other          => other.ast.isIdentifier.l
      ).filter(id => live.contains(id.name) && id.method.id() == method.id())
          .filterNot(isAssignmentTarget)
end GuardBridge
