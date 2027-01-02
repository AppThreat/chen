package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.passes.reachingdef.{PhpDefUse, RubyDefUse}
import io.shiftleft.codepropertygraph.generated.{ControlStructureTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, PhpCallbacks}

import scala.annotation.tailrec

/** The field that is read next off the object a walk stands at, `text` for `options` on the way to
  * `options.text`. The walk then skips writes to the other fields of that object.
  *
  * The object is followed over second names, literals, returns, parameters and the members it is
  * stored in. Where it goes anywhere else, or where [[ObjectUses]] finds a write to the field that
  * the walk would not meet, the field is unknown and no write is skipped.
  *
  * In PHP an element with a literal key counts as well, `[text` for `$options["text"]`. An array is
  * a value there, so that no other name can write it and [[ObjectUses]] has nothing to say. What is
  * asked of an array by `array_keys($options)` are its keys, which is no element with a known key,
  * and a `foreach` asks for any element.
  */
object FieldAsked:

  private val MaxFields   = 3
  private val ElementMark = '['
  // the fields are joined with a dot, which a key may have too
  private val DotInKey = '\u0001'
  // no key is written like this
  private val KeysOnly     = s"$ElementMark\u0002"
  private val KeyFunctions = Set("array_keys", "array_key_first", "array_key_last", "key")
  private val KeepsKeys = Set(
    "array_diff",
    "array_diff_assoc",
    "array_diff_key",
    "array_filter",
    "array_intersect",
    "array_intersect_assoc",
    "array_intersect_key",
    "array_unique"
  )
  private val JoinsArrays  = Set("array_replace")
  private val ArrayObjects = Set("ArrayObject", "ArrayIterator")
  // these give the elements other numbers, in the array that they are passed
  private val Renumbers = Set(
    "array_multisort",
    "array_shift",
    "array_splice",
    "array_unshift",
    "rsort",
    "shuffle",
    "sort",
    "usort"
  )
  private val AnyName    = "\u0003"
  private val AnyElement = s"$ElementMark$AnyName"
  private val ElementFunctions =
      Set("array_pop", "array_shift", "current", "end", "next", "prev", "reset")
  private val Transparent = Set(Operators.cast, Operators.notNullAssert, "<operator>.await")

  /** The fields read off the object `node`, in order and joined with a dot. The path goes on from
    * `node` with the elements of `rest` that come before `end`, a part of `rest`. `context` is the
    * answer for the last node of the path, the sink of the task that is being solved.
    */
  def of(
    node: AstNode,
    rest: SharedPath,
    end: SharedPath,
    context: Option[String]
  ): Option[String] =
      if rest eq end then context
      else if ArgumentBinding.isRuby(node) then
        RubyElements.of(node, rest, end, context)
            .orElse(ofFields(node, rest, end, context.filterNot(isElement)).flatMap(ofRubyObject))
      else ofFields(node, rest, end, context)

  /** `user.to_json` is made of all of `user`, and `user.dup.name` is its `name`. */
  private def ofRubyObject(fields: String): Option[String] =
    val asked = fields.split('.').toList.dropWhile(f => RubyDefUse.isCopy(f.stripPrefix("@")))
        .takeWhile(f => !RubyDefUse.isMadeOfWhole(f.stripPrefix("@")))
    Option.when(asked.nonEmpty)(asked.mkString("."))

  private def ofFields(
    node: AstNode,
    rest: SharedPath,
    end: SharedPath,
    context: Option[String]
  ): Option[String] =
    val beyond = context.map(_.split('.').toList).getOrElse(Nil)
    val fields = walk(node, rest, end, nameOf(node), Nil, Nil, beyond, Nil)
        .takeWhile(!FieldAccessors.isWholeView(_)).take(MaxFields)
    Option.when(fields.nonEmpty)(fields.mkString("."))

  /** Leaves out of `parents` the accesses to another field of the object `node` than `asked`. */
  def narrow(
    node: AstNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
      asked.map(_.takeWhile(_ != '.')) match
        case Some(element) if isElement(element) && ArgumentBinding.isRuby(node) =>
            RubyElements.narrow(node, parents, element)
        case _ => withoutOtherParts(node, parents, asked)

  private def withoutOtherParts(
    node: AstNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
    val kept = withoutOtherFields(
      node,
      withoutOtherElements(
        node,
        withoutOtherPart(
          node,
          withoutOtherVariables(node, parents.filterNot(p => isKeyOfWrite(p.node, node)), asked),
          asked
        ),
        asked
      ),
      asked
    )
    asked.filter(_.endsWith(KeysOnly)).fold(kept) { fields =>
      val depth = fields.count(_ == '.')
      kept.flatMap(keyWritten(node, _, depth))
    }
  end withoutOtherParts

  /** `compact("a", "b")["a"]` is the variable `$a`. */
  private def withoutOtherVariables(
    node: AstNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
      node match
        case call: Call if call.name == "compact" && ArgumentBinding.isPhp(call) =>
            asked.flatMap(elementName).fold(parents)(name =>
                parents.filterNot(p => pathOfObject(p.node).exists(_.variable != name))
            )
        case _ => parents

  /** `yield $k => $v` hands out `$k` to who asks for the keys and `$v` to who asks for an element.
    */
  private def withoutOtherPart(
    node: AstNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
      (node, asked) match
        case (HandsOut(parts), Some(fields)) if isElement(fields) =>
            val other =
                if fields == KeysOnly then parts.lastOption else parts.dropRight(1).lastOption
            parents.filterNot(p => other.contains(p.node))
        case _ => parents

  /** The value that a PHP generator hands out with `yield`, after its key if it has one. */
  private object HandsOut:
    def unapply(node: AstNode): Option[List[AstNode]] =
        node match
          case c: ControlStructure
              if isYield(c) && !c.code.startsWith("yield from") =>
              Some(c.astChildren.l)
          case _ => None

  private def isYield(statement: ControlStructure): Boolean =
      statement.controlStructureType == ControlStructureTypes.YIELD &&
          ArgumentBinding.isPhp(statement)

  /** `$k` for the array in `$a[$k] = $v`, or for what is read of it. `keyWritten` alone goes to the
    * key, because what the array holds is not its keys. Another use of `$k` has it still.
    */
  private def isKeyOfWrite(key: AstNode, node: AstNode): Boolean =
      key match
        case k: Expression if PhpDefUse.isWrittenKey(k) =>
            (k, node) match
              case (a: Identifier, b: Identifier) => a.name != b.name
              case _                              => true
        case _ => false

  /** Where the keys of an array are asked for, `$k` stands for the write `$a[$k] = $v`. The array
    * is `node` or a part of it, `depth` fields down.
    */
  private def keyWritten(node: AstNode, parent: PathElement, depth: Int): Option[PathElement] =
      (pathOfObject(node), parent.node) match
        case (Some(array), access: Call)
            if access.argumentIndex == 1 && !isUnpacked(access) && !inOneCall(access, node) =>
            partsOf(access, array, Nil).lift(depth) match
              case Some(element) if element.name == Operators.indexAccess =>
                  element.argumentOption(2).filterNot(_.isInstanceOf[Literal])
                      .map(key => parent.copy(node = key))
              case _ => Some(parent)
        case _ => Some(parent)

  /** `$a["x"]` and `$a["x"]["y"]` for the second one and `$a` */
  @tailrec
  private def partsOf(access: Call, array: PhpDefUse.Path, inner: List[Call]): List[Call] =
      access.argumentOption(1) match
        case Some(base) if PhpDefUse.pathOf(base).contains(array) => access :: inner
        case Some(base: Call) => partsOf(base, array, access :: inner)
        case _                => Nil

  /** The key of the first element of `asked`, if it is a known one. */
  def elementName(asked: String): Option[String] =
    val first = asked.takeWhile(_ != '.')
    Option.when(isElement(first) && first != KeysOnly && first != AnyElement)(
      first.drop(1).replace(DotInKey, '.')
    )

  /** Whether the field is the element of a PHP array, or of a Ruby hash, see [[RubyElements]]. */
  def isElement(field: String): Boolean = field.headOption.contains(ElementMark)

  /** Leaves out the accesses in PHP to elements with another key than the one that is read. */
  private def withoutOtherElements(
    node: AstNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
      asked match
        case Some(fields) if parents.nonEmpty && ArgumentBinding.isPhp(node) =>
            pathOfObject(node) match
              case Some(path) =>
                  val wanted = fields.split('.').toList.map(_.stripPrefix(ElementMark.toString))
                  parents.filterNot(parent =>
                      parent.node match
                        case access: Call =>
                            isOfOtherElement(access, path, wanted) && !inOneCall(access, node)
                        case _ => false
                  )
              case None => parents
        case _ => parents

  private def pathOfObject(node: AstNode): Option[PhpDefUse.Path] =
      node match
        case parameter: MethodParameterIn  => Some(PhpDefUse.Path(parameter.name, Nil))
        case parameter: MethodParameterOut => Some(PhpDefUse.Path(parameter.name, Nil))
        case block: Block =>
            block.astChildren.lastOption.collect { case last: Identifier => last }
                .flatMap(PhpDefUse.pathOf)
        case _ => PhpDefUse.pathOf(node)

  private def isOfOtherElement(
    access: Call,
    of: PhpDefUse.Path,
    wanted: List[String]
  ): Boolean =
      PhpDefUse.pathOf(access).exists { path =>
          path.variable == of.variable && path.keys.startsWith(of.keys) &&
          path.keys.drop(of.keys.size).zip(wanted).dropWhile((key, name) =>
              if name == AnyName then !key.exists(_.startsWith("->"))
              else key.exists(k => k.stripPrefix("->").replace('.', DotInKey) == name)
          ).headOption.exists((key, name) =>
              key.exists(k =>
                  !k.startsWith("->") && (!isUnpacked(access) || isNumberBelow(name, k))
              )
          )
      }

  private def isNumberBelow(name: String, position: String): Boolean =
      name.toIntOption.exists(n => position.toIntOption.exists(n < _))

  /** `["x", ...$b]` has every element of `$b`, those with a number from that position on. */
  private def isUnpacked(element: Call): Boolean =
      element.argumentIndex == 1 && element.inCall.flatMap(_.argumentOption(2)).exists {
          case value: Call => ArgumentBinding.IterableUnpackCalls.contains(value.name)
          case _           => false
      }

  private def withoutOtherFields(
    node: AstNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
      (asked.map(_.takeWhile(_ != '.')).filterNot(isElement), nameOf(node)) match
        case (Some(wanted), _) if restSource(node, wanted).isDefined =>
            val source = restSource(node, wanted)
            parents.filterNot(parent => source.contains(parent.node))
        case (Some(wanted), Some(name)) if !ObjectUses.of(node)(wanted) =>
            parents.filterNot { parent =>
                elementOwner(parent.node) match
                  case access: Call if isFieldAccess(access) && baseCode(access).contains(name) =>
                      fieldOf(access).exists(f =>
                          f != wanted && !FieldAccessors.isWholeView(f)
                      ) && !inOneCall(access, node)
                  // `config.mail.host`, of which Ruby has a temporary for `config.mail`
                  case access: Call
                      if isFieldAccess(access) && access.code.startsWith("(<tmp-") &&
                          ArgumentBinding.isRuby(access) =>
                      !inOneCall(access, node) &&
                      fieldsDown(access, node, Some(name)).exists(fields =>
                          fields.zip(asked.get.split('.')).exists(_ != _)
                      )
                  case _ => false
            }
        case _ => parents

  /** The object a rest element is taken from, where `node` is that element and its pattern names
    * `field` beside it, as `others` is in `{ shell, ...others }` for `shell`. The rest holds only
    * the fields that are not named. The pattern is lowered to `shell = source.shell` and
    * `<operator>.spread(source, others)` in one block.
    */
  private def restSource(node: AstNode, field: String): Option[Expression] =
      node match
        case rest: Identifier if rest.argumentIndex == 2 =>
            rest.inCall.headOption.filter(_.methodFullName == ObjectUses.RestElement).flatMap {
                spread =>
                    spread.argumentOption(1).collect { case source: Identifier => source }.filter(
                      source =>
                          spread.astParent.astChildren.isCall.nameExact(Operators.assignment)
                              .flatMap(_.argumentOption(2)).ast.isCall.exists(access =>
                                  isFieldAccess(access) && baseCode(access).contains(source.name) &&
                                      fieldOf(access).contains(field)
                              )
                    )
            }
        case _ => None

  /** Follows the object from `here` toward the sink, over the elements of `rest` before `end`.
    * `inside` are the members it is stored under, `read` the fields found so far, and `stood` the
    * nodes before `here` that stand for the object whose field is read next, each with the members
    * it was stored under there.
    */
  @tailrec
  private def walk(
    here: AstNode,
    rest: SharedPath,
    end: SharedPath,
    name: Option[String],
    inside: List[String],
    read: List[String],
    beyond: List[String],
    stood: List[(AstNode, List[String])]
  ): List[String] =
    def stands = (here, inside) :: stood
    def isOpen(field: String): Boolean =
        stands.exists((node, members) => ObjectUses.isOpen(node, members, field))
    // the first field read off the object decides which writes to it are skipped
    def found(fields: List[String]): List[String] =
        if read.isEmpty && fields.headOption.exists(f => !isElement(f) && isOpen(f)) then Nil
        else read ++ fields
    if read.sizeIs >= MaxFields then read
    else if rest eq end then
      if leadsInto(beyond, inside) then found(beyond.drop(inside.size)) else read
    else if renumbers(here) && !isCallOf(rest.head.node, here) then read
    else
      val after = rest.tail
      val step = rest.head.node match
        case held: Call if RubyDefUse.isTemporary(held) => held.argumentOption(2).getOrElse(held)
        case other                                      => other
      step match
        // `$this->cart` that is called on is no property of the `$this` of the method called
        case next: Expression
            if here.isInstanceOf[MethodParameterOut] && ArgumentBinding.isPhp(next) =>
            walk(
              next,
              after,
              end,
              nameOf(next).orElse(Some(next.code)),
              withoutPosition(next, here, inside),
              read,
              beyond,
              stands
            )
        case next: Call if isFieldAccess(next) && name.contains(textOf(next)) =>
            walk(next, after, end, name, inside, read, beyond, stands)
        case next: Call if isFieldAccess(next) && fieldsDown(next, here, name).isDefined =>
            val fields = fieldsDown(next, here, name).get
            if leadsInto(fields, inside) then
              val added = found(fields.drop(inside.size))
              if added == read && fields.sizeIs > inside.size then read
              else walk(next, after, end, Some(textOf(next)), Nil, added, beyond, Nil)
            else if inside.startsWith(fields) then
              walk(
                next,
                after,
                end,
                Some(textOf(next)),
                inside.drop(fields.size),
                read,
                beyond,
                Nil
              )
            else read
        case next: Call if readsKeys(next, here) =>
            if inside.isEmpty then read :+ KeysOnly else read
        case next @ HandsOut(parts) if parts.contains(here) =>
            val part = if parts.last == here then AnyElement else KeysOnly
            walk(next, after, end, None, part :: inside, read, beyond, Nil)
        case next: Call if isUnknownElementSetTo(next, here) =>
            walk(next, after, end, baseCode(next), AnyElement :: inside, read, beyond, stands)
        case next: Call if readsAnyElement(next, here) =>
            if inside.isEmpty then
              walk(next, after, end, None, Nil, read :+ AnyElement, beyond, Nil)
            else if isElement(inside.head) then
              walk(next, after, end, None, inside.tail, read, beyond, Nil)
            else read
        case next: Call if columnOf(next, here).isDefined =>
            val column = columnOf(next, here).get
            inside match
              case Nil                         => read :+ AnyElement :+ column
              case List(row) if isElement(row) => read :+ column
              case _                           => read
        case next: Call if keepsKeys(next, here) =>
            walk(next, after, end, None, inside, read, beyond, stands)
        // an element with a number gets another one
        case next: Call if numbersAnew(next, here) =>
            val fields = walkOn(next, after, end, inside, read, beyond, stands)
            val isNumber = fields.lift(read.size).exists(f =>
                isElement(f) && f.drop(1).forall(_.isDigit)
            )
            if isNumber || inside.headOption.exists(!isElement(_)) then read else fields
        case next: Expression if isPutInto(next, here) =>
            walk(next, after, end, nameOf(next), AnyElement :: inside, read, beyond, stands)
        case next: Expression if isAssignedFrom(next, here) && nameOf(next).isDefined =>
            walk(next, after, end, nameOf(next), inside, read, beyond, stands)
        case next: Call if sameElement(next, here).isDefined =>
            val fields = sameElement(next, here).get
            if leadsInto(fields, inside) then
              val added = read ++ fields.drop(inside.size)
              walk(next, after, end, Some(next.code), Nil, added, beyond, Nil)
            else if inside.startsWith(fields) then
              walk(next, after, end, Some(next.code), inside.drop(fields.size), read, beyond, Nil)
            else read
        case next: Identifier if name.contains(next.name) =>
            walk(next, after, end, name, inside, read, beyond, stands)
        case next: Identifier if isArrayObjectOf(next, here) =>
            walk(next, after, end, Some(next.name), inside, read, beyond, Nil)
        case next if holds(next, here) =>
            val members = memberOf(here).toList ++ inside
            walk(next, after, end, nameOf(next), members, read, beyond, stands)
        // from the object into the rest element that takes its other fields
        case next: Identifier if next.argumentIndex == 2 && isRestOf(next, here) =>
            walk(next, after, end, Some(next.name), inside, read, beyond, stands)
        // `call_user_func([$o, "get"])` has the object in an array
        case next: MethodParameterIn if isObjectOfCallback(next, here) => read
        case next: MethodParameterIn if calledBackWith(here, next).isDefined =>
            val (call, argument) = calledBackWith(here, next).get
            PhpCallbacks.partOf(call, argument, next) match
              case Some(PhpCallbacks.Part.Whole) =>
                  walk(next, after, end, Some(next.name), inside, read, beyond, stands)
              case Some(PhpCallbacks.Part.AKey) if inside.isEmpty => read :+ KeysOnly
              case Some(PhpCallbacks.Part.AnElement) if inside.isEmpty =>
                  walk(next, after, end, Some(next.name), Nil, read :+ AnyElement, beyond, Nil)
              case Some(PhpCallbacks.Part.AnElement) if isElement(inside.head) =>
                  walk(next, after, end, Some(next.name), inside.tail, read, beyond, Nil)
              case _ => read
        case next: MethodParameterIn if inside.isEmpty && keyUnpackedFor(here, next).isDefined =>
            val key = elementCalled(keyUnpackedFor(here, next).get)
            walk(next, after, end, Some(next.name), Nil, read :+ key, beyond, Nil)
        case next: MethodParameterIn if here.isInstanceOf[Expression] =>
            val argument = here.asInstanceOf[Expression]
            if PhpCollectedArguments.collects(argument, next) then
              PhpCollectedArguments.keyOf(argument, next) match
                case Some(key) =>
                    val members = elementCalled(key) :: inside
                    walk(next, after, end, Some(next.name), members, read, beyond, stands)
                case None => read
            else walk(next, after, end, Some(next.name), inside, read, beyond, stands)
        case next: MethodParameterOut if name.contains(next.name) =>
            walk(next, after, end, name, inside, read, beyond, stands)
        case next: Expression if here.isInstanceOf[MethodParameterOut] =>
            walk(
              next,
              after,
              end,
              nameOf(next).orElse(Some(textOf(next))),
              inside,
              read,
              beyond,
              stands
            )
        // what is written to the copy is not written to the object, nor the other way round
        case next: Call if isCloneOf(next, here) =>
            walk(next, after, end, None, inside, read, beyond, Nil)
        case next: Block if name.isDefined && nameOf(next) == name =>
            walk(next, after, end, name, inside, read, beyond, stands)
        // an object used as text is what its `__toString` makes of it
        case next: Call if inside.isEmpty && PhpTexts.isTextOf(next, here) =>
            // the class is known where the object is made rather than where it is used
            stands.iterator.filter(_._2.isEmpty).flatMap((node, _) => PhpTexts.propertyOfText(node))
                .nextOption().fold(read)(property => found(List(property)))
        // what the function called back returns is an element of the result
        case next: Call
            if here.isInstanceOf[MethodReturn] && next.name == "array_map" &&
                ArgumentBinding.isPhp(next) && PhpCallbacks.of(next).isDefined =>
            walk(next, after, end, None, AnyElement :: inside, read, beyond, Nil)
        // `...$a` has the elements of `$a`
        case next: Call
            if ArgumentBinding.isPhp(next) &&
                ArgumentBinding.IterableUnpackCalls.contains(next.name) =>
            walk(next, after, end, None, inside, read, beyond, Nil)
        case next if standsFor(next, here) =>
            walk(next, after, end, None, inside, read, beyond, stands)
        case _ => read
      end match
    end if
  end walk

  /** Whether the read of `fields` goes through the place `inside`. Any element may be the one with
    * a known key.
    */
  private def leadsInto(fields: List[String], inside: List[String]): Boolean =
      fields.sizeCompare(inside) >= 0 && fields.zip(inside).forall((read, held) =>
          read == held || read == AnyElement && isElement(held) && held != KeysOnly ||
              held == AnyElement && isElement(read) && read != KeysOnly
      )

  private def walkOn(
    here: Call,
    rest: SharedPath,
    end: SharedPath,
    inside: List[String],
    read: List[String],
    beyond: List[String],
    stood: List[(AstNode, List[String])]
  ): List[String] = walk(here, rest, end, None, inside, read, beyond, stood)

  /** `inside` without the key under which the method collected `argument`, which the walk comes to
    * from the output parameter `out`.
    */
  private def withoutPosition(
    argument: Expression,
    out: AstNode,
    inside: List[String]
  ): List[String] =
    val position = Some(out).collect { case o: MethodParameterOut => o }
        .flatMap(_.paramIn.headOption)
        .filter(PhpCollectedArguments.collects(argument, _))
        .flatMap(PhpCollectedArguments.keyOf(argument, _)).map(elementCalled)
    if position.isDefined && inside.headOption == position then inside.tail else inside

  /** `array_filter($a)` has elements of `$a` under the keys they have there. */
  private def keepsKeys(call: Call, array: AstNode): Boolean =
      ArgumentBinding.isPhp(call) && (
        KeepsKeys.contains(call.name) && call.methodFullName == call.name &&
            call.argumentOption(1).contains(array) ||
            (JoinsArrays.contains(call.name) && call.methodFullName == call.name ||
                call.name == Operators.addition || call.name == Operators.plus) &&
            call.argument.exists(_ == array)
      )

  private def numbersAnew(call: Call, array: AstNode): Boolean =
      call.name == "array_merge" && call.methodFullName == call.name &&
          ArgumentBinding.isPhp(call) && call.argument.exists(_ == array)

  /** The elements that lead from `written` to `access`, where the one is read under another name of
    * the array than it was written with: none from `$a["x"]` to `$b["x"]`, and `y` from there to
    * `$b["x"]["y"]`, after `$b = $a`.
    */
  private def sameElement(access: Call, written: AstNode): Option[List[String]] =
      written match
        case from: Call
            if access.name == Operators.indexAccess && from.name == Operators.indexAccess &&
                ArgumentBinding.isPhp(access) =>
            for
              a <- PhpDefUse.pathOf(from)
              b <- PhpDefUse.pathOf(access)
              if a.variable != b.variable && b.keys.startsWith(a.keys)
              keys = b.keys.drop(a.keys.size)
              if (a.keys ++ keys).forall(_.exists(k => k.nonEmpty && !k.startsWith("->")))
            yield keys.flatten.map(elementCalled)
        case _ => None

  /** Whether the object is the one of `new ArrayObject($array)`, which has the elements of the
    * array.
    */
  private def isArrayObjectOf(made: Identifier, array: AstNode): Boolean =
      made.argumentIndex == 0 && ArgumentBinding.isPhp(made) && made.inCall.exists(c =>
          c.name == "__construct" && c.argumentOption(1).contains(array) &&
              ArrayObjects.contains(
                c.methodFullName.stripSuffix("->__construct").split('\\').last
              )
      )

  private def isCloneOf(call: Call, copied: AstNode): Boolean =
      call.name == "clone" && ArgumentBinding.isPhp(call) &&
          call.argumentOption(1).contains(copied)

  /** Whether `array` is given to a function that numbers its elements anew. */
  private def renumbers(array: AstNode): Boolean =
      array match
        case i: Identifier if ArgumentBinding.isPhp(i) =>
            i.inCall.exists(c =>
                Renumbers.contains(c.name) && c.methodFullName == c.name &&
                    (i.argumentIndex == 1 || c.name == "array_multisort")
            )
        case _ => false

  private def isCallOf(node: AstNode, argument: AstNode): Boolean =
      argument match
        case e: Expression => e.inCall.contains(node)
        case _             => false

  private def keyUnpackedFor(argument: AstNode, param: MethodParameterIn): Option[String] =
      argument match
        case e: Expression => PhpCollectedArguments.keyUnpacked(e, param)
        case _             => None

  /** The call that hands `argument` to the function it calls back, the one of `param`. */
  private def calledBackWith(
    argument: AstNode,
    param: MethodParameterIn
  ): Option[(Call, Expression)] =
      argument match
        case e: Expression if param.index > 0 && ArgumentBinding.isPhp(param) =>
            e.inCall.find(PhpCallbacks.of(_, param.method).isDefined).map(_ -> e)
        case _ => None

  /** `array_column($rows, "id")` */
  private def columnOf(call: Call, array: AstNode): Option[String] =
      Option.when(
        call.name == "array_column" && call.methodFullName == call.name &&
            call.argument.size == 2 && ArgumentBinding.isPhp(call) &&
            call.argumentOption(1).contains(array)
      )(call.argumentOption(2).collect { case key: Literal => key }.flatMap(PhpCallbacks.literal))
          .flatten.filter(_.nonEmpty).map(elementCalled)

  /** `array_keys($a)`, and the `$k` of `foreach ($a as $k => $v)`. */
  private def readsKeys(call: Call, array: AstNode): Boolean =
      ArgumentBinding.isPhp(call) && (
        KeyFunctions.contains(call.name) && call.methodFullName == call.name &&
            call.argumentOption(1).contains(array) ||
            call.name == "key" && call.methodFullName == "Iterator.key" &&
            call.argumentOption(0).contains(array)
      )

  /** The `$v` of `foreach ($a as $k => $v)`, and `reset($a)`. */
  private def readsAnyElement(call: Call, array: AstNode): Boolean =
      ArgumentBinding.isPhp(call) && (
        ElementFunctions.contains(call.name) && call.methodFullName == call.name &&
            call.argumentOption(1).contains(array) ||
            call.name == "current" && call.methodFullName == "Iterator.current" &&
            call.argumentOption(0).contains(array)
      )

  /** `$a[$i] = $value` */
  private def isUnknownElementSetTo(element: Call, value: AstNode): Boolean =
      element.name == Operators.indexAccess && isAssignedFrom(element, value) &&
          ArgumentBinding.isPhp(element) && elementKey(element).isEmpty &&
          element.argumentOption(1).exists(_.isInstanceOf[Identifier])

  /** `array` has got `value` as an element by `$array[] = $value` or `array_push($array, $value)`.
    */
  private def isPutInto(array: Expression, value: AstNode): Boolean =
      array.argumentIndex == 1 && nameOf(array).isDefined && ArgumentBinding.isPhp(array) &&
          array.inCall.exists(c =>
              c.name == "array_push" && c.argument.exists(a => a.argumentIndex > 1 && a == value)
          )

  private def isObjectOfCallback(param: MethodParameterIn, argument: AstNode): Boolean =
      param.index == 0 && ArgumentBinding.isPhp(param) && (argument match
        case e: Expression => e.argumentIndex > 0
        case _             => false
      )

  private def isRestOf(rest: Identifier, source: AstNode): Boolean =
      rest.inCall.headOption.exists(c =>
          c.methodFullName == ObjectUses.RestElement && c.argumentOption(1).contains(source)
      )

  private def nameOf(node: AstNode): Option[String] =
      node match
        case identifier: Identifier                => Some(identifier.name)
        case parameter: MethodParameterIn          => Some(parameter.name)
        case parameter: MethodParameterOut         => Some(parameter.name)
        case access: Call if isFieldAccess(access) => Some(textOf(access))
        case block: Block =>
            block.astChildren.lastOption.collect { case last: Identifier => last.name }
        case _ => None

  /** A field access, or in JavaScript an index access with a literal key, `o['p']` being `o.p`.
    */
  private def isFieldAccess(call: Call): Boolean =
      call.name == Operators.fieldAccess ||
          call.name == Operators.indexAccess && (
            ImplicitReceiver.isJs(call.graph) && ObjectUses.memberName(call).isDefined ||
                ArgumentBinding.isPhp(call) && elementKey(call).isDefined
          )

  /** The element that `$o["a"]` or `$o[0]` reads. */
  private def elementKey(access: Call): Option[String] =
      access.argumentOption(2).flatMap(PhpDefUse.literalValue).filter(_.nonEmpty)
          .map(elementCalled)

  private def elementCalled(key: String): String = s"$ElementMark${key.replace('.', DotInKey)}"

  /** Whether a PHP array holds `argument`, one of those it collects in the parameter `param`, under
    * the key that is `asked` for, or may hold it there.
    */
  def mayBeElement(argument: Expression, param: MethodParameterIn, asked: Option[String]): Boolean =
    val first = asked.map(_.takeWhile(_ != '.')).filter(f =>
        isElement(f) && f != KeysOnly && f != AnyElement
    )
    first.forall(f => PhpCollectedArguments.keyOf(argument, param).forall(elementCalled(_) == f))

  // the first argument, which bytecode numbers -1 and every other frontend 1
  private def base(access: Call): Option[Expression] =
      access.argument.headOption.flatMap {
          case held: Call if RubyDefUse.isTemporary(held) => held.argumentOption(2)
          case written                                    => Some(written)
      }

  // PHP writes `$o` for the variable that is called `o`
  private def baseCode(access: Call): Option[String] =
      base(access).map {
          case i: Identifier if i.code == "$" + i.name && ArgumentBinding.isPhp(i) => i.name
          case e                                                                   => textOf(e)
      }

  /** The code of an expression, by which one that is written twice is told to be the same. */
  private def textOf(expression: Expression): String = RubyDefUse.textOf(expression)

  /** `$o->list` for an element of it, `$o->list["a"][]`, in PHP. */
  @tailrec
  private def elementOwner(node: AstNode): AstNode =
      node match
        case element: Call
            if element.name == Operators.indexAccess && ArgumentBinding.isPhp(element) =>
            base(element) match
              case Some(owner) => elementOwner(owner)
              case None        => node
        case _ => node

  private def fieldOf(access: Call): Option[String] =
      if access.name == Operators.indexAccess && ArgumentBinding.isPhp(access) then
        elementKey(access)
      else ObjectUses.memberName(access)

  private def memberOf(node: AstNode): Option[String] =
      node match
        case access: Call if isFieldAccess(access) => fieldOf(access)
        case _                                     => None

  /** The fields that lead from the object `here`, or the one called `name`, down to `access`. None
    * when `access` is no read off that object, or when it is no plain storage, see
    * [[FieldAccessors]].
    */
  private def fieldsDown(
    access: Call,
    here: AstNode,
    name: Option[String]
  ): Option[List[String]] =
      fieldOf(access).filter(f =>
          isElement(f) || !FieldAccessors.isAccessor(access, f)
      ).flatMap { field =>
          base(access) match
            case Some(b) if b == here || baseCode(access) == name || isHeldIn(access, name) =>
                Some(List(field))
            case Some(inner: Call) if isFieldAccess(inner) =>
                fieldsDown(inner, here, name).map(_ :+ field)
            case _ => None
      }

  /** Whether `name` is the temporary that Ruby has for the object of `access`. */
  private def isHeldIn(access: Call, name: Option[String]): Boolean =
      access.argument.headOption.exists {
          case held: Call =>
              RubyDefUse.isTemporary(held) && held.argumentOption(1).map(_.code).exists(
                name.contains
              )
          case _ => false
      }

  private def isAssignedFrom(target: Expression, here: AstNode): Boolean =
      target.argumentIndex == 1 && target.inCall.exists(c =>
          (c.name == Operators.assignment ||
              c.name == Operators.assignmentPlus && ArgumentBinding.isPhp(c)) &&
              c.argumentOption(2).contains(here)
      )

  /** `here` is a member of the object `next` stands for, as `options.title` is of `options`. */
  private def holds(next: AstNode, here: AstNode): Boolean =
      here match
        case access: Call if isFieldAccess(access) =>
            baseCode(access).isDefined && baseCode(access) == nameOf(next)
        case _ => false

  /** `next` stands for the value `here` without a name of its own. */
  private def standsFor(next: AstNode, here: AstNode): Boolean =
      next match
        case returned: Return => returned.astChildren.exists(_ == here)
        // `yield from $a` hands out the keys and the elements of `$a`
        case yielded: ControlStructure => isYield(yielded) && yielded.astChildren.exists(_ == here)
        case _: MethodReturn => here match
              case yielded: ControlStructure => isYield(yielded)
              case _                         => here.isInstanceOf[Return]
        case call: Call =>
            here.isInstanceOf[MethodReturn] ||
            Transparent.contains(call.name) && call.argument.exists(_ == here)
        case _ => false

  private def inOneCall(access: Call, node: AstNode): Boolean =
      node match
        case expression: Expression =>
            val call = access.inCall.headOption
            call.isDefined && call == expression.inCall.headOption
        case _ => false
end FieldAsked
