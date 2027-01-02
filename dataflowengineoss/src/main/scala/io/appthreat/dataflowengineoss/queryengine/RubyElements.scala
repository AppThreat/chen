package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.passes.reachingdef.RubyDefUse
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding

import scala.annotation.tailrec

/** The element that is read next off a Ruby hash, `[cmd` for `options` on the way to
  * `options[:cmd]`. The walk then skips what was stored under other names.
  *
  * The hash is followed over variables, parameters, returns, `**options` and the methods that copy
  * it. Where it goes anywhere else the element is unknown and nothing is skipped. Only names count:
  * the number of an element of a list changes when another one is put before it.
  */
private[queryengine] object RubyElements:

  private val Mark = "["

  // no name is written like these
  private val AllKeys   = s"$Mark\u0002"
  private val AllValues = s"$Mark\u0003"

  /** See [[FieldAsked.of]]. */
  def of(
    node: AstNode,
    rest: SharedPath,
    end: SharedPath,
    context: Option[String]
  ): Option[String] =
      walk(node, rest, end, context.filter(_.startsWith(Mark)), Some(_))

  /** `options[name]` in `options[name] = value` */
  private def isWriteByComputedKey(node: AstNode): Boolean = node match
    case access: Call =>
        access.name == Operators.indexAccess && access.argumentIndex == 1 &&
        access.argumentOption(2).exists(!_.isInstanceOf[Literal]) &&
        access.inCall.exists(c => RubyDefUse.isAssignment(c.name))
    case _ => false

  /** `through` says what an element of the hash at `here` is called in the one the walk began at.
    */
  @tailrec
  private def walk(
    here: AstNode,
    rest: SharedPath,
    end: SharedPath,
    context: Option[String],
    through: String => Option[String]
  ): Option[String] =
      if rest eq end then context.flatMap(through)
      else
        rest.head.node match
          case next if next == here => walk(here, rest.tail, end, context, through)
          case next: Call if isReadOf(next, here) =>
              keyOf(next).flatMap(through)
          case next: Call if isMemberOf(next, here) =>
              RubyStructs.memberRead(next, here).map(Mark + _).flatMap(through)
          // `b, a = h.values_at(:b, :a)`, where the numbers are those of the names
          case next: Call
              if next.name == Operators.indexAccess && next.code.startsWith("<tmp-p") &&
                  isSame(next.argument(1), here) =>
              next.argumentOption(2).flatMap(number => through(Mark + number.code))
          case next: Call if isItemOfLoop(next, here) =>
              partOfPair(rest.tail, end).flatMap(through)
          case next: Call if next.name == "values_at" && isReceiver(here, next) =>
              walk(next, rest.tail, end, context, number => nameAt(next, number).flatMap(through))
          case next: Call if next.name == "transform_values" && isReceiver(here, next) =>
              walk(next, rest.tail, end, context, part => through(part).filter(_ == AllKeys))
          case next: MethodParameterIn if partHandedTo(next, here).isDefined =>
              partHandedTo(next, here).flatMap(through)
          case next: Call
              if next.name == Operators.fieldAccess && PartOfAll.contains(
                RubyDefUse.nameOf(next)
              ) &&
                  next.argumentOption(1).exists(isSame(_, here)) =>
              PartOfAll.get(RubyDefUse.nameOf(next)).flatMap(through)
          case next: MethodParameterIn =>
              if nameOfArgument(here).isEmpty then
                walk(next, rest.tail, end, context, through)
              else if !nameOfArgument(here).contains(ArgumentBinding.MappingUnpackName) then None
              else if ArgumentBinding.isKeywordVariadic(next) then
                walk(next, rest.tail, end, context, through)
              else if ArgumentBinding.isKeywordOnly(next) then through(Mark + next.name)
              else None
          case next: AstNode if isSameHash(here, next) =>
              walk(next, rest.tail, end, context, through)
          case _ => None

  /** `point.x` for a `Struct` */
  private def isMemberOf(access: Call, point: AstNode): Boolean =
      access.argumentOption(if access.name == Operators.fieldAccess then 1 else 0)
          .exists(isSame(_, point)) && RubyStructs.memberRead(access, point).isDefined

  /** `options[_idx_]`, which the frontend writes for `for key, value in options`. */
  private def isItemOfLoop(access: Call, hash: AstNode): Boolean =
      access.name == Operators.indexAccess &&
          access.argumentOption(2).exists(_.code == LoopIndex) &&
          access.argumentOption(1).exists(isSame(_, hash))

  /** The part that `<tmp-p0>[0]` or `<tmp-p0>[1]` is, which the pair of a loop is taken apart to.
    */
  @tailrec
  private def partOfPair(rest: SharedPath, end: SharedPath): Option[String] =
      if rest eq end then None
      else
        rest.head.node match
          case i: Identifier if i.name.startsWith("<tmp-p") => partOfPair(rest.tail, end)
          case c: Call if c.name == Operators.indexAccess && c.code.startsWith("<tmp-p") =>
              c.argumentOption(2).map(_.code).collect {
                  case "0" => AllKeys
                  case "1" => AllValues
              }
          case c: Call if c.argumentOption(2).exists(_.code == LoopIndex) =>
              partOfPair(rest.tail, end)
          case _ => None

  /** Which part of all pairs the block of `options.each { |key, value| ... }` has as `param`. */
  private def partHandedTo(param: MethodParameterIn, hash: AstNode): Option[String] =
      hash match
        case receiver: Expression if receiver.argumentIndex == 0 =>
            receiver.inCall.filter(call =>
                call.argument.collectAll[MethodRef].exists(_._refOut.contains(param.method))
            ).flatMap(call =>
                PartOfAll.get(call.name).orElse(
                  if !HandsPairs(call.name) || param.method.parameter.count(_.index > 0) != 2 then
                    None
                  else Some(if param.index == 1 then AllKeys else AllValues)
                )
            ).headOption
        case _ => None

  /** Whether `next` is the hash at `here`, or a copy of it with the same names. */
  private def isSameHash(here: AstNode, next: AstNode): Boolean = next match
    case target: Identifier =>
        !changesNames(target) && (isSame(target, here) || isAssigned(target, here) ||
            isUpdatedWith(target, here))
    case block: Block     => block.astChildren.lastOption.exists(isSame(_, here))
    case returned: Return => returned.astChildren.exists(isSame(_, here))
    case _: MethodReturn  => here.isInstanceOf[Return]
    case call: Call if call.name == Operators.assignment => isSame(call, here)
    case call: Call if here.isInstanceOf[MethodReturn] =>
        call._callOut.contains(here.astParent)
    case call: Call if call.name == Operators.fieldAccess =>
        isSame(call, here) || isAssigned(call, here) ||
        Copies(RubyDefUse.nameOf(call)) && call.argumentOption(1).exists(isSame(_, here))
    case call: Call if call.name == Operators.indexAccess =>
        isSame(call, here) || isAssigned(call, here)
    case call: Call if call.name == Operators.logicalOr || call.name == "<operator>.splat" =>
        call.argument.exists(isSame(_, here))
    case call: Call =>
        KeepsPairs(call.name) && isReceiver(here, call) ||
        (Copies(call.name) || Merges(call.name) || Selects(call.name)) &&
        call.argument.exists(a => a.argumentName.isEmpty && isSame(a, here)) && !call.argument
            .exists(_.isInstanceOf[MethodRef])
    case _ => false

  private def isArgument(here: AstNode, call: Call): Boolean =
      call.argument.exists(a => a == here)

  private def isReceiver(here: AstNode, call: Call): Boolean =
      call.argumentOption(0).exists(isSame(_, here))

  /** The same, where another method writes `@rows` and this one reads `rows` by its reader. */
  private def isNamedLike(written: AstNode, hash: AstNode): Boolean =
      isSame(written, hash) || ((written, hash) match
        case (a: Expression, b: Expression) => attributeIn(a).exists(attributeIn(b).contains)
        case _                              => false
      )

  private def attributeIn(e: Expression): Option[String] =
      Attribute.findFirstMatchIn(e.code).map(_.group(1))

  private def isSame(a: AstNode, b: AstNode): Boolean =
      a == b || nameOf(a).exists(nameOf(b).contains)

  private def nameOf(node: AstNode): Option[String] = node match
    case i: Identifier         => Some(i.name)
    case p: MethodParameterIn  => Some(p.name)
    case p: MethodParameterOut => Some(p.name)
    case c: Call if c.name == Operators.fieldAccess || c.name == Operators.indexAccess =>
        Some(RubyDefUse.textOf(c))
    case b: Block => b.astChildren.lastOption.collect { case last: Identifier => last.name }
    // `(<tmp-0> = Point.new(a, b)).x`
    case c: Call if c.name == Operators.assignment && c.code.startsWith("<tmp-") =>
        c.argumentOption(1).map(_.code)
    case _ => None

  private def isAssigned(target: Expression, value: AstNode): Boolean =
      target.argumentIndex == 1 && target.inCall.exists(c =>
          c.name == Operators.assignment && c.argumentOption(2).exists(isSame(_, value))
      )

  /** `{ **options }`, which the frontend writes as `<tmp-0>.update(options)`. */
  private def isUpdatedWith(target: Identifier, value: AstNode): Boolean =
      target.argumentIndex == 0 && target.inCall.exists(c =>
          Merges(c.name) && c.argument.exists(a => a.argumentName.isEmpty && isSame(a, value))
      )

  /** `options.transform_keys!(a: :b)` */
  private def changesNames(target: Identifier): Boolean =
      target.argumentIndex == 0 && target.inCall.exists(c => RenamesInPlace(c.name))

  private def nameOfArgument(node: AstNode): Option[String] = node match
    case e: Expression => e.argumentName
    case _             => None

  /** `options[:cmd]`, `options.fetch(:cmd)`. A class of the program can define `[]` itself. */
  private def isReadOf(access: Call, hash: AstNode): Boolean =
      keyOf(access).isDefined && !RubyDefUse.isResolved(access) &&
          access.argumentOption(if access.name == Operators.indexAccess then 1 else 0)
              .exists(isSame(_, hash))

  private def keyOf(access: Call): Option[String] =
      if access.name == Operators.indexAccess && !access.argument.exists(_.argumentIndex > 2) then
        access.argumentOption(2).flatMap(nameIn)
      else if Reads(access.name) then access.argumentOption(1).flatMap(nameIn)
      else None

  private val Name = """^(?::(\w+[?!]?)|:?"([^"#\\]*)"|:?'([^'\\]*)')$""".r

  // the elements asked for are joined with a dot
  private def elementOf(name: String): String =
      Mark + name.stripPrefix(":").replaceAll("^[\"']|[\"']$", "").replace('.', '\u0001')

  /** The name in `:cmd` and `"cmd"`, which are the same in the options of a Rails application. */
  private def nameIn(key: Expression): Option[String] = key match
    case literal: Literal =>
        literal.code match
          case Name(symbol, double, single) =>
              Option(symbol).orElse(Option(double)).orElse(Option(single)).map(elementOf)
          case _ => None
    case _ => None

  private def nameAt(valuesAt: Call, number: String): Option[String] =
      number.stripPrefix(Mark).toIntOption.flatMap(i => valuesAt.argumentOption(i + 1)).flatMap(
        nameIn
      )

  /** Leaves out of `parents` what was stored in the hash `node` under another name than `asked`. */
  def narrow(
    node: AstNode,
    parents: Vector[PathElement],
    asked: String
  ): Vector[PathElement] =
      if asked == AllValues then parents.filterNot(parent => isWrittenKey(parent.node))
      else
        parents.filterNot { parent =>
            parent.node match
              case e: Expression if isOtherOfList(e, node, asked) => true
              case access: Call if access.name == Operators.indexAccess =>
                  isOfOther(access, node, asked) || isOtherNamed(access, node, asked)
              case e: Expression => isOtherNamed(e, node, asked)
              case _             => false
        }.map(parent => if asked == AllKeys then keyOfWrite(parent, node) else parent)

  /** `text` in `return ["ls", text]`, when the caller has `name, other = result` and the first is
    * asked for. In a list that a variable has, an element may have been put before the others.
    */
  private def isOtherOfList(element: Expression, list: AstNode, asked: String): Boolean =
    val elements = list match
      case made: Call
          if made.name == Operators.arrayInitializer && made._astIn.exists(
            _.isInstanceOf[Return]
          ) =>
          made.argument.l.sortBy(_.argumentIndex)
      // `return "ls", text`
      case returned: Return =>
          Option(returned.astChildren.collectAll[Expression].l).filter(_.sizeIs > 1).getOrElse(Nil)
      case _ => Nil
    elements.contains(element) && !elements.exists(_.code.startsWith("*")) &&
    asked.stripPrefix(Mark).toIntOption.exists(number =>
        elements.indexOf(element) != (if number < 0 then elements.size + number else number)
    )

  /** Where the keys of `hash` are asked for, `key` stands for the write `hash[key] = value`. */
  private def keyOfWrite(parent: PathElement, hash: AstNode): PathElement =
      parent.node match
        case access: Call
            if isWriteByComputedKey(access) && access.argumentOption(1).exists(isNamedLike(
              _,
              hash
            )) =>
            access.argumentOption(2).fold(parent)(key => parent.copy(node = key))
        case _ => parent

  /** `key` in `options[key] = value` */
  private def isWrittenKey(node: AstNode): Boolean = node match
    case key: Expression if key.argumentIndex == 2 =>
        key.inCall.exists(access =>
            access.name == Operators.indexAccess && access.argumentIndex == 1 &&
                access.inCall.exists(c => RubyDefUse.isAssignment(c.name))
        )
    case _ => false

  /** Whether the argument `b: 1` of a method with one hash for all of them can be `asked`. */
  def canHold(argument: Expression, asked: String): Boolean =
      argument match
        case _ if asked == AllValues => true
        // `"b" => 1`
        case pair: Call if pair.name == "<operator>.association" =>
            pair.argumentOption(1).flatMap(nameIn).forall(_ == asked)
        case _ =>
            argument.argumentName.forall(name =>
                name == ArgumentBinding.MappingUnpackName || elementOf(name) == asked
            )

  private def isOfOther(access: Call, hash: AstNode, asked: String): Boolean =
      (keyOf(access).exists(_ != asked) ||
          asked == AllKeys && access.argumentOption(2).exists(_.isInstanceOf[Literal])) &&
          !RubyDefUse.isResolved(access) &&
          access.argumentOption(1).exists(isSame(_, hash)) && (hash match
            // `h.store(:b, h[:a])`
            case e: Expression => !access.inCall.exists(e.inCall.contains)
            case _             => true
          )

  /** `a` and `b: 1` in `options.merge(b: 1)[:a]`, and what `slice` and `except` leave out. */
  private def isOtherNamed(argument: Expression, result: AstNode, asked: String): Boolean =
      result match
        case call: Call if Merges(call.name) && isArgument(argument, call) =>
            !canHold(argument, asked)
        // `options.merge!(b: 1)`
        case receiver: Identifier if receiver.argumentIndex == 0 =>
            receiver.inCall.exists(c =>
                isArgument(argument, c) && (Merges(c.name) && !canHold(argument, asked) ||
                    RubyStructs.isOther(argument, c, asked.stripPrefix(Mark)))
            )
        case call: Call
            if asked != AllKeys && Selects(call.name) && call.argumentOption(0).contains(
              argument
            ) =>
            val names = call.argument.filter(_.argumentIndex > 0).map(nameIn).l
            names.forall(_.isDefined) && names.nonEmpty &&
            names.flatten.contains(asked) == (call.name != "slice")
        case _ => false

  // `@rows`, `self.rows`, `cart.rows`, `$rows` and `ROWS`
  private val Attribute = """(?:^(?=[@$A-Z])|\.|::)[@$]*(\w+)$""".r

  private val LoopIndex = "_idx_"

  private val PartOfAll = Map(
    "keys"       -> AllKeys,
    "each_key"   -> AllKeys,
    "values"     -> AllValues,
    "each_value" -> AllValues
  )

  private val HandsPairs = Set(
    "each",
    "each_pair",
    "map",
    "collect",
    "flat_map",
    "filter_map",
    "select",
    "filter",
    "reject",
    "find",
    "detect",
    "any?",
    "all?",
    "sort_by",
    "group_by",
    "partition",
    "to_h"
  )
  private val Reads = Set("fetch", "dig", "delete")
  private val Copies = Set(
    "dup",
    "clone",
    "deep_dup",
    "to_h",
    "to_hash",
    "freeze",
    "compact",
    "compact_blank",
    "symbolize_keys",
    "deep_symbolize_keys",
    "stringify_keys",
    "with_indifferent_access"
  )
  private val Merges =
      Set("merge", "reverse_merge", "deep_merge", "update", "merge!", "with_defaults")
  private val Selects = Set("slice", "except")
  private val KeepsPairs =
      Set("select", "filter", "reject", "sort_by", "sort", "to_a", "delete_if", "keep_if")
  private val RenamesInPlace =
      Set("transform_keys!", "deep_transform_keys!", "replace", "store", "<<")
end RubyElements
