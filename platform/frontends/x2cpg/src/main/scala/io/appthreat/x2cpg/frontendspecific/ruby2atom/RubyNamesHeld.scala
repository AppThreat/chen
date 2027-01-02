package io.appthreat.x2cpg.frontendspecific.ruby2atom

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{Limits, RubyBlocks}

/** The names of methods that an expression can have as its value, where the program writes them
  * down: `:start` in `name = :start`, in `STEPS = {first: :start}` for `STEPS[key]`, and in
  * `%i[start stop].each { |name| ... }`.
  */
private[ruby2atom] class RubyNamesHeld(cpg: Cpg):

  import RubyNamesHeld.*

  def in(e: Expression): Set[String] =
    val found = namesIn(e, 0)
    if found.sizeIs <= Limits.RubyFunctions then found else Set.empty

  private def namesIn(e: Expression, depth: Int): Set[String] =
      if depth > MaxDepth then Set.empty
      else
        e match
          case l: Literal => nameOf(l).toSet
          case b: Block => b.astChildren.collectAll[Expression].lastOption
                  .fold(Set.empty)(namesIn(_, depth + 1))
          case i: Identifier => valuesOf(i).flatMap(namesIn(_, depth + 1)) ++
                  handedTo(i).flatMap { (items, isKey) =>
                      if isKey then keysOf(items, depth + 1) else itemsIn(items, None, depth + 1)
                  }
          case c: Call if c.name == Operators.conditional =>
              c.argument.filter(_.argumentIndex > 1).flatMap(namesIn(_, depth + 1)).toSet
          // `"#{name}"`
          case c: Call if Formats.contains(c.name) && c.argument.size == 1 =>
              c.argument.flatMap(namesIn(_, depth + 1)).toSet
          case c: Call if c.name == Operators.indexAccess =>
              c.argumentOption(1).fold(Set.empty)(itemsIn(_, keyOf(c), depth + 1))
          case c: Call if TakesItem.contains(c.name) =>
              c.argumentOption(0).fold(Set.empty)(itemsIn(_, keyOf(c), depth + 1))
          case c: Call if c.name == Operators.fieldAccess && TakesItem.contains(fieldOf(c)) =>
              c.argumentOption(1).fold(Set.empty)(itemsIn(_, None, depth + 1))
          case c: Call if c.name == Operators.fieldAccess =>
              assignedTo(fieldOf(c)).flatMap(namesIn(_, depth + 1))
          case t: TypeRef => assignedTo(lastPart(t.code)).flatMap(namesIn(_, depth + 1))
          case _          => Set.empty

  /** The names in a list, and those in a hash under `key` or under any key. */
  private def itemsIn(list: Expression, key: Option[String], depth: Int): Set[String] =
      if depth > MaxDepth then Set.empty
      else
        list match
          case c: Call if c.name == Operators.arrayInitializer =>
              c.argument.flatMap(namesIn(_, depth + 1)).toSet
          case b: Block =>
              b.astChildren.collectAll[Call].filter(_.name == Operators.assignment).filter(a =>
                  a.argumentOption(1).collect { case element: Call => keyOf(element) }.exists(k =>
                      k.isDefined && (key.isEmpty || k == key)
                  )
              ).flatMap(_.argumentOption(2)).flatMap(namesIn(_, depth + 1)).toSet
          case c: Call if c.name == Operators.assignment =>
              c.argumentOption(2).fold(Set.empty)(itemsIn(_, key, depth + 1))
          case i: Identifier => valuesOf(i).flatMap(itemsIn(_, key, depth + 1))
          // `{...}.freeze`
          case c: Call if c.name == Operators.fieldAccess && Keeps.contains(fieldOf(c)) =>
              c.argumentOption(1).fold(Set.empty)(itemsIn(_, key, depth + 1))
          case c: Call if c.name == Operators.fieldAccess =>
              assignedTo(fieldOf(c)).flatMap(itemsIn(_, key, depth + 1))
          case t: TypeRef => assignedTo(lastPart(t.code)).flatMap(itemsIn(_, key, depth + 1))
          case _          => Set.empty

  /** What a local variable is assigned in its method. */
  private def valuesOf(i: Identifier): Set[Expression] =
      i.method.ast.collectAll[Call].filter(a =>
          a.name == Operators.assignment && a.argumentOption(1).exists {
              case target: Identifier => target.name == i.name
              case _                  => false
          }
      ).flatMap(_.argumentOption(2)).toSet

  /** `:start` in `{start: 1}`, also where the hash is a constant */
  private def keysOf(hash: Expression, depth: Int): Set[String] =
      if depth > MaxDepth then Set.empty
      else
        hash match
          case b: Block =>
              b.astChildren.collectAll[Call].flatMap(_.argumentOption(1)).collect {
                  case element: Call if element.name == Operators.indexAccess => element
              }.flatMap(_.argumentOption(2)).flatMap(namesIn(_, depth + 1)).toSet
          case c: Call if c.name == Operators.assignment =>
              c.argumentOption(2).fold(Set.empty)(keysOf(_, depth + 1))
          case i: Identifier => valuesOf(i).flatMap(keysOf(_, depth + 1))
          case c: Call if c.name == Operators.fieldAccess && Keeps.contains(fieldOf(c)) =>
              c.argumentOption(1).fold(Set.empty)(keysOf(_, depth + 1))
          case c: Call if c.name == Operators.fieldAccess =>
              assignedTo(fieldOf(c)).flatMap(keysOf(_, depth + 1))
          case _ => Set.empty

  /** The list or hash that a block is called for, when `i` is its parameter, and whether `i` is the
    * key: `|name, step|`.
    */
  private def handedTo(i: Identifier): Set[(Expression, Boolean)] =
      (for
        param <- i.method.parameter.filter(_.name == i.name)
        ref   <- blocks.getOrElse(i.method.fullName, Nil)
        call  <- ref.inCall
        item  <- RubyBlocks.handedTo(call, param)
      yield (
        item,
        param.index == 1 && !WithIndex.contains(call.name) &&
            i.method.parameter.exists(_.index == 2)
      )).toSet

  // the references are not linked to their methods yet
  private lazy val blocks: Map[String, List[MethodRef]] =
      cpg.methodRef.l.groupBy(_.methodFullName)

  private def assignedTo(name: String): Set[Expression] = constants.getOrElse(name, Set.empty)

  private lazy val constants: Map[String, Set[Expression]] =
      cpg.call.nameExact(Operators.assignment).flatMap { a =>
          for
            target <- a.argumentOption(1)
            name = target match
              case c: Call if c.name == Operators.fieldAccess => fieldOf(c)
              case i: Identifier                              => i.name
              case _                                          => ""
            if name.headOption.exists(_.isUpper)
            value <- a.argumentOption(2)
          yield name -> value
      }.toList.groupMap(_._1)(_._2).view.mapValues(_.toSet).toMap
end RubyNamesHeld

private object RubyNamesHeld:

  private val MaxDepth = 8

  private val Formats = Set(Operators.formatString, "<operator>.formattedValue")

  private val TakesItem = Set("fetch", "dig", "first", "last", "sample")
  private val WithIndex = Set("each_with_index", "each_with_object")
  private val Keeps     = Set("freeze", "dup", "with_indifferent_access")

  private val MethodName = """:?["']?([a-z_]\w*[?!]?)["']?""".r

  // an item of `%w[start stop]` is written without quotes
  private def nameOf(l: Literal): Option[String] = l.code match
    case MethodName(name) if !Keywords.contains(l.code) => Some(name)
    case _                                              => None

  private val Keywords = Set("nil", "true", "false")

  private def fieldOf(access: Call): String =
      access.argumentOption(2).collect { case f: FieldIdentifier => f.code }.getOrElse("")

  /** `:run` in `steps[:run]` and `steps.fetch(:run)`, `"run"` being another key */
  private def keyOf(call: Call): Option[String] =
      call.argumentOption(if call.name == Operators.indexAccess then 2 else 1)
          .collect { case l: Literal => l.code }

  private def lastPart(constant: String): String = constant.split("::").last
end RubyNamesHeld
