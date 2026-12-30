package io.appthreat.php2atom.passes

import io.appthreat.php2atom.parser.Domain.PhpOperators
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.util.Locale
import scala.collection.mutable

/** The expressions that hold the whole `$_SERVER` array, or a copy of it.
  *
  * Only some keys of `$_SERVER` are request input, so the array is no source by itself, and the
  * keys read from a copy have to be looked at like those read from the original. A copy is made by
  * an assignment to a variable or property, an argument, a `return`, a closure's `use`, and the
  * functions that hand an array on ([[ServerArrayCopies.HandingOn]]).
  *
  * A variable or property counts only while everything assigned to it is such a copy. The pass that
  * uses this runs before the call graph exists: a call is matched to the project's functions by
  * full name, and a method call to a method by name when the project declares one of that name.
  */
private[passes] class ServerArrayCopies(atom: Cpg, isOriginal: Expression => Boolean):

  import ServerArrayCopies.*

  private sealed trait Holder
  private case class Variable(method: Long, name: String) extends Holder
  private case class Property(cls: String, name: String)  extends Holder
  private case class Result(method: Long)                 extends Holder

  private val holders = mutable.LinkedHashSet.empty[Holder]

  private val originals: List[Expression] =
      (atom.identifier.filter(isOriginal) ++ atom.call.nameExact(Operators.indexAccess).filter(
        isOriginal
      )).l

  private lazy val functions: Map[String, List[Method]] =
      atom.method.isExternal(false).filterNot(_.name.startsWith("<")).l.groupBy(m =>
          lower(m.fullName)
      )

  private lazy val methodsByName: Map[String, List[Method]] =
      functions.valuesIterator.flatten.filter(m => m.fullName.contains("->")).toList.groupBy(m =>
          lower(m.name)
      )

  private lazy val identifiersOf: Map[(Long, String), List[Identifier]] =
      atom.identifier.l.groupBy(i => (methodId(i), i.name))

  private lazy val callsOf: Map[String, List[Call]] =
      atom.call.filterNot(_.name.startsWith("<")).l.groupBy(c => lower(c.name))

  private lazy val propertyAccesses: Map[String, List[Call]] =
      atom.call.nameExact(Operators.fieldAccess).l.groupBy(c => memberOf(c).getOrElse(""))

  private lazy val closures: Map[Long, List[Method]] =
    val methods = atom.method.l.groupBy(_.fullName)
    atom.methodRef.l.flatMap(r =>
        methods.getOrElse(r.methodFullName, Nil).map(methodId(r) -> _)
    ).groupMap(_._1)(_._2)

  /** The occurrences of the array and of its copies, each where it is read. */
  lazy val reads: List[Expression] =
    val seen = mutable.LinkedHashSet.empty[Expression]
    val work = mutable.Queue.from(originals)
    while work.nonEmpty do
      val e = work.dequeue()
      if seen.add(e) then
        flowsTo(e).foreach {
            case Left(expression) => work += expression
            case Right(holder)    => if holders.add(holder) then work ++= readsOf(holder)
        }
    seen.toList

  /** Where the whole value of `e` goes: into an expression around it, or a holder. */
  private def flowsTo(e: Expression): List[Either[Expression, Holder]] =
      Option(e.astParent).toList.flatMap {
          case c: Call   => throughCall(e, c)
          case r: Return => List(Right(Result(methodId(r))))
          case b: Block  => Nil
          case _         => Nil
      }

  private def throughCall(e: Expression, call: Call): List[Either[Expression, Holder]] =
      call.name match
        case Operators.assignment if e.argumentIndex == 2 =>
            call.argumentOption(1).flatMap(holderOf).filter(onlyCopies).map(Right(_)).toList
        case Operators.conditional if e.argumentIndex > 1 => List(Left(call))
        case name if PassesOn.contains(name)              => List(Left(call))
        case name if name.startsWith("<operator")         => Nil
        case name if HandingOn.contains(lower(name))      => List(Left(call))
        case _ if e.argumentIndex > 0 =>
            calleesOf(call).flatMap(m =>
                m.parameter.filter(p => p.index == e.argumentIndex && !p.isVariadic).map(p =>
                    Right(Variable(m.id(), p.name))
                )
            )
        case _ => Nil

  private def holderOf(target: Expression): Option[Holder] =
      target match
        case i: Identifier if !i.code.startsWith("$$") => Some(Variable(methodId(i), i.name))
        case c: Call if c.name == Operators.fieldAccess =>
            for
              name <- memberOf(c)
              cls  <- classOf(c)
            yield Property(cls, name)
        case _ => None

  private def memberOf(access: Call): Option[String] =
      access.argumentOption(2).collect { case f: FieldIdentifier => f.canonicalName }

  /** The class of `$this->p` and `self::$p`; other objects' classes are not known here. */
  private def classOf(access: Call): Option[String] =
      access.argumentOption(1).collect {
          case i: Identifier if OwnClass.contains(i.name) =>
              Option(access.method).flatMap(
                _.typeDecl.map(_.fullName)
              )
      }.flatten

  /** Whether every other value assigned to the holder is a copy itself. A property may start as a
    * constant.
    */
  private def onlyCopies(holder: Holder): Boolean =
    val occurrences: List[Expression] = holder match
      case Variable(method, name) => identifiersOf.getOrElse((method, name), Nil)
      case Property(_, name) =>
          propertyAccesses.getOrElse(name, Nil).filter(holderOf(_).contains(holder))
      case Result(_) => Nil
    occurrences.forall { o =>
        o.argumentIndex != 1 || o.inCall.forall(c =>
            !c.name.startsWith(Operators.assignment) || c.argumentOption(2).exists(v =>
                mayBeCopy(v, 0) || holder.isInstanceOf[Property] && isEmptyValue(v)
            )
        )
    }

  private def mayBeCopy(value: Expression, depth: Int): Boolean =
      value match
        case _ if isOriginal(value) => true
        case i: Identifier          => holderOf(i).exists(holders.contains)
        case c: Call if depth < MaxDepth =>
            PassesOn.contains(c.name) || HandingOn.contains(lower(c.name)) || c.name == Operators
                .conditional || c.name == Operators.fieldAccess || calleesOf(c).nonEmpty
        case _ => false

  private def isEmptyValue(value: Expression): Boolean =
      value match
        case _: Literal => true
        case b: Block   => b.astChildren.isCall.isEmpty // `[]`
        case _          => false

  private def calleesOf(call: Call): List[Method] =
      functions.get(lower(call.methodFullName)).orElse(
        call.dynamicTypeHintFullName.headOption.flatMap(n => functions.get(lower(n)))
      ).getOrElse {
          if call.argumentOption(0).isEmpty then Nil
          else methodsByName.get(lower(call.name)).filter(_.size == 1).getOrElse(Nil)
      }

  private def readsOf(holder: Holder): List[Expression] =
      holder match
        case Variable(method, name) =>
            val own = identifiersOf.getOrElse((method, name), Nil).filterNot(isTarget)
            // a parameter that the function itself assigns something else is no copy any more
            if !onlyCopies(holder) then Nil
            else
              closures.getOrElse(method, Nil).filter(captures(_, name)).foreach { closure =>
                  pending += Variable(closure.id(), name)
              }
              own ++ drainPending()
        case Property(_, name) =>
            propertyAccesses.getOrElse(name, Nil).filter(a =>
                holderOf(a).contains(holder) && !isTarget(a)
            )
        case Result(method) =>
            atom.graph.nodes(method).collect { case m: Method => m }.flatMap(m =>
                callsOf.getOrElse(lower(m.name), Nil).filter(calleesOf(_).contains(m))
            ).toList

  private val pending = mutable.Queue.empty[Holder]

  private def drainPending(): List[Expression] =
    val found = mutable.ListBuffer.empty[Expression]
    while pending.nonEmpty do
      val holder = pending.dequeue()
      if holders.add(holder) then found ++= readsOf(holder)
    found.toList

  private def captures(closure: Method, name: String): Boolean =
      closure.ast.isLocal.exists(l => l.name == name && l.closureBindingId.isDefined)

  private def isTarget(e: Expression): Boolean =
      e.argumentIndex == 1 && e.inCall.exists(_.name == Operators.assignment)

  /** An expression in the body of a class, such as an attribute's argument, is in no method. */
  private def methodId(node: CfgNode): Long = Option(node.method).fold(-1L)(_.id())

  private def lower(name: String): String = name.stripPrefix("\\").toLowerCase(Locale.ROOT)
end ServerArrayCopies

private[passes] object ServerArrayCopies:

  /** Operators whose result is one of their operands. */
  private val PassesOn = Set(
    PhpOperators.coalesceOp,
    PhpOperators.elvisOp,
    PhpOperators.errorSuppress,
    Operators.cast,
    Operators.plus,
    Operators.addressOf
  )

  /** Functions that return the array they are given, or one with the same keys. */
  private val HandingOn = Set(
    "wp_unslash",
    "stripslashes_deep",
    "array_merge",
    "array_replace",
    "array_filter",
    "array_change_key_case",
    "array_map",
    "map_deep",
    "array_diff_key",
    "array_intersect_key"
  )

  /** Functions whose result holds the values of the array without their keys. */
  val MixingValues: Set[String] = Set(
    "implode",
    "join",
    "http_build_query",
    "json_encode",
    "wp_json_encode",
    "serialize",
    "print_r",
    "var_export",
    "array_values",
    "array_pop",
    "array_shift",
    "end",
    "reset",
    "current"
  )

  private val OwnClass = Set("this", "self", "static")
  private val MaxDepth = 4
end ServerArrayCopies
