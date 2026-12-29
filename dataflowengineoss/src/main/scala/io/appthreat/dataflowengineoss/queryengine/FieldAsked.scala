package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.annotation.tailrec

/** The field that is read next off the object a walk stands at, `text` for `options` on the way to
  * `options.text`. The walk then skips writes to the other fields of that object.
  *
  * The object is followed over second names, literals, returns, parameters and the members it is
  * stored in. Where it goes anywhere else, or where [[ObjectUses]] finds a write to the field that
  * the walk would not meet, the field is unknown and no write is skipped.
  */
object FieldAsked:

  private val MaxFields   = 3
  private val Transparent = Set(Operators.cast, Operators.notNullAssert, "<operator>.await")

  /** The fields read off the object at `path.head`, in order and joined with a dot. `context` is
    * the answer for the last node of `path`, the sink of the task that is being solved.
    */
  def of(path: Vector[PathElement], context: Option[String]): Option[String] =
      if path.sizeIs == 1 then context
      else
        val beyond = context.map(_.split('.').toList).getOrElse(Nil)
        val fields = walk(path, 0, nameOf(path.head.node), Nil, Nil, beyond, Nil).take(MaxFields)
        Option.when(fields.nonEmpty)(fields.mkString("."))

  /** Leaves out of `parents` the accesses to another field of the object `node` than `asked`. */
  def narrow(
    node: AstNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
      (asked.map(_.takeWhile(_ != '.')), nameOf(node)) match
        case (Some(wanted), _) if restSource(node, wanted).isDefined =>
            val source = restSource(node, wanted)
            parents.filterNot(parent => source.contains(parent.node))
        case (Some(wanted), Some(name)) if !ObjectUses.of(node)(wanted) =>
            parents.filterNot { parent =>
                parent.node match
                  case access: Call if isFieldAccess(access) && baseCode(access).contains(name) =>
                      fieldOf(access).exists(_ != wanted) && !inOneCall(access, node)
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

  /** Follows the object from `path(at)` toward the sink. `inside` are the members it is stored
    * under, `read` the fields found so far, and `stood` the nodes before `path(at)` that stand for
    * the object whose field is read next, each with the members it was stored under there.
    */
  @tailrec
  private def walk(
    path: Vector[PathElement],
    at: Int,
    name: Option[String],
    inside: List[String],
    read: List[String],
    beyond: List[String],
    stood: List[(AstNode, List[String])]
  ): List[String] =
    def stands = (path(at).node, inside) :: stood
    def isOpen(field: String): Boolean =
        stands.exists((node, members) => ObjectUses.isOpen(node, members, field))
    // the first field read off the object decides which writes to it are skipped
    def found(fields: List[String]): List[String] =
        if read.isEmpty && fields.headOption.exists(isOpen) then Nil else read ++ fields
    if read.sizeIs >= MaxFields then read
    else if at == path.size - 1 then
      if beyond.startsWith(inside) then found(beyond.drop(inside.size)) else read
    else
      val here = path(at).node
      path(at + 1).node match
        case next: Call if isFieldAccess(next) && name.contains(next.code) =>
            walk(path, at + 1, name, inside, read, beyond, stands)
        case next: Call if isFieldAccess(next) && fieldsDown(next, here, name).isDefined =>
            val fields = fieldsDown(next, here, name).get
            if fields.startsWith(inside) then
              val added = found(fields.drop(inside.size))
              if added == read && fields.sizeIs > inside.size then read
              else walk(path, at + 1, Some(next.code), Nil, added, beyond, Nil)
            else if inside.startsWith(fields) then
              walk(path, at + 1, Some(next.code), inside.drop(fields.size), read, beyond, Nil)
            else read
        case next: Expression if isAssignedFrom(next, here) && nameOf(next).isDefined =>
            walk(path, at + 1, nameOf(next), inside, read, beyond, stands)
        case next: Identifier if name.contains(next.name) =>
            walk(path, at + 1, name, inside, read, beyond, stands)
        case next if holds(next, here) =>
            val members = memberOf(here).toList ++ inside
            walk(path, at + 1, nameOf(next), members, read, beyond, stands)
        // from the object into the rest element that takes its other fields
        case next: Identifier if next.argumentIndex == 2 && isRestOf(next, here) =>
            walk(path, at + 1, Some(next.name), inside, read, beyond, stands)
        case next: MethodParameterIn if here.isInstanceOf[Expression] =>
            walk(path, at + 1, Some(next.name), inside, read, beyond, stands)
        case next: MethodParameterOut if name.contains(next.name) =>
            walk(path, at + 1, name, inside, read, beyond, stands)
        case next: Expression if here.isInstanceOf[MethodParameterOut] =>
            walk(path, at + 1, nameOf(next).orElse(Some(next.code)), inside, read, beyond, stands)
        case next: Block if name.isDefined && nameOf(next) == name =>
            walk(path, at + 1, name, inside, read, beyond, stands)
        case next if standsFor(next, here) =>
            walk(path, at + 1, None, inside, read, beyond, stands)
        case _ => read
      end match
    end if
  end walk

  private def isRestOf(rest: Identifier, source: AstNode): Boolean =
      rest.inCall.headOption.exists(c =>
          c.methodFullName == ObjectUses.RestElement && c.argumentOption(1).contains(source)
      )

  private def nameOf(node: AstNode): Option[String] =
      node match
        case identifier: Identifier                => Some(identifier.name)
        case parameter: MethodParameterIn          => Some(parameter.name)
        case parameter: MethodParameterOut         => Some(parameter.name)
        case access: Call if isFieldAccess(access) => Some(access.code)
        case block: Block =>
            block.astChildren.lastOption.collect { case last: Identifier => last.name }
        case _ => None

  /** A field access, or in JavaScript an index access with a literal key, `o['p']` being `o.p`.
    */
  private def isFieldAccess(call: Call): Boolean =
      call.name == Operators.fieldAccess ||
          call.name == Operators.indexAccess && ImplicitReceiver.isJs(call.graph) &&
          ObjectUses.memberName(call).isDefined

  // the first argument, which bytecode numbers -1 and every other frontend 1
  private def base(access: Call): Option[Expression] = access.argument.headOption

  private def baseCode(access: Call): Option[String] = base(access).map(_.code)

  private def fieldOf(access: Call): Option[String] = ObjectUses.memberName(access)

  private def memberOf(node: AstNode): Option[String] =
      node match
        case access: Call if isFieldAccess(access) => fieldOf(access)
        case _                                     => None

  /** The fields that lead from the object `here`, or the one called `name`, down to `access`. None
    * when `access` is no read off that object, or when a getter answers it, whose body reads fields
    * of its own.
    */
  private def fieldsDown(
    access: Call,
    here: AstNode,
    name: Option[String]
  ): Option[List[String]] =
      fieldOf(access).filterNot(_ => isGetter(access)).flatMap { field =>
          base(access) match
            case Some(b) if b == here || name.contains(b.code) => Some(List(field))
            case Some(inner: Call) if isFieldAccess(inner) =>
                fieldsDown(inner, here, name).map(_ :+ field)
            case _ => None
      }

  /** Whether reading the field may run a method that builds the value from other fields. */
  private def isGetter(access: Call): Boolean =
    val accessors = accessorsOf.computeIfAbsent(access.graph, readAccessors)
    accessors.anyField || fieldOf(access).exists(accessors.names.contains)

  /** The names of the fields that a method answers. `anyField` holds where a class answers the
    * fields it does not have, as with PHP's `__get` and Python's `__getattr__`.
    */
  private final case class Accessors(names: Set[String], anyField: Boolean)

  private val accessorsOf =
      java.util.Collections.synchronizedMap(
        new java.util.WeakHashMap[overflowdb.Graph, Accessors]()
      )

  private val AnyFieldMethods = Set("__get", "__getattr__", "__getattribute__")

  private def readAccessors(graph: overflowdb.Graph): Accessors =
    val cpg = Cpg(using graph)
    // A JavaScript accessor is told apart by the `get` before its name where it is declared. The
    // graph has no node or modifier for it.
    val declared = cpg.method.filter { method =>
        method.code.contains("get ") &&
        s"(\\bget\\s+)?(?<![\\w$$])\\Q${method.name}\\E\\s*\\(".r
            .findFirstMatchIn(method.code)
            .exists(_.group(1) != null)
    }.name.toSet
    val properties = cpg.call.name(".*property").argument.isMethodRef.referencedMethod.name.toSet
    Accessors(
      declared ++ properties,
      cpg.method.isExternal(false).name.exists(AnyFieldMethods.contains)
    )

  private def isAssignedFrom(target: Expression, here: AstNode): Boolean =
      target.argumentIndex == 1 && target.inCall.exists(c =>
          c.name == Operators.assignment && c.argumentOption(2).contains(here)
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
        case _: MethodReturn  => here.isInstanceOf[Return]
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
