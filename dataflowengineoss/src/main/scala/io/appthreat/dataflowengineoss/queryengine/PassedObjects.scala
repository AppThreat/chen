package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.passes.reachingdef.{PhpDefUse, RubyDefUse}
import io.appthreat.dataflowengineoss.queryengine.Engine.{argToOutputParams, methodsForCall}
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding

import scala.annotation.tailrec
import scala.collection.concurrent.TrieMap
import scala.collection.mutable

/** What a call may have done to a value that it was given and that is read after the call. */
private[queryengine] object PassedObjects:

  val PhpConstructor = "__construct"

  private val RubyConstructor = "initialize"

  /** The properties of an object that a method may change or read, each with a place where it does,
    * or `all` of what it was given.
    */
  private final case class Change(
    all: Boolean = false,
    properties: Map[String, Expression] = Map.empty
  ):
    def ++(other: Change): Change = Change(all || other.all, other.properties ++ properties)
    def isNone: Boolean           = !all && properties.isEmpty

    /** Whether it may concern what is read next, the property `asked` if that is known. */
    def concerns(asked: Option[String]): Boolean =
        all || properties.nonEmpty && asked.forall(properties.contains)

  private val Nothing    = Change()
  private val Everything = Change(all = true)

  /** What is known of each parameter of a graph. */
  private type Known = java.util.Map[overflowdb.Graph, TrieMap[Long, Change]]

  private def nothingKnown: Known = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, TrieMap[Long, Change]]()
  )

  private val changes = nothingKnown
  private val reads   = nothingKnown

  /** The output parameters that a walk enters from `arg`, by the calls it is inside of and the
    * field that is read next off the object, see [[FieldAsked]].
    */
  def followed(
    arg: Expression,
    callSiteStack: List[Call],
    asked: Option[String]
  ): List[MethodParameterOut] =
    lazy val property = firstOf(asked)
    callSiteStack match
      case Nil => argToOutputParams(arg).l
      // The walk is inside a callee that hands the object on to another method, as
      // a constructor does that calls a setter. That method is followed when it
      // writes the object. Following every nested callee would walk through most
      // of a class for each method called on `$this`.
      case List(callSite) if !arg.inCall.contains(callSite) =>
          argToOutputParams(arg).filter(p => isWritten(p) || isChanged(p, property)).l
      // PHP code often makes an object in one function and hands it through others.
      // The constructor and the setters called on it say what it holds.
      case _ if ArgumentBinding.isPhp(arg) && (!isThis(arg) || isInConstructor(arg)) =>
          argToOutputParams(arg).filter(p =>
              isWritten(p) || p.method.name == PhpConstructor || isChanged(p, property)
          ).l
      case _ if ArgumentBinding.isPhp(arg) =>
          argToOutputParams(arg).filter(isChanged(_, property)).l
      // A Ruby factory often calls another one. What makes the object says what it holds.
      case _ if ArgumentBinding.isRuby(arg) && !ImplicitReceiver.matches(arg) =>
          argToOutputParams(arg).filter(p =>
              isWritten(p) || p.method.name == RubyConstructor
          ).l
      case _ => Nil
    end match
  end followed

  /** The property that is read next. What a method does to the elements of an array or a hash is
    * not known.
    */
  private def firstOf(asked: Option[String]): Option[String] =
      asked.map(_.takeWhile(_ != '.')).filterNot(FieldAsked.isElement)

  /** Whether the PHP method is known to change the property that is read next. */
  private def isChanged(param: MethodParameterOut, property: Option[String]): Boolean =
      property.isDefined && ArgumentBinding.isPhp(param) && changeOf(param).concerns(property)

  /** Whether the walk goes on before a PHP call that was given `arg`, without a look into the
    * methods it may run: none that would be entered changes the value. `$this->init(); return
    * $this->path;` reads what the property held before `init` was called.
    */
  def isLeftAsItWas(
    arg: Expression,
    callSiteStack: List[Call],
    asked: Option[String]
  ): Boolean =
      ArgumentBinding.isPhp(arg) && followed(arg, callSiteStack, asked)
          .forall(!changeOf(_).concerns(firstOf(asked)))

  /** Leaves out the parameter itself where `node` is its value at the end of a PHP method that
    * always assigns the property that is read next.
    */
  def withoutReplaced(
    node: StoredNode,
    parents: Vector[PathElement],
    asked: Option[String]
  ): Vector[PathElement] =
      (node, firstOf(asked)) match
        case (out: MethodParameterOut, Some(property))
            if ArgumentBinding.isPhp(out) && isAlwaysAssigned(out, property) =>
            parents.filterNot(_.node.isInstanceOf[MethodParameterIn])
        case _ => parents

  private def isAlwaysAssigned(param: MethodParameterOut, property: String): Boolean =
      param._reachingDefIn.exists {
          case written: Call if written.name == Operators.fieldAccess && isAssigned(written) =>
              ObjectUses.memberName(written).contains(property) &&
              !FieldAccessors.isAccessor(written, property) &&
              PhpDefUse.pathOf(written).exists(p =>
                  p.variable == param.name && p.keys.sizeIs == 1
              ) &&
              written.inCall.exists(c =>
                  c.name == Operators.assignment && param.method.methodReturn.dominatedBy.contains(
                    c
                  )
              )
          case _ => false
      }

  /** Whether `arg` is the object that a PHP method is called on. */
  def isReceiverOf(arg: Expression, call: Call): Boolean =
      ArgumentBinding.isPhp(call) && arg.argumentIndex == 0 && arg.inCall.contains(call)

  private def isThis(arg: Expression): Boolean =
      arg match
        case i: Identifier => i.name == "this"
        case _             => false

  private def isInConstructor(arg: Expression): Boolean = arg.method.name == PhpConstructor

  /** Whether the method itself assigns to the parameter or to a part of it. */
  private def isWritten(param: MethodParameterOut): Boolean =
      if ArgumentBinding.isRuby(param) then RubyDefUse.isChanged(param)
      else
        param._reachingDefIn.exists {
            case written: Expression => isAssigned(written)
            case _                   => false
        }

  private def isAssigned(target: Expression): Boolean =
      target.argumentIndex == 1 && target.inCall.exists(c =>
          c.name.startsWith(Operators.assignment) || c.name == "array_push"
      )

  /** What the method does to the parameter itself, and the parameters it hands it on to, each with
    * the property that is handed on where it is not the whole object.
    */
  private final case class Uses[P](own: Change, handedOn: List[(P, Option[Change])])

  /** What the method, and those that it hands the parameter to, may change of it. */
  private def changeOf(param: MethodParameterOut): Change = withCallees(param, changes, usesOf)

  /** Where `method`, and the methods that it calls on the same object, may read properties of it,
    * one place for each. None when they cannot be told, as when the whole object is returned.
    */
  def propertiesRead(method: Method): Option[List[Expression]] =
      method.parameter.find(p => p.name == "this" && ArgumentBinding.isPhp(p)) match
        case Some(receiver) =>
            val read = withCallees(receiver, reads, readsOf)
            Option.unless(read.all)(read.properties.toList.sortBy(_._1).map(_._2))
        case None => None

  /** What `usesOf` finds for the parameter, and for those of other methods that it is handed to. */
  private def withCallees[P <: StoredNode](
    param: P,
    graphs: Known,
    usesOf: P => Uses[P]
  ): Change =
    val known = graphs.computeIfAbsent(param.graph, _ => TrieMap.empty)
    known.getOrElse(
      param.id(), {
          val uses    = mutable.LinkedHashMap.empty[Long, Uses[P]]
          val pending = mutable.Queue(param)
          while pending.nonEmpty do
            val next = pending.dequeue()
            if !known.contains(next.id()) && !uses.contains(next.id()) then
              uses(next.id()) = usesOf(next)
              pending ++= uses(next.id()).handedOn.map(_._1)
          val found = mutable.HashMap.from(uses.view.mapValues(_.own))
          def changeIn(callee: P): Change =
              known.getOrElse(callee.id(), found.getOrElse(callee.id(), Nothing))
          var isStable = false
          while !isStable do
            isStable = true
            uses.foreach { (id, use) =>
              val all = use.handedOn.foldLeft(found(id)) { case (change, (callee, part)) =>
                  val inCallee = changeIn(callee)
                  if inCallee.isNone then change else change ++ part.getOrElse(inCallee)
              }
              if all != found(id) then
                found(id) = all
                isStable = false
            }
          found.foreach((id, change) => known.put(id, change))
          found(param.id())
      }
    )
  end withCallees

  private def readsOf(receiver: MethodParameterIn): Uses[MethodParameterIn] =
    val method = receiver.method
    if method.ast.isMethodRef.nonEmpty then Uses(Everything, Nil)
    else
      val (own, handedOn) = method.ast.isIdentifier.nameExact(receiver.name).map { use =>
        val part = PhpDefUse.outermost(use)
        if part != use then (partNamed(part, receiver.name), Nil)
        else
          val called    = use.inCall.filter(_ => use.argumentIndex == 0).flatMap(methodsForCall).l
          val receivers = called.flatMap(_.parameter.find(_.name == receiver.name))
          if called.isEmpty || receivers.size != called.size ||
            !called.forall(MethodExplorability.isExplorable)
          then (Everything, Nil)
          else (Nothing, receivers.map(_ -> None))
      }.toList.unzip
      Uses(own.foldLeft(Nothing)(_ ++ _), handedOn.flatten.distinct)

  /** What happens to the parameter in all of the method. A write that another statement reads does
    * not lead to the output parameter itself, so the edges into that one do not say enough.
    */
  private def usesOf(param: MethodParameterOut): Uses[MethodParameterOut] =
    val method = param.method
    // a value that other functions share, or write through another name of it
    val isShared = param._reachingDefIn.exists {
        case definition: Expression =>
            definition.method != method ||
            isAssigned(definition) &&
            !PhpDefUse.pathOf(definition).exists(_.variable == param.name)
        case in: MethodParameterIn => in.method != method
        case _                     => true
    }
    if isShared || method.ast.isMethodRef.nonEmpty then Uses(Everything, Nil)
    else
      val (own, handedOn) = method.ast.isIdentifier.nameExact(param.name)
          .map(use => useOf(PhpDefUse.outermost(use), param)).toList.unzip
      Uses(own.foldLeft(Nothing)(_ ++ _), handedOn.flatten.distinct)

  private def useOf(
    part: Expression,
    param: MethodParameterOut
  ): (Change, List[(MethodParameterOut, Option[Change])]) =
    val isWhole = part.isInstanceOf[Identifier]
    val named   = if isWhole then None else Some(partNamed(part, param.name))
    // a second name for the object, through which it can be written as well
    val isNamedAgain = part.argumentIndex == 2 &&
        part.inCall.exists(_.name.startsWith(Operators.assignment))
    if isAssigned(part) || isNamedAgain then (named.getOrElse(Everything), Nil)
    else
      val calls = part.inCall.filterNot(_.name.startsWith("<operator>")).l
      val (inProject, unknown) = calls.partition(c =>
          methodsForCall(c).exists(MethodExplorability.stopsWalkAtCallSite)
      )
      // nothing is known of the function, which may add what else it is given
      val added = unknown.exists(
        _.argument.exists(other => other != part && !other.isInstanceOf[Literal])
      )
      val into = if inProject.isEmpty then Nil else argToOutputParams(part).l
      (if added then named.getOrElse(Everything) else Nothing, into.map(_ -> named))
  end useOf

  /** The property of the variable that `part` is or belongs to. */
  private def partNamed(part: Expression, variable: String): Change =
      PhpDefUse.pathOf(part).filter(_.variable == variable).flatMap(_.keys.headOption).flatten
          .filter(_.startsWith("->")).map(_.drop(2)) match
        case Some(property) if !isAccessor(part, property) =>
            Change(properties = Map(property -> part))
        case _ => Everything

  @tailrec
  private def isAccessor(part: Expression, property: String): Boolean =
      part match
        case access: Call =>
            access.argumentOption(1) match
              case Some(inner: Call) => isAccessor(inner, property)
              case _                 => FieldAccessors.isAccessor(access, property)
        case _ => false
end PassedObjects
