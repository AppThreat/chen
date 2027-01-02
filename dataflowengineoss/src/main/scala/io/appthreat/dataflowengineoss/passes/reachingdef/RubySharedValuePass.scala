package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{
    ControlStructureTypes,
    EdgeTypes,
    Languages,
    ModifierTypes,
    Operators,
    PropertyNames
}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{Limits, RubyApplications, RubyBlocks}

import scala.collection.mutable

/** Links the places where a Ruby value passes from one method or block to another without being an
  * argument or a result, which reaching definitions, computed per method, cannot see.
  *
  *   - A local variable that a block uses is the variable of the method around it. What the method
  *     assigned before the block is given reaches the block, and what the block leaves in the
  *     variable reaches the code after it, other blocks and the next run of the same block.
  *   - An instance variable, among the methods of a class and of those it inherits from, includes
  *     or is a parent of, and a class variable likewise. `Config.path = v` is read by
  *     `Config.path`.
  *   - A global variable and a constant, wherever they are used.
  *   - What a controller and the templates it renders share, see [[RubyTemplates]].
  *   - An exception, from its `raise` to the variable of the `rescue`, and a value from `throw` to
  *     the `catch`.
  *   - `$1`, `$~` and the like, from the text that was last matched.
  *   - The object that `each_with_object` hands to its block and returns.
  *   - An object that is changed in place while it has another name or is part of another object:
  *     `b << x` after `b = a`, and `row[:a] = x` in `rows.each { |row| ... }`.
  *   - `return v` in a block, which returns from the method around it.
  */
class RubySharedValuePass(cpg: Cpg) extends CpgPass(cpg):

  import RubySharedValuePass.*

  private val order = new CfgOrder

  override def run(dstGraph: DiffGraphBuilder): Unit =
      if cpg.metaData.language.headOption.contains(Languages.RUBYSRC) then
        linkCapturedVariables(dstGraph)
        linkFields(dstGraph)
        linkLocalsOfTemplates(dstGraph)
        linkWriters(dstGraph)
        linkAttributesOfNew(dstGraph)
        linkFieldsOfLibrary(dstGraph)
        linkComputedAttributes(dstGraph)
        linkExceptions(dstGraph)
        linkDeclaredHandlers(dstGraph)
        linkThrownValues(dstGraph)
        linkMatches(dstGraph)
        linkMemos(dstGraph)
        linkObjectsSetUpByBlocks(dstGraph)
        linkOtherNames(dstGraph)
        linkYieldedValues(dstGraph)
        linkEnumerables(dstGraph)
        linkKeys(dstGraph)
        linkReturnsFromBlocks(dstGraph)

  private lazy val applications = new RubyApplications(cpg)

  private def areSeparate(from: StoredNode, to: StoredNode): Boolean = (from, to) match
    case (a: CfgNode, b: CfgNode) =>
        applications.areSeparate(a.method.filename, b.method.filename)
    case _ => false

  /** `to` is a read. A read of a part, `x[0]` or `x.strip`, takes its value from `x`. */
  private def link(from: StoredNode, to: StoredNode, dstGraph: DiffGraphBuilder): Unit =
      if !areSeparate(from, to) then addLink(from, to, dstGraph)

  private def addLink(from: StoredNode, to: StoredNode, dstGraph: DiffGraphBuilder): Unit =
    addEdge(from, to, dstGraph)
    to match
      case base: Expression if base.argumentIndex == 1 =>
          base._argumentIn.collect {
              case c: Call if c.name == Operators.fieldAccess || c.name == Operators.indexAccess =>
                  c
          }.foreach(addEdge(from, _, dstGraph))
      case _ =>

  private def addEdge(from: StoredNode, to: StoredNode, dstGraph: DiffGraphBuilder): Unit =
      if from != to && !RubyDefUse.holdsNothing(to) then
        dstGraph.addEdge(
          from,
          to,
          EdgeTypes.REACHING_DEF,
          PropertyNames.VARIABLE,
          from match
            case n: CfgNode => n.code
            case _          => ""
        )

  // ---- occurrences of a variable ----

  /** One place that names a variable or a field. `at` is the element of it that is read or written
    * there, `text[:a]` for `text`, and `key` the literal key of that element.
    */
  private case class Occurrence(variable: Expression, at: Expression, key: Option[String]):
    val method: Method = variable.method
    private val call   = at._argumentIn.collectFirst { case c: Call => c }

    private val isAssigned =
        at.argumentIndex == 1 && call.exists(c => RubyDefUse.isAssignment(c.name))

    /** an assignment replaces the whole value here */
    val isReplaced: Boolean =
        isAssigned && at == variable && call.exists(_.name == Operators.assignment)

    def assignment: Option[Call] = call.filter(_ => isReplaced)

    /** the variable, or what it holds, may be another after this place */
    lazy val isWrite: Boolean =
        if isAssigned then
          !call.flatMap(_.argumentOption(2)).exists(_.isInstanceOf[Literal]) ||
          // `@seen[name] = true` keeps the name
          at != variable && (at match
            case element: Call => RubyDefUse.hasComputedKey(element)
            case _             => false
          )
        else
          call.exists(c => !c.name.startsWith("<operator>")) && !RubyDefUse.isUnchangedByCall(at)

    /** the value left here is still there when the method ends */
    lazy val isLeft: Boolean = at._reachingDefOut.contains(method.methodReturn)

    /** no assignment of the same method is certain to run before this place */
    def isExposed(all: Iterable[Occurrence]): Boolean =
        !isReplaced && {
            val before = order.dominatorsOf(variable)
            !all.exists(o =>
                o.method == method && o.assignment.exists(before.contains)
            )
        }

    /** the accesses from the variable outwards, `@user.address` and `@user.address.street`, each
      * with the literal key of its element, up to one whose key is not known
      */
    lazy val parts: List[(Call, String)] =
        if key.isEmpty then Nil
        else
          Iterator.iterate(partAround(variable))(_.flatMap((access, _) => partAround(access)))
              .take(MaxNesting).takeWhile(_.isDefined).flatten.toList

    def overlaps(other: Occurrence): Boolean =
        key.forall(k => other.key.forall(_ == k)) &&
            parts.zip(other.parts).forall((a, b) => a._2 == b._2)
  end Occurrence

  /** The access that reads or writes an element of `e`, and the literal key of the element. */
  private def partAround(e: Expression): Option[(Call, String)] =
      accessOf(e).flatMap { call =>
          if call.name == Operators.indexAccess then
            RubyDefUse.fixedKey(call).map(call -> _)
          else if call.name == Operators.fieldAccess then
            RubyDefUse.attributeOf(call).map(a => call -> s".$a")
          else None
      }

  /** The call that `e` is the first argument of, also where a temporary stands for it, as for
    * `Settings` in `(<tmp-0> = Settings).path`.
    */
  private def accessOf(e: Expression): Option[Call] =
      e._argumentIn.collectFirst { case c: Call => c }.flatMap { call =>
          if e.argumentIndex == 2 && RubyDefUse.isTemporary(call) then accessOf(call)
          else Option.when(e.argumentIndex == 1)(call)
      }

  private def occurrence(variable: Expression): Occurrence =
      accessOf(variable).flatMap { access =>
          if access.name == Operators.indexAccess then
            Some(Occurrence(variable, access, RubyDefUse.fixedKey(access)))
          else if access.name != Operators.fieldAccess || variable.code == "self" then None
          else
            RubyDefUse.attributeOf(access).map(a => Occurrence(variable, access, Some(s".$a")))
      }.getOrElse(Occurrence(variable, variable, None))

  /** Where a read of the element, or of the variable that holds it, takes its value from. */
  private def linkWriteToRead(
    write: Occurrence,
    read: Occurrence,
    dstGraph: DiffGraphBuilder
  ): Unit =
    val element = read.parts.take(write.parts.size).lastOption.map(_._1)
    link(
      write.at,
      element.getOrElse(if write.key.isDefined then read.at else read.variable),
      dstGraph
    )

  // ---- values that are replaced again ----

  /** The methods that run while a value is in place that its method replaces before it ends, as
    * `run` does in `@user = user; run; @user = nil`. `all` are the occurrences of the variable.
    */
  private def methodsSeeing(write: Occurrence, all: Iterable[Occurrence]): Set[Long] =
    val place  = write.assignment.getOrElse(write.at)
    val around = if write.isLeft then places(write) else Nil
    withCallees(((write.method, place) :: around).flatMap { (method, place) =>
      val next = order.after(place)
      val replacing = all.filter(_.method == method).flatMap(_.assignment).filter(a =>
          a != place && next.contains(a) && !order.after(a).contains(place)
      ).toList
      ownCallsIn(method).filter { (call, _) =>
          next.contains(call) && !replacing.exists(order.dominatorsOf(call).contains)
      }.flatMap(_._2)
    }.toSet)

  /** The methods, those that they call and the blocks in them. */
  private def withCallees(methods: Set[Method]): Set[Long] =
    var found = methods
    var work  = found
    while work.nonEmpty && found.size < Limits.RubyMethodsSeeing do
      work = work.flatMap(m => ownCallsIn(m).flatMap(_._2) ++ blocksIn(m)) -- found
      found ++= work
    found.map(_.id())

  private val runByPlace = mutable.HashMap.empty[Long, Set[Long]]

  private val placesThatRun = mutable.HashMap.empty[Long, List[(Expression, List[Method])]]

  /** The calls of a method that run code of the program, and the blocks in it. */
  private def placesThatRunIn(method: Method): List[(Expression, List[Method])] =
      placesThatRun.getOrElseUpdate(
        method.id(),
        ownCallsIn(method) ++ method.ast.collectAll[MethodRef].map(ref =>
            ref -> ref._refOut.collect { case m: Method => m }.toList
        )
      )

  /** Whether a call or block before the read runs the method of the write, as in `@user = nil;
    * load_user; show(@user)`. `all` are the occurrences of the variable.
    */
  private def isWrittenByCall(write: Occurrence, read: Occurrence, all: List[Occurrence]): Boolean =
      methodsAround(read.method).exists { (method, _) =>
          placesThatRunIn(method).exists { (place, run) =>
              runByPlace.getOrElseUpdate(place.id(), withCallees(run.toSet))(write.method.id()) &&
              reaches(method, Some(place), read, all)
          }
      }

  private val ownCalls = mutable.HashMap.empty[Long, List[(Call, List[Method])]]

  /** The calls of a method that run code of the program, with what they run. */
  private def ownCallsIn(method: Method): List[(Call, List[Method])] =
      ownCalls.getOrElseUpdate(
        method.id(),
        method.ast.collectAll[Call].map(c =>
            c -> c._callOut.collect { case m: Method if !m.isExternal => m }.toList
        ).filter(_._2.nonEmpty).l
      )

  private def blocksIn(method: Method): List[Method] =
      method.ast.collectAll[MethodRef].flatMap(_._refOut).collect { case m: Method => m }.l

  // ---- local variables and blocks ----

  private lazy val referencesTo: Map[String, List[MethodRef]] =
      cpg.methodRef.l.groupBy(_.methodFullName)

  /** The method a block is written in, and the place in it. */
  private def writtenIn(block: Method): Option[(Method, MethodRef)] =
      referencesTo.getOrElse(block.fullName, Nil).headOption.map(ref => ref.method -> ref)

  private def isBlock(method: Method): Boolean =
      method._modifierViaAstOut.exists(_.modifierType == "LAMBDA")

  /** The method and those around it, each with the place in it that leads to `method`. */
  private def around(method: Method): List[(Method, Option[MethodRef])] =
      Iterator.iterate(Option((method, Option.empty[MethodRef]))) {
          _.flatMap((m, _) =>
              if isBlock(m) then writtenIn(m).map((outer, ref) => (outer, Option(ref))) else None
          )
      }.takeWhile(_.isDefined).take(MaxNesting).flatten.toList

  private lazy val aroundOf = mutable.HashMap.empty[Long, List[(Method, Option[MethodRef])]]
  private def methodsAround(method: Method) =
      aroundOf.getOrElseUpdate(method.id(), around(method))

  /** Whether the block is kept and run later, at any time, and not by the call it is given to. */
  private def isKept(ref: MethodRef): Boolean =
      ref._argumentIn.collectFirst { case c: Call => c }.forall(c =>
          RubyDefUse.isOperator(c.name) || KeepsBlock.contains(c.name)
      )

  private lazy val localsByBinding: Map[String, List[Local]] =
      cpg.local.filter(_.closureBindingId.isDefined).l.groupBy(_.closureBindingId.get)

  private lazy val outerOf: Map[Long, Declaration] =
      cpg.methodRef.flatMap(_._captureOut).collect { case b: ClosureBinding => b }.flatMap { b =>
          b._refOut.collect { case d: Declaration => d }.flatMap(outer =>
              b.closureBindingId.toList.flatMap(id => localsByBinding.getOrElse(id, Nil))
                  .map(_.id() -> outer)
          )
      }.toMap

  /** The declaration of a variable, for the copy of it that a block has as well. */
  private def outermost(d: Declaration): Declaration =
      Iterator.iterate(Option(d))(_.flatMap(x => outerOf.get(x.id()))).takeWhile(_.isDefined)
          .take(MaxNesting).flatten.toList.last

  private lazy val copies: Map[Declaration, List[Local]] =
      localsByBinding.values.flatten.toList.groupBy(outermost)

  private val occurrences = mutable.HashMap.empty[Long, List[Occurrence]]

  /** Every place that names the variable, in its method and in the blocks there. */
  private def occurrencesOf(declared: Declaration): List[Occurrence] =
      occurrences.getOrElseUpdate(
        declared.id(),
        (declared :: copies.getOrElse(declared, Nil))
            .flatMap(d => d._refIn.collect { case i: Identifier => i }).distinct.map(occurrence)
      )

  private def linkCapturedVariables(dstGraph: DiffGraphBuilder): Unit =
      copies.keys.foreach { declared =>
        val all    = occurrencesOf(declared)
        val writes = all.filter(_.isWrite)
        val reads  = all.filterNot(_.isReplaced)
        if writes.size.toLong * reads.size <= Limits.RubyPairsInBlocks then
          declared match
            case p: MethodParameterIn => reads.filter(r => r.method != p.method).foreach { read =>
                    if reaches(p.method, None, read, all) then link(p, read.variable, dstGraph)
                }
            case _ =>
          for
            write <- writes
            read  <- reads
            if write.at != read.at && write.overlaps(read)
            if write.method != read.method || isBlock(write.method)
            if reaches(write, read, all)
          do linkWriteToRead(write, read, dstGraph)
      }
  end linkCapturedVariables

  private def reaches(write: Occurrence, read: Occurrence, all: List[Occurrence]): Boolean =
      if write.method == read.method then
        // from one run of the block to the next
        write.isLeft && read.isExposed(all)
      else
        val outside = methodsAround(read.method).map(_._1)
        methodsAround(write.method).find((m, _) => outside.contains(m)).exists {
            (common, writing) =>
                (writing.isEmpty || write.isLeft) &&
                reaches(common, Some(writing.getOrElse(write.at)), read, all) ||
                writing.exists(isKept) || isSeenByNextRun(write, read, all, common)
        }

  /** Whether the value is there when the block `common` runs again. A variable that the block
    * declares is a new one each time.
    */
  private def isSeenByNextRun(
    write: Occurrence,
    read: Occurrence,
    all: List[Occurrence],
    common: Method
  ): Boolean =
    val own = write.variable match
      case i: Identifier =>
          i._refOut.collect { case d: Declaration => outermost(d) }.exists {
              case l: Local             => l.method.contains(common)
              case p: MethodParameterIn => p.method == common
              case _                    => false
          }
      case _ => false
    def inCommon(o: Occurrence): Option[CfgNode] =
        methodsAround(o.method).collectFirst {
            case (`common`, place) => place.getOrElse(o.at)
        }
    val assignments = all.filter(_.method == common).flatMap(_.assignment)
    isBlock(common) && !own && write.isLeft && read.isExposed(all) &&
    inCommon(read).exists(r => !assignments.exists(order.dominatorsOf(r).contains)) &&
    inCommon(write).exists { w =>
      val end = order.dominatorsOf(common.methodReturn)
      !assignments.exists(a =>
          !a.argument.contains(w) && order.after(w).contains(a) && end.contains(a)
      )
    }
  end isSeenByNextRun

  /** Whether the value at `from`, in `common` or at its start, is seen by a read in a block there.
    */
  private def reaches(
    common: Method,
    from: Option[CfgNode],
    read: Occurrence,
    all: List[Occurrence]
  ): Boolean =
    val reading =
        methodsAround(read.method).collectFirst { case (`common`, place) => place }.flatten
    (reading.isEmpty || read.isExposed(all)) && {
        val at = reading.getOrElse(read.variable)
        val assignments = all.filter(_.method == common).flatMap(_.assignment).filterNot(a =>
            from.exists(f => a.argument.contains(f))
        )
        val isReplacedBefore = assignments.exists(a =>
            order.dominatorsOf(at).contains(a) && from.forall(f =>
                order.after(f).contains(a) && !order.after(a).contains(f)
            )
        )
        // a block that is kept sees every value that the variable has once the block is made
        !isReplacedBefore && (reading.exists(isKept) || from.forall(order.after(_).contains(at)))
    }
  end reaches

  // ---- other names of an object ----

  /** What a changed object can be reached by as well. `isSame` tells the object itself from one
    * that holds it. The name means the object from `since` on.
    */
  private case class OtherName(name: Expression, since: CfgNode, isSame: Boolean)

  /** The places where an object is changed: the name or access that the change is made through. */
  private lazy val changed: List[Expression] =
    val inPlace = cpg.identifier.filter(_.argumentIndex == 0).filterNot(i =>
        i.name == "self" || i.code.startsWith("<tmp-")
    ).filter(isChangedByCall)
    val throughChain = cpg.identifier.filter(i =>
        i.argumentIndex == 0 && i.code.startsWith("<tmp-")
    ).filter(isChangedByCall).filter(i =>
        heldByTemporary(i).exists(held =>
            isName(held) || isKnownChange(i) && namesIn(held).nonEmpty
        )
    )
    val fields = cpg.call.nameExact(Operators.fieldAccess).filter(_.argumentIndex == 0)
        .filter(isChangedByCall)
    val elements = cpg.call.nameExact(Operators.indexAccess).filter(_.argumentIndex == 0)
        .filter(isKnownChange)
    val parts = cpg.call.nameExact(Operators.assignment).argument(1).collect {
        case part: Call if RubyDefUse.objectsAround(part).nonEmpty => part
    }.flatMap(_.argumentOption(1))
    val byCallee = cpg.call.filterNot(_.name.startsWith("<operator>")).argument
        .filter(a => a.argumentIndex > 0 && !a.isInstanceOf[Literal]).filter(
          RubyDefUse.isChangedByCallee
        )
    (inPlace ++ throughChain ++ fields ++ elements ++ parts ++ byCallee).l.filterNot(e =>
        RubyTemplates.isTemplate(e.method.filename)
    )
  end changed

  private def isChangedByCall(receiver: Expression): Boolean =
      receiver._argumentIn.exists {
          case c: Call => !c.name.startsWith("<operator>")
          case _       => false
      } && !RubyDefUse.isUnchangedByCall(receiver)

  private def isName(e: Expression): Boolean = e match
    case i: Identifier => i.name != "self" && !i.code.startsWith("<tmp-") && !isClass(i.name)
    case c: Call       => fieldOf(c).exists(f => !isClass(f.name))
    case _             => false

  /** What is changed in a record does not change `User`, by which it was found. */
  private def isClass(name: String): Boolean =
      name.headOption.exists(_.isUpper) && name.exists(_.isLower)

  /** `Base.timezone = :utc`, which is no change of `Base` where the class itself is meant. */
  private def isOfClass(write: Occurrence): Boolean =
      write.key.isDefined && (write.variable match
        case c: Call =>
            val name = fieldName(c)
            isClass(name) && !classesOfConstants.contains(name)
        case _ => write.variable.isInstanceOf[TypeRef]
      )

  /** `a.b` for the receiver of `a.b << x`, which is a temporary. */
  private def heldByTemporary(receiver: Expression): Option[Expression] =
      receiver._argumentIn.collectFirst { case c: Call => c }.iterator
          .flatMap(_._receiverOut).collect { case access: Call => access }
          .flatMap(_.argumentOption(1)).collectFirst {
              case a: Call if RubyDefUse.isTemporary(a) => a
          }.filter(_.argumentOption(1).exists(_.code == receiver.code))
          .flatMap(_.argumentOption(2))

  /** The names that a value has or that hold it: `rows` for `rows.first` and for `rows[0]`. */
  private def namesIn(value: Expression, depth: Int = 0): List[(Expression, Boolean)] =
    def held(e: Option[Expression]) =
        e.toList.flatMap(namesIn(_, depth + 1)).map((name, _) => (name, false))
    def same(e: Iterable[Expression]) = e.toList.flatMap(namesIn(_, depth + 1))
    if depth > MaxNesting then Nil
    else
      value match
        case i: Identifier if i.code.startsWith("<tmp-") => same(heldByTemporary(i))
        case name if isName(name)                        => List(name -> true)
        case c: Call =>
            c.name match
              case Operators.assignment => same(c.argumentOption(1) ++ c.argumentOption(2))
              case Operators.logicalOr  => same(c.argument.l)
              case Operators.conditional =>
                  same(c.argument.filter(_.argumentIndex > 1).l)
              case Operators.indexAccess => held(c.argumentOption(1))
              case Operators.arrayInitializer =>
                  c.argument.l.take(Limits.RubyNames).flatMap(a => held(Some(a)))
              case Operators.fieldAccess =>
                  val field = c.argumentOption(2).map(_.code).getOrElse("")
                  if GivesPart.contains(field) || RubyDefUse.attributeOf(c).isDefined then
                    held(c.argumentOption(1).filterNot(_.code == "self"))
                  else if GivesSame.contains(field) then same(c.argumentOption(1))
                  else Nil
              case name if GivesPart.contains(name) => held(c.argumentOption(0))
              case name if GivesSame.contains(name) => same(c.argumentOption(0))
              case _                                => Nil
        case b: Block => same(b.astChildren.collectAll[Expression].lastOption)
        case s: ControlStructure =>
            s.astChildren.collectAll[Block].toList.flatMap(namesIn(_, depth + 1))
        case _ => Nil
    end if
  end namesIn

  private def declarationOf(name: Expression): Option[Declaration] = name match
    case i: Identifier => i._refOut.collectFirst { case d: Declaration => outermost(d) }
    case _             => None

  /** The place in `method` at which `node`, which may be in a block there, is run. */
  private def placeIn(method: Method, node: CfgNode): Option[CfgNode] =
      methodsAround(node.method).collectFirst { case (`method`, place) => place.getOrElse(node) }

  /** Whether what the variable is given at `from` is still there at `at`. */
  private def holdsUntil(from: CfgNode, at: CfgNode, all: List[Occurrence]): Boolean =
      placeIn(from.method, at).exists { place =>
          (place == from || order.after(from).contains(place)) && !all.filter(
            _.method == from.method
          )
              .flatMap(_.assignment).exists(a =>
                  a != from && order.after(from).contains(a) &&
                      order.dominatorsOf(place).contains(a)
              )
      }

  /** The other names, at `at`, of the object that the variable holds there. */
  private def otherNames(declared: Declaration, at: CfgNode): List[OtherName] =
    val all = occurrencesOf(declared)
    val given_ = all.flatMap(_.assignment).filter(holdsUntil(_, at, all)).flatMap(a =>
        a.argumentOption(2).toList.flatMap(namesIn(_)).map((n, same) => OtherName(n, a, same))
    )
    val taken = all.map(_.at).filter(_.argumentIndex == 2).flatMap(e =>
        e._argumentIn.collect {
            case a: Call if a.name == Operators.assignment && holdsUntil(e, at, all) =>
                a.argumentOption(1).filter(isName).map(OtherName(_, a, true))
        }.flatten
    )
    val handed = declared match
      case p: MethodParameterIn if isBlock(p.method) && isItselfAt(p, at) =>
          for
            (_, ref) <- writtenIn(p.method).toList
            call     <- ref._argumentIn.collect { case c: Call => c }.toList
            if !call._callOut.exists { case m: Method => !m.isExternal; case _ => false }
            given_    <- RubyBlocks.handedTo(call, p)
            (name, _) <- namesIn(given_)
          yield OtherName(name, ref, GivesSame.contains(call.name) && call.name != "each")
      case _ => Nil
    (given_ ++ taken ++ handed).filter(o => declarationOf(o.name).forall(_ != declared))
  end otherNames

  /** Every name by which the object that is changed at `place` can be reached. `a` in `a[:b][:c] =
    * x` holds what is changed.
    */
  private def reachedBy(place: Expression): List[OtherName] =
    val direct = heldByTemporary(place).getOrElse(place)
    val found  = mutable.LinkedHashMap.empty[Long, OtherName]
    var work   = namesIn(direct).map((n, same) => OtherName(n, place, same && n == place))
    while work.nonEmpty && found.size < Limits.RubyNames do
      val next =
          for
            known    <- work
            declared <- declarationOf(known.name).toList
            other    <- otherNames(declared, place)
          yield other.copy(isSame = known.isSame && other.isSame)
      work = next.filterNot(o => found.contains(o.name.id())).distinctBy(_.name.id())
      work.foreach(o => found(o.name.id()) = o)
    found.values.toList

  private lazy val changedByOtherNames: List[(Expression, List[OtherName])] =
      changed.map { place =>
        val names = reachedBy(place)
        place -> (if isKnownChange(place) then names else names.filter(_.isSame))
      }.filter(_._2.nonEmpty)

  /** Whether the object is certainly another afterwards. A call of a method that is not known, such
    * as `user.touch`, may only read it; what holds the object is then left as it is.
    */
  private def isKnownChange(place: Expression): Boolean =
      place.argumentIndex != 0 || place._argumentIn.collectFirst { case c: Call => c }.exists(c =>
          RubyDefUse.changesReceiver(c) || RubyDefUse.isResolved(c)
      )

  private def linkOtherNames(dstGraph: DiffGraphBuilder): Unit =
    changedByOtherNames.foreach { (place, names) =>
      val change = occurrence(place)
      names.foreach { other =>
        val key = if other.isSame then change.key else None
        declarationOf(other.name) match
          case Some(declared) =>
              linkChange(change.at, key, occurrencesOf(declared), Some(other.since), dstGraph)
              linkToCaller(change.at, declared, dstGraph)
          case None =>
              fieldIn(other.name).foreach { field =>
                val near = methodsAround(change.method).lastOption.map(_._1).toList
                    .flatMap(_.ast.collectAll[Call]).filter(c =>
                        c.name == Operators.fieldAccess && fieldOf(c).contains(field)
                    )
                linkChange(change.at, key, near.map(occurrence), None, dstGraph)
              }
      }
    }
    // a block that changes its own parameter, or one of the method around it
    changed.foreach { place =>
      val direct = heldByTemporary(place).getOrElse(place)
      namesIn(direct).flatMap((name, _) => declarationOf(name)).filter {
          case p: MethodParameterIn => p.method != place.method || isBlock(p.method)
          case _                    => false
      }.foreach(linkToCaller(occurrence(place).at, _, dstGraph))
    }
  end linkOtherNames

  private def fieldIn(name: Expression): Option[Field] = name match
    case c: Call => fieldOf(c)
    case _       => None

  /** Links a change to the reads, among `all`, that come after it. */
  private def linkChange(
    at: Expression,
    key: Option[String],
    all: List[Occurrence],
    since: Option[CfgNode],
    dstGraph: DiffGraphBuilder
  ): Unit =
      if since.forall(holdsUntil(_, at, all)) then
        val around = methodsAround(at.method)
        all.filter(r => !r.isReplaced && r.at != at && key.forall(k => r.key.forall(_ == k)))
            .take(Limits.RubyReadsOfName).foreach { read =>
              val outside = methodsAround(read.method).map(_._1)
              around.find((m, _) => outside.contains(m)).foreach { (common, writing) =>
                  if writing.exists(isKept) ||
                    reaches(common, Some(writing.getOrElse(at)), read, all)
                  then link(at, read.variable, dstGraph)
              }
            }

  /** The caller sees what a method changes in an object that it was given. */
  private def linkToCaller(
    at: Expression,
    declared: Declaration,
    dstGraph: DiffGraphBuilder
  ): Unit = declared match
    case p: MethodParameterIn if isItselfAt(p, at) =>
        p.asOutput.foreach(addEdge(at, _, dstGraph))
        // `user.tap { |u| u.name = x }` returns the user
        if isBlock(p.method) then
          writtenIn(p.method).toList.flatMap(_._2._argumentIn).collect {
              case c: Call if RubyBlocks.returnsReceiver(c) => c
          }.foreach(addEdge(at, _, dstGraph))
    case _ =>

  /** Whether the parameter is still what the method or block was given. */
  private def isItselfAt(param: MethodParameterIn, at: CfgNode): Boolean =
      placeIn(param.method, at).exists(place =>
          !occurrencesOf(param).flatMap(_.assignment).exists(a =>
              a.method == param.method && order.dominatorsOf(place).contains(a)
          )
      )

  // ---- instance variables, class variables, globals and constants ----

  /** A variable that is no local one, by what it belongs to: a class, a constant or the program. */
  private case class Field(owner: String, name: String)

  private def linkFields(dstGraph: DiffGraphBuilder): Unit =
    val named = cpg.call.nameExact(Operators.fieldAccess).filterNot(_._receiverIn.hasNext)
        .flatMap(access => fieldOf(access).orElse(storeOf(access)).map(_ -> access)).l ++
        // a constant of a script is a local variable of its `<main>`
        cpg.identifier.filter(i => i.name.headOption.exists(_.isUpper))
            .map(i =>
                Field(Program, i.name) -> i
            ) ++ changedThroughTemporaries ++ changedThroughReaders ++ librarySettings
    val accesses = named.map((field, access) => field -> occurrence(access)) ++
        changedByOtherNames.flatMap { (place, names) =>
          val change = occurrence(place)
          names.flatMap(other =>
              fieldIn(other.name).map(_ -> (if other.isSame then change
                                            else change.copy(key = None)))
          ).distinctBy(_._1)
        }
    val inside = changedInside.toList.groupBy(_._1.name)
    accesses.groupBy(_._1.name).foreach { (name, sameName) =>
      val all    = sameName
      val seeing = mutable.HashMap.empty[Long, Set[Long]]
      def seenIn(write: Occurrence): Set[Long] =
          seeing.getOrElseUpdate(write.at.id(), methodsSeeing(write, all.map(_._2)))
      // those of a method and of the blocks in it
      val byOutermost = all.map(_._2).groupBy(o => methodsAround(o.method).last._1)
      def hasBlocks(write: Occurrence): Boolean =
          byOutermost(methodsAround(write.method).last._1).exists(_.method != write.method)
      val writes = (all ++ inside.getOrElse(name, Nil)).filter(_._2.isWrite)
          .filter((_, w) =>
              !w.variable.isInstanceOf[TypeRef] || RubyDefUse.isAssigned(w.at)
          )
          .filter((_, w) => w.isLeft || hasBlocks(w) || seenIn(w).nonEmpty)
      if writes.nonEmpty then
        val byOwner  = all.groupMap(_._1.owner)(_._2)
        val byMethod = all.map(_._2).groupBy(_.method)
        def reachesInMethod(write: Occurrence, read: Occurrence): Boolean =
          val outermost = methodsAround(read.method).last._1
          val near      = byOutermost.getOrElse(outermost, Nil)
          outermost == methodsAround(write.method).last._1 &&
          (write.method != read.method || isBlock(write.method)) && reaches(write, read, near) ||
          write.method != read.method && write.isLeft && isWrittenByCall(write, read, near)
        writes.groupMap((field, write) =>
            (field.owner, applications.rootOf(write.method.filename))
        )(_._2).foreach { case ((owner, _), writes) =>
            val file = writes.head.method.filename
            val reads = byOwner.iterator.filter((other, _) => isShared(name, owner, other))
                .flatMap(_._2).filterNot(r =>
                    r.isReplaced || applications.areSeparate(file, r.method.filename)
                ).toList
            val near =
                if writes.size.toLong * reads.size <= Limits.RubyPairsBetweenFiles then
                  (_: Occurrence, _: Occurrence) =>
                      true
                else
                  (w: Occurrence, r: Occurrence) => w.method.filename == r.method.filename
            val exposed = mutable.HashMap.empty[Long, Boolean]
            val left    = mutable.HashMap.empty[Long, Boolean]
            (for
              write <- writes.iterator
              read  <- reads.iterator
              if write.at != read.at && near(write, read) && write.overlaps(read)
              if !isOfClass(write) || read.at != read.variable
              if !areOfClassAndObject(write, read) && !areOfClassAndObject(read, write)
              // `session[:user]` is kept for the next request
              if !write.variable.code.startsWith("self.@") ||
                  mayRunBefore(write.method, read.method)
              if write.key.isDefined || !read.variable.isInstanceOf[TypeRef]
              // what `@user.tags << x` changes is read through an element of `@user`
              if !isInside(write) || read.at != read.variable
              if write.method != read.method &&
                  (left.getOrElseUpdate(write.at.id(), isLeftBehind(write, byMethod)) ||
                      seenIn(write)(read.method.id())) &&
                  exposed.getOrElseUpdate(
                    read.variable.id(),
                    isOpenBefore(read, byMethod)
                  ) || reachesInMethod(write, read)
            yield (write, read)).take(Limits.RubyLinks).foreach(linkWriteToRead(_, _, dstGraph))
        }
        if name.startsWith("@") && templates.exist then
          linkWithTemplates(
            writes.filter((_, w) => isLeftBehind(w, byMethod)),
            all.filterNot((_, read) =>
                read.isReplaced || !isOpenBefore(read, byMethod)
            ),
            dstGraph
          )
      end if
    }
  end linkFields

  /** Whether the value is still there at the end of the method, for a block that around it. */
  private def isLeftBehind(write: Occurrence, all: Map[Method, List[Occurrence]]): Boolean =
      write.isLeft && ((write.method, write.at) :: places(write)).forall { (method, place) =>
        val next = order.after(place)
        val end  = order.dominatorsOf(method.methodReturn)
        !all.getOrElse(method, Nil).flatMap(_.assignment).exists(a =>
            !write.assignment.contains(a) && next.contains(a) && end.contains(a) &&
                !order.after(a).contains(place)
        )
      }

  /** Whether the value may be from before the method, for a block that around it. */
  private def isOpenBefore(read: Occurrence, all: Map[Method, List[Occurrence]]): Boolean =
      !read.isReplaced && read.isExposed(all(read.method)) && places(read).forall {
          (method, place) =>
            val before = order.dominatorsOf(place)
            !all.getOrElse(method, Nil).flatMap(_.assignment).exists(before.contains)
      }

  /** The methods around the block of a variable, each with the place of the block in it, up to one
    * that is run at any time.
    */
  private def places(variable: Occurrence): List[(Method, MethodRef)] =
      methodsAround(variable.method).collect { case (method, Some(place)) => method -> place }
          .takeWhile((_, place) => !isKept(place))

  private lazy val templates =
      new RubyTemplates(cpg, name => ancestorsByName.getOrElse(name, Set.empty) + name)

  private def linkWithTemplates(
    writes: List[(Field, Occurrence)],
    reads: List[(Field, Occurrence)],
    dstGraph: DiffGraphBuilder
  ): Unit =
      for
        (writer, write) <- writes
        (reader, read)  <- reads
        from = write.method.filename
        to   = read.method.filename
        if from != to && write.overlaps(read)
        if RubyTemplates.isTemplate(to) &&
            templates.isSharedWith(to, lastName(writer.owner), from) ||
            RubyTemplates.isTemplate(from) &&
            templates.isSharedWith(from, lastName(reader.owner), to) ||
            templates.isHelperOf(lastName(reader.owner), to, lastName(writer.owner), from)
      do linkWriteToRead(write, read, dstGraph)

  /** `name` of `render "form", name: v` is read in the template like a method without arguments. */
  private def linkLocalsOfTemplates(dstGraph: DiffGraphBuilder): Unit =
    val given_ = templates.locals.toList
    if given_.nonEmpty then
      val reads = cpg.call.nameExact(Operators.fieldAccess).filter(c =>
          RubyTemplates.isTemplate(c.method.filename) && c.argumentOption(1).exists(
            _.code == "self"
          )
      ).flatMap(c =>
          c.argumentOption(2).collect { case f: FieldIdentifier =>
              (c.method.filename, f.code) -> c
          }
      ).l.groupMap(_._1)(_._2)
      given_.foreach((value, name, file) =>
          reads.getOrElse((file, name), Nil).foreach(link(value, _, dstGraph))
      )

  /** `QUEUE << x` and `$queue << x`, which are written `(<tmp-0> = QUEUE) << x`: the temporary is
    * the constant or global variable.
    */
  private def changedThroughTemporaries: Iterator[(Field, Expression)] =
      cpg.call.nameExact(Operators.assignment).flatMap { a =>
          for
            tmp <- a.argumentOption(1).collect {
                case i: Identifier if i.name.startsWith("<tmp-") => i
            }
            constant <- a.argumentOption(2).collect {
                case c: Call if c.name == Operators.fieldAccess => c
            }
            field <- fieldOf(constant).filter(f => f.name.startsWith("$") || f.name.head.isUpper)
            call <- Iterator.iterate(a: AstNode)(_.astParent).drop(1).take(3).collectFirst {
                case c: Call if c.name != Operators.fieldAccess && c.name != Operators.assignment =>
                    c
            }
            changed <-
                call.argumentOption(0).collect { case i: Identifier if i.name == tmp.name => i }
            if !RubyDefUse.isUnchangedByCall(changed)
            if holdsData(field.name) || RubyDefUse.changesReceiver(call)
          yield field -> changed
      }

  /** A global variable, or a constant that the program assigns. Any other constant is a class,
    * which keeps nothing of what it is called with: `YAML.load(x)`.
    */
  private def holdsData(name: String): Boolean =
      name.startsWith("$") || classesOfConstants.contains(name)

  /** `@user.address.street = x` and `@user.tags << x` change an object that `@user` holds. */
  private def changedInside: Iterator[(Field, Occurrence)] =
    val replaced = cpg.call.nameExact(Operators.assignment).argument(1).collect {
        case target: Call => (target: Expression, target, true)
    }
    // `@user.connection.insert(sql)` stores a row and is no change of the connection
    val changed = cpg.call.filter(c =>
        RubyDefUse.changesReceiver(c) && !StoresElsewhere.contains(c.name)
    ).flatMap(_.argumentOption(0)).collect {
        case i: Identifier => RubyDefUse.changedPlace(i).map((i, _, false))
        // `@rows[:a][:b] << x`, where no temporary stands for the element
        case e: Call if e.name == Operators.indexAccess => Some((e, e, true))
    }.flatten
    (replaced ++ changed).flatMap { (at, place, isTarget) =>
        for
          variable <- RubyDefUse.objectsAround(place).collect {
              case c: Call if c.name == Operators.fieldAccess => c
          }
          // `@user.name = x` is an occurrence of `@user` by itself
          if !isTarget || !variable._argumentIn.contains(place)
          field <- fieldOf(variable).filter(_.name.startsWith("@"))
        yield field -> Occurrence(variable, at, occurrence(variable).key)
    }
  end changedInside

  private def isInside(write: Occurrence): Boolean =
      write.at != write.variable && write.at.isInstanceOf[Identifier]

  /** `Settings[:path]` and `Settings.path` of a class that is not in the program, where such an
    * element is assigned.
    */
  private def librarySettings: Iterator[(Field, Expression)] =
      cpg.typeRef.filter(accessOf(_).isDefined).l.groupBy(_.code.split("::").last).iterator
          .filter((_, refs) =>
              refs.exists { ref =>
                val o = occurrence(ref)
                o.key.isDefined && RubyDefUse.isAssigned(o.at)
              }
          ).flatMap((name, refs) => refs.map(Field(Program, name) -> _))

  /** The methods that return an instance variable, and the variable: `attr_reader :items` and `def
    * items; @items ||= []; end`.
    */
  private lazy val readers: List[(Method, Field)] =
      cpg.method.isExternal(false).filter(m => !m.parameter.exists(_.index > 0)).flatMap { m =>
          m.ast.isReturn.astChildren.collect {
              case c: Call if c.name == Operators.fieldAccess => c
          }.flatMap(fieldOf).filter(_.name.startsWith("@")).l.distinct match
            case field :: Nil => Some(m -> field)
            case _            => None
      }.l

  private lazy val readersByName: Map[String, List[(Method, Field)]] = readers.groupBy(_._1.name)

  /** `cart.items << x`, `items.push(x)` and `cart.items[:a] = x` change what an instance variable
    * holds, where `items` returns it.
    */
  private def changedThroughReaders: Iterator[(Field, Expression)] =
      if readers.isEmpty then Iterator.empty
      else
        val inPlace = cpg.identifier.filter(_.argumentIndex == 0).flatMap(i =>
            RubyDefUse.changedPlace(i).filterNot(_ => RubyDefUse.isUnchangedByCall(i)).map(_ -> i)
        )
        val elements = cpg.call.nameExact(Operators.assignment).argument(1).collect {
            case element: Call if element.name == Operators.indexAccess => element
        }.flatMap(_.argumentOption(1)).collect { case place: Call => place -> place }
        (inPlace ++ elements).flatMap((place, changed) => fieldRead(place).map(_ -> changed))

  /** The instance variable whose value an attribute of an object, or a call of its reader, is. */
  private def fieldRead(place: Call): Option[Field] =
      if place.name != Operators.fieldAccess then
        val called = place._callOut.collect { case m: Method => m.id() }.toSet
        readersByName.getOrElse(place.name, Nil).collectFirst {
            case (m, field) if called(m.id()) => field
        }
      else
        for
          name    <- place.argumentOption(2).map(_.code)
          named   <- readersByName.get(name)
          fitting <- place.argumentOption(1).map(ownersOf(_, place.method, named)(_._2.owner))
          single  <- Option.when(fitting.sizeIs == 1)(fitting.head._2)
        yield single

  /** The `candidates` that an object made, or named, by `base` can have; all when it is unknown. */
  private def ownersOf[T](base: Expression, method: Method, candidates: List[T])(
    classOfCandidate: T => String
  ): List[T] =
    val owner = base match
      case i: Identifier if i.name == "self" => Some(classOf(method))
      case _ => madeIn(base).orElse(
            constantIn(base).filterNot(classesOfConstants.contains)
          )
    owner match
      case Some(o) => candidates.filter(c => isShared("@", o, classOfCandidate(c)))
      case None    => candidates

  /** `self.path = v` calls the writer `path=` of the class, as does `Config.path = v`. */
  private def linkWriters(dstGraph: DiffGraphBuilder): Unit =
    val writers =
        cpg.method.isExternal(false).filter(m => Writer.matches(m.name))
            .l.groupBy(_.name.stripSuffix("="))
    if writers.nonEmpty then
      val accesses = cpg.call.nameExact(Operators.fieldAccess).l
      lazy val assigned = accesses.map(occurrence).filter(_.isReplaced)
          .groupBy(o => (o.method.id(), RubyDefUse.textOf(o.variable)))
      accesses.foreach { access =>
          for
            name       <- access.argumentOption(2).collect { case f: FieldIdentifier => f.code }
            candidates <- writers.get(name)
            assignment <- occurrence(access).assignment
            value      <- assignment.argumentOption(2)
            base       <- access.argumentOption(1)
            write = occurrence(access)
            if write.isLeft ||
                methodsSeeing(write, assigned((access.method.id(), RubyDefUse.textOf(access)))).nonEmpty
          do
            val fitting = ownersOf(base, access.method, candidates)(classOf)
            // where the class is not known, each that has such a writer
            (if fitting.sizeIs <= Limits.RubyWriters then fitting else Nil).flatMap(
              _.parameter.filter(_.index == 1)
            ).flatMap(_._refIn).foreach {
                case use: Identifier => link(value, use, dstGraph)
                case _               =>
            }
      }
    end if
  end linkWriters

  /** `ContactForm.new(name: v)` of a class that leaves the constructor to a library, such as
    * ActiveModel, sets the attribute `name`. Given a hash that is not written out, an ActiveModel
    * class can have any attribute set. A `SimpleDelegator` answers with what it is made of.
    */
  private def linkAttributesOfNew(dstGraph: DiffGraphBuilder): Unit =
    // a class that writes no constructor has an empty one in the graph, without code
    val created = cpg.call.nameExact("initialize").flatMap(c =>
        New.findFirstMatchIn(c.code).map(m => c -> m.group(1).split("::").last)
    )
    val assigned = cpg.call.nameExact(SetsAttributes.toSeq*).flatMap(c =>
        c.argumentOption(0).flatMap {
            case self: Identifier if self.name == "self" => Some(lastName(classOf(c.method)))
            case base => modelOf(base, receiverOf(c)).orElse(
                  Option.when(c.name == "assign_attributes")(madeIn(base).map(lastName)).flatten
                )
        }.map(c -> _)
    )
    // `user.name = v` of a record, whose columns have no writer in the program
    if records.nonEmpty then
      cpg.call.nameExact(Operators.assignment).foreach { a =>
          for
            case target: Call <- a.argumentOption(1)
            name  <- columnOf(target)
            base  <- target.argumentOption(1)
            value <- a.argumentOption(2)
            if !value.isInstanceOf[Literal]
            owner          <- modelOf(base, withoutTemporaries(base.code))
            (column, read) <- columnsReadIn(owner) if column == name
          do link(value, read, dstGraph)
      }
      // `user.update_attribute(:name, v)`
      cpg.call.nameExact("update_attribute", "update_column").foreach { call =>
          for
            case name: Literal <- call.argumentOption(1)
            base           <- call.argumentOption(0)
            value          <- call.argumentOption(2)
            owner          <- modelOf(base, receiverOf(call))
            (column, read) <- columnsReadIn(owner) if column == nameIn(name)
          do link(value, read, dstGraph)
      }
    end if
    // `user.create_profile!(name: v)` of `has_one :profile`
    val built = if records.isEmpty then Nil
    else
      cpg.call.name("(?:create|build)_\\w+!?").flatMap(c =>
          recordNamed(c.name.stripSuffix("!").replaceFirst("^[a-z]+_", "")).map(c -> _)
      ).l
    (created ++ assigned ++ built).filter((c, _) =>
        !c._callOut.exists { case m: Method => m.code.startsWith("def "); case _ => false }
    ).foreach { (made, name) =>
      for
        argument <- made.argument.filter(a =>
            a.argumentIndex != 0 && !a.isInstanceOf[Literal] && !isFunction(a)
        )
        if argument.argumentName.isDefined || activeModels.contains(name)
        owner <- familyOf(name)
        read  <- exposedReads.getOrElse(owner, Nil)
        if argument.argumentName.forall(n => fieldName(read.variable) == s"@$n")
      do link(argument, read.variable, dstGraph)
      // `User.create(params[:user])` can set each column of a record
      for
        argument <- made.argument.filter(a =>
            a.argumentIndex > 0 && a.argumentName.isEmpty && !a.isInstanceOf[Literal] &&
                !isFunction(a)
        )
        if records.contains(name) && !activeModels.contains(name)
        (column, read) <- columnsReadIn(name) ++ columnsOfNested(name)
        if !SetByDatabase.contains(column) &&
            mayAssign(argument, name, column)
      do link(argument, read, dstGraph)
      for
        argument <- made.argument.filter(a => a.argumentIndex != 0 && !a.isInstanceOf[Literal])
        if records.contains(name)
        (column, read) <- byNameIn(name) if argument.argumentName.contains(column)
      do link(argument, read, dstGraph)
      // `after_create { WelcomeJob.perform_later(self) }` hands on the record
      for
        argument <- made.argument.filter(a =>
            a.argumentIndex != 0 && !a.isInstanceOf[Literal] && !isFunction(a)
        )
        if records.contains(name)
        self <- handedOnBy.getOrElse(name, Nil)
      do link(argument, self, dstGraph)
      // the writers that a record has of its own are called with these values
      for
        argument <- made.argument.filter(a =>
            a.argumentIndex != 0 && !a.isInstanceOf[Literal] && !isFunction(a)
        )
        if records.contains(name) || activeModels.contains(name)
        owner           <- familyOf(name)
        (column, value) <- writersOf.getOrElse(owner, Nil)
        if argument.argumentName.fold(mayAssign(argument, name, column))(_ == column)
      do link(argument, value, dstGraph)
    }
  end linkAttributesOfNew

  /** Where the callbacks of a record have the record itself as an argument. */
  private lazy val handedOnBy: Map[String, List[Identifier]] =
    val callbacks = cpg.call.name(RecordCallback).l
    val names = callbacks.flatMap(c =>
        c.argument.collect {
            case l: Literal if l.argumentName.isEmpty => (lastName(classOf(c.method)), nameIn(l))
        }
    ).toSet
    val blocks = callbacks.flatMap(_.argument.collectAll[MethodRef]).flatMap(_._refOut)
        .collectAll[Method].map(_.id()).toSet
    if callbacks.isEmpty then Map.empty
    else
      cpg.identifier.nameExact("self").filter(i =>
          i.argumentIndex > 0 && i.inCall.exists(!_.name.startsWith("<operator>"))
      ).map(i => lastName(classOf(i.method)) -> i).filter((record, i) =>
          records.contains(record) && methodsAround(i.method).exists((m, _) =>
              blocks.contains(m.id()) || names.contains((record, m.name))
          )
      ).toList.groupMap(_._1)(_._2)

  /** `LineItem` for `line_item` and `line_items` */
  private def recordNamed(name: String): Option[String] =
      records.find(r => collectionOf(r) == name || pathOf(r) == name)

  /** What `User.create(profile_attributes: { name: v })` sets in the records that the class
    * `accepts_nested_attributes_for`.
    */
  private def columnsOfNested(record: String): List[(String, Expression)] =
      nestedIn.getOrElse(record, Nil).flatMap(name =>
          recordNamed(name).toList.flatMap(columnsReadIn).map((_, read) =>
              s"${name}_attributes" -> read
          )
      )

  private lazy val nestedIn: Map[String, List[String]] =
      cpg.call.nameExact("accepts_nested_attributes_for").flatMap(c =>
          c.argument.collect {
              case l: Literal if l.argumentName.isEmpty => lastName(classOf(c.method)) -> nameIn(l)
          }
      ).toList.groupMap(_._1)(_._2)

  /** A class and those it inherits from. A `Base` of the project is not that of ActiveRecord. */
  private def familyOf(name: String): Set[String] =
    val above = ancestorsByName.getOrElse(name, Set.empty)
    (if records.contains(name) then above - "Base" else above) + name

  /** Whether `User.create(values)` can set a column. In old versions of Rails the class lists the
    * ones that it can with `attr_accessible`, and in later ones the controller does with `permit`.
    */
  private def mayAssign(values: Expression, record: String, column: String): Boolean =
      accessible.get(record).forall(_.contains(column)) &&
          permittedIn(values).forall(_.contains(column))

  private lazy val accessible: Map[String, Set[String]] =
      cpg.call.nameExact("attr_accessible").toList
          .groupMap(c => lastName(classOf(c.method)))(c =>
              namesListedIn(c)
          ).collect {
              case (name, lists) if lists.forall(_.isDefined) => name -> lists.flatten.flatten.toSet
          }

  /** The names in `params.require(:user).permit(:name, tags: [])`, also when a method such as
    * `user_params` returns it.
    */
  private def permittedIn(values: Expression): Option[Set[String]] =
    def lists(node: AstNode): List[Option[Set[String]]] =
        // `params.permit(:title).merge(name: v)` has other names as well
        if node.ast.isCall.exists(c => AddsNames.contains(c.name) || RubyDefUse.isAssigned(c)) then
          None :: Nil
        else node.ast.isCall.nameExact("permit").map(namesListedIn).l
    val found = lists(values) match
      case Nil =>
          values match
            case call: Call => call._callOut.collectAll[Method].filterNot(_.isExternal).toList match
                  case single :: Nil => lists(single)
                  case _             => Nil
            case _ => Nil
      case own => own
    Option.when(found.nonEmpty && found.forall(_.isDefined))(found.flatten.flatten.toSet)

  private val AddsNames = Set("merge", "merge!", "update", "reverse_merge", "deep_merge", "tap")

  private def namesListedIn(call: Call): Option[Set[String]] =
    val names = call.argument.filter(_.argumentIndex > 0).map {
        case l: Literal if l.argumentName.isEmpty => Some(nameIn(l))
        case other                                => other.argumentName
    }.l
    Option.when(names.forall(_.isDefined))(names.flatten.toSet)

  /** The classes of the project whose objects are rows of a table. */
  private lazy val records: Set[String] = heirsOf("ActiveRecord", "ApplicationRecord")

  /** Where the methods and callbacks of a record read `name` of their own object. */
  private def attributesReadIn(record: String): List[Occurrence] =
      readsOfRecords.getOrElseUpdate(
        record,
        familyOf(record).toList
            .flatMap(exposedReads.getOrElse(_, Nil)).filter(o =>
                isOnSelf(o.variable) && !o.variable.code.startsWith("self.@") &&
                    !associations.contains(fieldName(o.variable).stripPrefix("@"))
            )
      )

  private val readsOfRecords = mutable.HashMap.empty[String, List[Occurrence]]

  /** The same with the names of the columns, and with `self[:name]` and `read_attribute(:name)`. */
  private def columnsReadIn(record: String): List[(String, Expression)] =
      attributesReadIn(record).map(o => fieldName(o.variable).stripPrefix("@") -> o.variable) ++
          byNameIn(record)

  private def byNameIn(record: String): List[(String, Expression)] =
      familyOf(record).toList
          .flatMap(readByName.getOrElse(_, Nil))

  private lazy val readByName: Map[String, List[(String, Expression)]] =
      if records.isEmpty then Map.empty
      else
        val elements = cpg.call.nameExact(Operators.indexAccess).filter(c =>
            c.argumentOption(1).exists(_.code == "self") && !RubyDefUse.isAssigned(c)
        )
        val calls = cpg.call.nameExact("read_attribute").filter(
          _.argumentOption(0).forall(_.code == "self")
        )
        (elements.flatMap(c => columnOf(c).map(c -> _)) ++ calls.flatMap(c =>
            c.argumentOption(1).collect { case l: Literal => c -> nameIn(l) }
        )).map((c, column) => lastName(classOf(c.method)) -> (column -> c)).toList
            .groupMap(_._1)(_._2)

  /** Where the writers `name=` of a class use what they are given. */
  private lazy val writersOf: Map[String, List[(String, Expression)]] =
      cpg.method.isExternal(false).filter(m => Writer.matches(m.name) && !isOfClassItself(m))
          .flatMap(m =>
              m.parameter.filter(_.index == 1).flatMap(_._refIn).collectAll[Identifier].map(use =>
                  lastName(classOf(m)) -> (m.name.stripSuffix("=") -> use)
              )
          ).toList.groupMap(_._1)(_._2)

  /** `name` in `user.name` and in `user[:name]` */
  private def columnOf(access: Call): Option[String] =
      if access.name == Operators.fieldAccess then Some(fieldName(access).stripPrefix("@"))
      else if access.name == Operators.indexAccess then
        access.argumentOption(2).collect { case l: Literal => nameIn(l) }
      else None

  private def nameIn(literal: Literal): String = literal.code.replaceAll("[:\"']", "")

  /** `comments` of `has_many :comments`: other records, and no column */
  private lazy val associations: Set[String] =
      cpg.call.nameExact("has_many", "has_one", "belongs_to", "has_and_belongs_to_many")
          .flatMap(_.argumentOption(1)).collectAll[Literal]
          .map(_.code.stripPrefix(":").replaceAll("[\"']", "")).toSet

  /** The record that `user` stands for after `user = User.find(id)`, and in `User.create(...)`,
    * `User.where(...).first_or_create(...)` and `blog.posts.build(...)`.
    */
  private def modelOf(base: Expression, text: String): Option[String] =
      ReceiverClass.findFirstMatchIn(text).map(m => lastPart(m.group(1))) match
        case found @ Some(_) => found.filter(records.contains)
        case None =>
            val held = base match
              case i: Identifier if i.name != "self" && !i.name.startsWith("<tmp") =>
                  i.method.ast.isCall.nameExact(Operators.assignment).filter(
                    _.argumentOption(1).exists(_.code == i.name)
                  ).argument(2).l
              case _ if text.startsWith("self.@") || text.startsWith("@") =>
                  valuesOfFields.getOrElse(
                    (classOf(base.method), text.stripPrefix("self.")),
                    Nil
                  )
              case _ => Nil
            val made = held.filterNot(_.isInstanceOf[Literal]).map {
                case block: Block => newIn(block).map(lastName)
                case value => ReceiverClass.findFirstMatchIn(withoutTemporaries(value.code))
                        .map(m => lastPart(m.group(1)))
            }.distinct
            if held.nonEmpty then
              Option.when(made.sizeIs == 1)(made.head).flatten.filter(records.contains)
            else
              yieldedBy(base).orElse(records.find(r => text.endsWith("." + collectionOf(r))))

  /** The record in `User.create { |user| ... }` and `User.where(...).find_each { |user| ... }` */
  private def yieldedBy(base: Expression): Option[String] = base match
    case i: Identifier =>
        i._refOut.collectAll[MethodParameterIn].filter(_.index == 1)
            .flatMap(p => referencesTo.getOrElse(p.method.fullName, Nil))
            .flatMap(_._argumentIn).collectAll[Call].flatMap {
                case c if c.name == "initialize" =>
                    New.findFirstMatchIn(c.code).map(m => lastPart(m.group(1)))
                        .filter(records.contains)
                case c if YieldsRecord.contains(c.name) =>
                    c.argumentOption(0).flatMap(on => modelOf(on, receiverOf(c)))
                case _ => None
            }.l.distinct match
          case single :: Nil => Some(single)
          case _             => None
    case _ => None

  private def lastPart(constant: String): String = constant.split("::").last

  /** `User.where(a).create` in `(<tmp-1> = User.where(a)).create` */
  private def withoutTemporaries(code: String): String = code.replaceAll("[()]|<tmp-\\d+> = ", "")

  /** What a call is called on, as it is written. */
  private def receiverOf(call: Call): String =
    val code = withoutTemporaries(call.code)
    code.take(code.indexOf(s".${call.name}").max(0))

  /** What the methods of a class assign to `@user`. */
  private lazy val valuesOfFields: Map[(String, String), List[Expression]] =
      cpg.call.nameExact(Operators.assignment).flatMap { a =>
          for
            case target: Call <- a.argumentOption(1)
            if target.code.startsWith("self.@")
            value <- a.argumentOption(2)
          yield (classOf(a.method), target.code.stripPrefix("self.")) -> value
      }.toList.groupMap(_._1)(_._2)

  /** `line_item` for `LineItem` */
  private def pathOf(record: String): String =
      record.replaceAll("([a-z0-9])([A-Z])", "$1_$2").toLowerCase

  /** `line_items` for `LineItem` */
  private def collectionOf(record: String): String =
    val name = pathOf(record)
    if name.endsWith("y") then name.dropRight(1) + "ies"
    else if name.endsWith("s") then name + "es"
    else name + "s"

  /** `@env` in `class Request < Rack::Request` after `Request.new(env)`. The constructor is not in
    * the project, and no class of the project sets the variable, so the library has set it from
    * what the constructor was given.
    */
  private def linkFieldsOfLibrary(dstGraph: DiffGraphBuilder): Unit =
    // `name` alone has the same field name as `@name`, and may be any method
    val read = exposedReads.values.flatten.toList.filter(o =>
        o.variable.code.startsWith("self.@") && !isOfClassItself(o.method)
    ).groupBy(o => classOf(o.method))
    if read.nonEmpty then
      def isOfProject(call: Call) =
          call._callOut.exists { case m: Method => m.code.startsWith("def "); case _ => false }
      val made = cpg.call.nameExact("initialize").filterNot(isOfProject).flatMap { c =>
        val known = c._callOut.collectAll[Method].filterNot(_.isExternal).map(classOf).toSet
        New.findFirstMatchIn(c.code).map(m => m.group(1).replace("::", ".")).toList
            .flatMap(n => if known.nonEmpty then known else classNamed(n, classOf(c.method)))
            .map(c -> _)
      }
      val above = cpg.call.nameExact("super").filter(_.method.name == "initialize")
          .filterNot(isOfProject).map(c => c -> classOf(c.method))
      for
        (call, owner) <- made ++ above
        argument <- call.argument.filter(a =>
            a.argumentIndex != 0 && a.argumentName.isEmpty && !a.isInstanceOf[Literal] &&
                !isFunction(a)
        )
        reader <- ancestorsByClass.getOrElse(owner, Set.empty) + owner
        place  <- read.getOrElse(reader, Nil)
        name = fieldName(place.variable)
        if !setInProject.getOrElse(name, Set.empty).exists(isShared(name, _, owner))
      do link(argument, place.variable, dstGraph)
    end if
  end linkFieldsOfLibrary

  /** `Shop.Cart` for `Cart` in a method of `Shop.Till`, or else the only class of that name. */
  private def classNamed(name: String, from: String): Option[String] =
      Iterator.iterate(from)(s => s.take(s.lastIndexOf('.').max(0))).takeWhile(_.nonEmpty)
          .map(around => s"$around.$name").concat(Iterator(name))
          .find(ancestorsByClass.contains).orElse {
              val found = classesByLastName.getOrElse(lastName(name), Nil)
                  .filter(_.endsWith(s".$name"))
              Option.when(found.sizeIs == 1)(found.head)
          }

  private lazy val classesByLastName: Map[String, List[String]] =
      ancestorsByClass.keysIterator.toList.groupBy(lastName)

  /** The classes that assign each instance variable or have a writer for it. */
  private lazy val setInProject: Map[String, Set[String]] =
    val assigned = cpg.call.filter(c => RubyDefUse.isAssignment(c.name)).flatMap(a =>
        a.argumentOption(1).collect {
            case t: Call if t.name == Operators.fieldAccess && isOnSelf(t) =>
                fieldName(t) -> classOf(t.method)
        }
    )
    val writers = cpg.method.isExternal(false).filter(m => Writer.matches(m.name))
        .map(m => s"@${m.name.stripSuffix("=")}" -> classOf(m))
    (assigned ++ writers).toList.groupMap(_._1)(_._2).view.mapValues(_.toSet).toMap

  /** The reads of instance variables that their method does not assign before, by the name of the
    * class they are in.
    */
  private lazy val exposedReads: Map[String, List[Occurrence]] =
      cpg.call.nameExact(Operators.fieldAccess).filterNot(_._receiverIn.hasNext)
          .filter(c => fieldName(c).startsWith("@")).map(occurrence).l
          .groupBy(o => (o.method, fieldName(o.variable))).values.flatMap { all =>
              all.filter(o => !o.isReplaced && o.isExposed(all))
          }.toList.groupBy(o => lastName(classOf(o.method)))

  /** `options.each { |k, v| instance_variable_set("@#{k}", v) }` can set each instance variable of
    * the class that is not assigned before it is read, and `send("#{k}=", v)` each that has a
    * writer.
    */
  private def linkComputedAttributes(dstGraph: DiffGraphBuilder): Unit =
    val calls = cpg.call.nameExact(SetsByName.toSeq*).filter { call =>
        call.argumentOption(0).forall(_.code == "self") &&
        call.argumentOption(1).exists(name =>
            !name.isInstanceOf[Literal] && name.code.contains("#{") &&
                (call.name == "instance_variable_set" || name.code.endsWith("=\""))
        )
    }.l
    if calls.nonEmpty then
      // `other.name` is an attribute of another object
      val reads = exposedReads.values.flatten.filter(o =>
          isOnSelf(o.variable) && !isOfClassItself(o.method)
      ).toList.groupBy(o => classOf(o.method))
      // the code of a writer made by `attr_accessor :name` is `def name= (...)`
      val (written, generated) =
          cpg.method.isExternal(false).filter(m => Writer.matches(m.name) && !isOfClassItself(m))
              .toList.partition(!_.code.endsWith("(...)"))
      val attributes     = generated.map(m => classOf(m) -> m.name.stripSuffix("=")).toSet
      val writersByClass = written.groupBy(classOf)
      for
        call <- calls
        owner = classOf(call.method)
        if !isOfClassItself(call.method)
        value <- call.argumentOption(2)
      do
        val isVariable = call.name == "instance_variable_set"
        reads.getOrElse(owner, Nil).filter { read =>
          val name = fieldName(read.variable).stripPrefix("@")
          read.method != call.method &&
          (if isVariable then read.variable.code.contains(s"@$name")
           else attributes.contains(owner -> name))
        }.foreach(read => link(value, read.variable, dstGraph))
        val called = if isVariable then Nil else writersByClass.getOrElse(owner, Nil)
        if called.sizeIs <= Limits.RubyWriters then
          called.filter(_ != call.method).flatMap(_.parameter.filter(_.index == 1))
              .flatMap(_._refIn).collectAll[Identifier].foreach(link(value, _, dstGraph))
    end if
  end linkComputedAttributes

  private def isOnSelf(access: Expression): Boolean = access match
    case c: Call => c.argumentOption(1).exists(_.code == "self")
    case _       => false

  /** False for `before_action :find_post, only: :show` and the action `edit`, when nothing else
    * calls the two methods.
    */
  private def mayRunBefore(setter: Method, reader: Method): Boolean =
      filters.isEmpty || {
          val filter = methodsAround(setter).last._1
          val action = methodsAround(reader).last._1
          filters.get(filter.name).forall { registered =>
            val inClass = registered.filter(f => isShared("@", classOf(f.method), classOf(filter)))
            filter == action || inClass.isEmpty || inClass.exists(runsFor(_, action.name)) ||
            filters.contains(action.name) || usedAsNames(action.name) ||
            usedAsNames(filter.name) || isCalled(filter) || isCalled(action)
          }
      }

  private def isCalled(method: Method): Boolean =
      method._callIn.hasNext || method._refIn.exists(_.isInstanceOf[MethodRef])

  /** Whether the filter runs for an action, also when its lists are not written out. */
  private def runsFor(filter: Call, action: String): Boolean =
    def listed(name: String): Option[Option[List[String]]] =
        filter.argument.find(_.argumentName.contains(name)).map {
            case l: Literal => Some(nameIn(l) :: Nil)
            case list: Call if list.name == Operators.arrayInitializer =>
                val names = list.argument.collectAll[Literal].map(nameIn).l
                Option.when(names.size == list.argument.size)(names)
            case _ => None
        }
    listed("only").forall(_.forall(_.contains(action))) &&
    listed("except").forall(_.forall(!_.contains(action)))

  /** `before_action :find_post`, by the name of the method. */
  private lazy val filters: Map[String, List[Call]] =
      cpg.call.nameExact(RunsBefore.toSeq*).flatMap(c =>
          c.argument.collect { case l: Literal if l.argumentName.isEmpty => nameIn(l) -> c }
      ).toList.groupMap(_._1)(_._2)

  /** `:current_post` in `helper_method :current_post`, which then runs from elsewhere. */
  private lazy val usedAsNames: Set[String] =
      cpg.literal.filter(l =>
          l.code.startsWith(":") && l.argumentName.isEmpty && l.inCall.exists(c =>
              !c.name.startsWith("<operator>") && !RunsBefore.contains(c.name) &&
                  !KeepsFromRunning.contains(c.name)
          )
      ).map(nameIn).toSet

  /** `self.class.instance_variable_get(:@x)` and the `@x` of an object of the class. A method that
    * `attr_accessor` declares may be one of the class.
    */
  private def areOfClassAndObject(one: Occurrence, other: Occurrence): Boolean =
      withoutTemporaries(one.variable.code).startsWith("self.class.@") &&
          other.variable.code.startsWith("self.@") && !isOfClassItself(other.method) &&
          !other.method.code.endsWith("(...)")

  /** `def self.run` and `class << self; def run` */
  private def isOfClassItself(method: Method): Boolean =
    val outer = methodsAround(method).last._1
    outer.astParentFullName.endsWith("<class>") ||
    outer._modifierViaAstOut.exists(_.modifierType == ModifierTypes.STATIC)

  private def fieldName(access: Expression): String = access match
    case c: Call => c.argumentOption(2).collect { case f: FieldIdentifier => f.canonicalName }
            .getOrElse("")
    case _ => ""

  /** The classes of the project that are `ActiveModel::Model`, `SimpleDelegator` and the like. */
  private lazy val activeModels: Set[String] = heirsOf("ActiveModel", "Delegat")

  /** The classes of the project that inherit from a class or include a module with such a name. */
  private def heirsOf(names: String*): Set[String] =
    val direct = cpg.typeDecl.isExternal(false).filter(
      _.inheritsFromTypeFullName.exists(t => names.exists(t.contains))
    ).name.toSet
    direct ++ ancestorsByName.collect {
        case (name, ancestors) if ancestors.exists(direct.contains) => name
    }

  /** `Report` for `report`, when the method has `report = Report.new` */
  private def madeIn(base: Expression): Option[String] =
    val classes = constantIn(base).flatMap(classesOfConstants.get).getOrElse(base match
      case variable: Identifier =>
          variable.method.ast.isCall.nameExact(Operators.assignment).filter(a =>
              a.argumentOption(1).exists(_.code == variable.name)
          ).argument(2).l.flatMap(newIn).distinct
      // `(<tmp-0> = Report.new).first`
      case made: Call if RubyDefUse.isTemporary(made) =>
          made.argumentOption(2).flatMap(newIn).toList
      case _ => Nil
    )
    Option.when(classes.sizeIs == 1)(classes.head)

  /** `Mailer` in `Mailer.new(x)` */
  private def newIn(value: Expression): Option[String] = value match
    case made: Block =>
        made.astChildren.isCall.nameExact("initialize").flatMap(call =>
            New.findFirstMatchIn(call.code).map(_.group(1).split("::").last).map(name =>
                // `Shop.Mailer`, where the constructor tells which one it is
                call._callOut.collectAll[Method].map(classOf).filter(lastName(_) == name).l match
                  case single :: Nil => single
                  case _             => name
            )
        ).nextOption()
    case _ => None

  /** What the objects are that constants name, as by `MAILER = Mailer.new`. */
  private lazy val classesOfConstants: Map[String, List[String]] =
    // a class is assigned to its name as well
    val classes = cpg.typeDecl.isExternal(false).name.toSet
    cpg.call.nameExact(Operators.assignment).flatMap { a =>
        for
          name  <- a.argumentOption(1).flatMap(t => ConstantName.findFirstMatchIn(t.code))
          value <- a.argumentOption(2)
        yield name.group(1) -> newIn(value)
    }.filterNot((name, _) => classes.contains(name)).toList.groupMap(_._1)(_._2).view.mapValues(
      _.distinct.map(_.getOrElse(""))
    ).toMap

  private def fieldOf(access: Call): Option[Field] =
      for
        name <- access.argumentOption(2).collect { case f: FieldIdentifier => f.canonicalName }
        base <- access.argumentOption(1)
        owner <-
            if name.startsWith("$") then
              Option.when(!SetByMatch(name) && !StandardStreams.contains(name))(Program)
            else if name.headOption.exists(_.isUpper) then Some(Program)
            else if name.startsWith("@") then
              base match
                case i: Identifier if i.name == "self" || name.startsWith("@@") =>
                    Some(classOf(access.method))
                case own if withoutTemporaries(own.code) == "self.class" =>
                    Some(classOf(access.method))
                case _ => constantIn(base)
            else None
      yield Field(owner, name)

  /** `Thread.current[:user]` and `RequestStore.store[:user]` are the same everywhere in a request.
    */
  private def storeOf(access: Call): Option[Field] =
      Stores.find(s => access.code == s || access.code.endsWith(StoreCall))
          .map(_ => Field(Program, withoutTemporaries(access.code)))

  private def constantIn(base: Expression): Option[String] =
      Constant.findFirstMatchIn(base.code).map(_.group(1).split("::").last)

  /** The full name of the class around `method`, without the file it is opened in. Outside of any
    * class it is the file: scripts are run one by one.
    */
  private def classOf(method: Method): String =
      classNames.getOrElseUpdate(
        method.id(), {
            val outer = methodsAround(method).last._1
            val scope = withoutFile(outer.astParentFullName).stripSuffix("<class>")
            if outer.name == MainMethod || scope.isEmpty then outer.filename.replace('.', '_')
            else if lastName(scope).startsWith("<lambda>") then
              classEvaluated(outer.astParentFullName).getOrElse(scope)
            else openedName(scope)
        }
      )

  /** `Report` for a method declared in the block of `Report.class_eval do ... end` */
  private def classEvaluated(block: String): Option[String] =
      referencesTo.getOrElse(block, Nil).flatMap(_._argumentIn).collectFirst {
          case c: Call if ClassEvaluation.contains(c.name) => c
      }.flatMap(c => ReceiverClass.findFirstMatchIn(c.code)).map(_.group(1).replace("::", "."))

  /** The name that the source gives a class. The graph calls one that is opened a second time in a
    * file `Report0`, and writes `Admin::Report` for `class Admin::Report`.
    */
  private def openedName(fullName: String): String =
      fullName.split("\\.").foldLeft(("", "")) { case ((graphName, name), part) =>
          val here = if graphName.isEmpty then part else s"$graphName.$part"
          val own  = openedAgain.getOrElse(here, part)
          (here, if name.isEmpty then own else s"$name.$own")
      }._2.replace("::", ".")

  private lazy val openedAgain: Map[String, String] =
      cpg.typeDecl.isExternal(false).flatMap { t =>
        val graphName  = withoutFile(t.fullName)
        val isNumbered = lastName(graphName).stripPrefix(t.name).forall(_.isDigit)
        Option.when(isNumbered && lastName(graphName) != t.name)(graphName -> t.name)
      }.toMap
  private val classNames = mutable.HashMap.empty[Long, String]

  private def withoutFile(fullName: String): String =
      fullName.split(s":$MainMethod", 2).last.stripPrefix(".")

  private def lastName(className: String): String = className.split("\\.").last

  private lazy val ancestorsByName: Map[String, Set[String]] =
    val direct = cpg.typeDecl.isExternal(false).filterNot(_.name.endsWith("<class>")).map(t =>
        t.name -> t.inheritsFromTypeFullName.map(n => lastName(n.replace("::", "."))).toSet
    ).toList.groupMapReduce(_._1)(_._2)(_ ++ _)
    direct.map { (name, parents) =>
      var all  = parents
      var size = -1
      while all.size != size && all.size < Limits.RubyAncestors do
        size = all.size
        all ++= all.flatMap(direct.getOrElse(_, Set.empty))
      name -> all
    }

  /** The ancestors of each class, with the modules around them: `Shop.Base`. The parent of a class
    * is looked for in the modules around the class first, as Ruby does.
    */
  private lazy val ancestorsByClass: Map[String, Set[String]] =
    val named = cpg.typeDecl.isExternal(false).filterNot(_.name.endsWith("<class>")).map(t =>
        openedName(withoutFile(t.fullName)) -> t.inheritsFromTypeFullName.map(n =>
            withoutFile(n).replace("::", ".").stripPrefix(".")
        ).toSet
    ).filter(_._1.nonEmpty).toList.groupMapReduce(_._1)(_._2)(_ ++ _)
    val byLastName = named.keysIterator.toList.groupBy(lastName)
    def found(own: String, parent: String): Iterable[String] =
        Iterator.iterate(own)(s => s.take(s.lastIndexOf('.').max(0))).takeWhile(_.nonEmpty)
            .map(around => s"$around.$parent").concat(Iterator(parent))
            .find(n => n != own && named.contains(n))
            .map(List(_)).getOrElse(byLastName.getOrElse(lastName(parent), Nil))
    val direct = named.map((own, parents) => own -> parents.flatMap(found(own, _)))
    direct.map { (name, parents) =>
      var all  = parents
      var size = -1
      while all.size != size && all.size < Limits.RubyAncestors do
        size = all.size
        all ++= all.flatMap(direct.getOrElse(_, Set.empty))
      name -> all
    }
  end ancestorsByClass

  /** Whether the two classes can have an object in common that holds the variable. */
  private def isShared(field: String, a: String, b: String): Boolean =
      a == b || field.startsWith("@") && a.nonEmpty && b.nonEmpty && {
          val (x, y) = (lastName(a), lastName(b))
          x == y && (a == x || b == y) || {
              (ancestorsByClass.get(a), ancestorsByClass.get(b)) match
                case (Some(ofA), Some(ofB)) => ofA.contains(b) || ofB.contains(a)
                case _ =>
                    ancestorsByName.getOrElse(x, Set.empty).contains(y) ||
                    ancestorsByName.getOrElse(y, Set.empty).contains(x)
          }
      }

  // ---- exceptions ----

  /** `raise E, v` hands the exception to the variable of a `rescue` around it, or around a call
    * that leads to it.
    */
  private def linkExceptions(dstGraph: DiffGraphBuilder): Unit =
      cpg.controlStructure.controlStructureTypeExact(ControlStructureTypes.TRY).foreach { tried =>
        val uses = tried.astChildren.collectAll[ControlStructure].filter(
          _.controlStructureType == Catch
        ).flatMap { handler =>
          val names = handler.astChildren.isBlock.astChildren.isLocal.name.toSet
          handler.ast.isIdentifier.filter(i => names.contains(i.name)) ++
              handler.ast.isCall.filter(c => fieldName(c) == "$!")
        }.l
        if uses.nonEmpty then
          for
            body  <- tried.astChildren.order(1).l
            value <- raisedIn(body)
            use   <- uses
          do link(value, use, dstGraph)
      }

  /** `rescue_from E, with: :failed` and `rescue_from(E) { |e| ... }` in a controller answer what is
    * raised in its actions and in those of the controllers that inherit from it.
    */
  private def linkDeclaredHandlers(dstGraph: DiffGraphBuilder): Unit =
    val declared = cpg.call.nameExact("rescue_from").l
    if declared.nonEmpty then
      val methods = cpg.method.isExternal(false).filterNot(isBlock).l
      declared.foreach { call =>
        val owner = classOf(call.method)
        val named = call.argument.collect {
            case l: Literal if l.argumentName.contains("with") => l.code.stripPrefix(":")
        }.toSet
        val (handlers, others) = methods.filter(m => isShared("@", owner, classOf(m)))
            .partition(m => named.contains(m.name))
        val blocks = call.argument.collectAll[MethodRef].flatMap(_._refOut).collect {
            case m: Method => m
        }
        val uses = (handlers ++ blocks).flatMap(_.parameter.filter(_.index == 1)).flatMap(_._refIn)
            .collect { case i: Identifier => i }
        if uses.nonEmpty then
          for
            value <- others.flatMap(raisedIn)
            use   <- uses
          do link(value, use, dstGraph)
      }
    end if
  end linkDeclaredHandlers

  private def raisedIn(body: AstNode): List[Expression] =
      reachedFrom(body) {
          case c: ControlStructure if c.controlStructureType == ControlStructureTypes.THROW =>
              c.astChildren.collectAll[Expression].l
      }

  /** What `find` finds in `body`, in the blocks written there and in the methods it calls. */
  private def reachedFrom(body: AstNode)(
    find: PartialFunction[CfgNode, List[Expression]]
  ): List[Expression] =
    val seen = mutable.HashSet.empty[Long]
    def in(nodes: List[CfgNode], depth: Int): List[Expression] =
        nodes.collect(find).flatten ++
            (if depth >= MaxRaiseDepth then Nil
             else
               nodes.iterator.collect {
                   case c: Call        => c._callOut.collect { case m: Method => m }.toList
                   case ref: MethodRef => ref._refOut.collect { case m: Method => m }.toList
               }.flatten.filter(m =>
                   !m.isExternal && seen.size < Limits.RubyRaisers && seen.add(m.id())
               )
                   .toList.flatMap(m => in(ownNodes(m), depth + 1))
            )
    val scope = body match
      case m: Method  => m
      case n: CfgNode => n.method
      case _          => null
    in(body.ast.collectAll[CfgNode].filter(n => n.method == scope).l, 0)
  end reachedFrom

  private def ownNodes(method: Method): List[CfgNode] =
      method.ast.collectAll[CfgNode].filter(n => !n.isInstanceOf[Method] && n.method == method).l

  // ---- catch and throw ----

  private def linkThrownValues(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.nameExact("catch").foreach { caught =>
          caught.argument.collectAll[MethodRef].flatMap(_._refOut).collect { case m: Method => m }
              .foreach { block =>
                  reachedFrom(block) {
                      case t: Call if t.name == "throw" => t.argumentOption(2).toList
                  }.foreach(link(_, caught, dstGraph))
              }
      }

  // ---- matches ----

  /** `$1` and its like hold parts of the text that was matched last in the same method, or, in the
    * block of `text.gsub(/x/) { ... }`, of that text.
    */
  private def linkMatches(dstGraph: DiffGraphBuilder): Unit =
    val reads = cpg.call.nameExact(Operators.fieldAccess).filter(_.argumentOption(2).exists {
        case f: FieldIdentifier => SetByMatch(f.canonicalName)
        case _                  => false
    }).l ++ cpg.call.nameExact("last_match").l
    reads.groupBy(_.method).foreach { (method, here) =>
      val places = methodsAround(method)
      places.foreach { (m, place) =>
        val matches = m.ast.isCall.filter(c => c.method == m && matchedText(c).nonEmpty).l
        for
          read <- here
          at = place.getOrElse(read)
          matching <- matches
          if order.after(matching).contains(at) || place.exists(matching.argument.contains)
          text <- matchedText(matching)
        do link(text, read, dstGraph)
      }
    }

  private def matchedText(call: Call): List[Expression] =
      if MatchingCalls.contains(call.name) || call.name == Operators.indexAccess ||
        call.name == Operators.equals && call.code.contains("/")
      then
        val (patterns, texts) = call.argument.l.partition(isPattern)
        if patterns.nonEmpty then texts.filterNot(t => t.isInstanceOf[Literal] || isFunction(t))
        else if call.name == "=~" || call.name == "match" then texts
        else Nil
      else Nil

  private def isPattern(e: Expression): Boolean = e match
    case l: Literal => l.typeFullName.endsWith("Regexp")
    case c: Call    => c.name == Operators.formatString && c.typeFullName.endsWith("Regexp")
    case _          => false

  private def isFunction(e: Expression): Boolean = e.isInstanceOf[MethodRef]

  // ---- blocks ----

  /** `Enumerator.new { |out| out << v }` and `Fiber.new { Fiber.yield v }`: the new object gives
    * the values out later.
    */
  private def linkYieldedValues(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.nameExact("initialize").filter(c => Yielder.findPrefixOf(c.code).isDefined)
          .foreach { made =>
            val blocks = made.argument.collectAll[MethodRef].flatMap(_._refOut).collect {
                case m: Method => m
            }.l
            for
              block <- blocks
              out = block.parameter.filter(_.index == 1).name.l
              call <- block.ast.isCall
              if call.name == "yield" || call.name == "call" || call.name == "<<" ||
                  call.name == Operators.shiftLeft
              if call.code.startsWith("Fiber.yield") || call.argument.exists(a =>
                  a.argumentIndex <= 1 && out.contains(a.code)
              )
              value <- call.argument.filter(a => !out.contains(a.code))
              taker <- made.argumentOption(0)
            do link(value, taker, dstGraph)
          }

  /** A class that has `include Enumerable` and `def each; yield item; end` also has `map`, `first`
    * and the like, which hand out what `each` yields.
    */
  private def linkEnumerables(dstGraph: DiffGraphBuilder): Unit =
    val yielded = cpg.call.nameExact("call").filter(_.code.startsWith("yield")).flatMap { call =>
      val method = methodsAround(call.method).last._1
      val owner  = lastName(classOf(method))
      Option.when(
        method.name == "each" && ancestorsByName.get(owner).exists(_.contains("Enumerable"))
      )(owner -> call.argument.filter(_.argumentIndex > 0).l)
    }.toList.groupMap(_._1)(_._2)
    if yielded.nonEmpty then
      val used = cpg.call.nameExact(HandsOutItems.toSeq*).filter(_._callOut.forall {
          case m: Method => m.isExternal; case _ => true
      }).map(c => (c, c.name, c.argumentOption(0))) ++
          cpg.call.nameExact(Operators.fieldAccess).filterNot(_._receiverIn.hasNext)
              .map(c => (c, RubyDefUse.nameOf(c), c.argumentOption(1)))
              .filter((_, name, _) => HandsOutItems.contains(name))
      for
        (call, name, receiver) <- used
        owner <- receiver.fold(Option(classOf(call.method))) {
            case self: Identifier if self.name == "self" => Some(classOf(call.method))
            case base                                    => madeIn(base).map(lastName)
        }.map(lastName)
        names  = ancestorsByName.getOrElse(owner, Set.empty) + owner
        blocks = call.argument.collectAll[MethodRef].flatMap(_._refOut).collectAll[Method].l
        values <- names.flatMap(yielded.getOrElse(_, Nil))
        value  <- values
      do
        blocks.flatMap(_.parameter).filter(_.index == value.argumentIndex).flatMap(_._refIn)
            .collectAll[Identifier].filterNot(RubyDefUse.isAssigned)
            .foreach(link(value, _, dstGraph))
        if ReturnsItems.contains(name) then link(value, call, dstGraph)
    end if
  end linkEnumerables

  /** `h[key] = v` and `h = {key => v}`: the key is no part of the values of the hash. It reaches
    * the calls that go through its keys.
    */
  private def linkKeys(dstGraph: DiffGraphBuilder): Unit =
    for
      access     <- cpg.call.nameExact(Operators.indexAccess).filter(_.argumentIndex == 1)
      assignment <- access._argumentIn.collectFirst { case c: Call => c }
      if RubyDefUse.isAssignment(assignment.name)
      key <- access.argumentOption(2)
      if !key.isInstanceOf[Literal]
      base <- access.argumentOption(1).collect { case i: Identifier => i }
      hash <- base :: assignedTo(assignment.astParent)
      use <- hash._refOut.collect { case d: Declaration => outermost(d) }
          .flatMap(occurrencesOf).map(_.variable)
      if readsKeys(use) && isLater(use, access)
    do link(key, use, dstGraph)
    linkKeysOfFields(dstGraph)

  /** In another method or block of the same variable, either can run first. */
  private def isLater(use: Expression, than: Expression): Boolean =
      use.method != than.method || order.after(than).contains(use)

  /** The same for `@h[key] = v`, whose keys another method may go through. */
  private def linkKeysOfFields(dstGraph: DiffGraphBuilder): Unit =
    val fields = cpg.call.nameExact(Operators.fieldAccess).flatMap(a => fieldOf(a).map(_ -> a)).l
    val uses   = fields.filter((_, use) => readsKeys(use)).groupBy(_._1.name)
    for
      (field, base) <- fields
      candidates    <- uses.get(field.name)
      access <- base._argumentIn.collectFirst {
          case c: Call if c.name == Operators.indexAccess && c.argumentIndex == 1 => c
      }
      if base.argumentIndex == 1 &&
          access._argumentIn.exists {
              case c: Call => RubyDefUse.isAssignment(c.name); case _ => false
          }
      key <- access.argumentOption(2)
      if !key.isInstanceOf[Literal]
      (other, use) <- candidates.take(Limits.RubyLinks)
      if isShared(field.name, field.owner, other.owner) &&
          isLater(use, access)
    do link(key, use, dstGraph)

  /** `h` for the block that `h = {key => v}` is written as */
  private def assignedTo(block: AstNode): List[Identifier] = block match
    case b: Block =>
        b._argumentIn.collect { case c: Call if c.name == Operators.assignment => c }
            .flatMap(_.argumentOption(1)).collect { case i: Identifier => i }.toList
    case _ => Nil

  private def readsKeys(use: Expression): Boolean =
      use._argumentIn.collectFirst { case c: Call => c }.exists(c =>
          if c.name == Operators.fieldAccess then
            c.argumentOption(2).exists(f => ReadsKeys.contains(f.code))
          else
            (use.argumentIndex == 0 || c.name == Operators.formattedValue) &&
            ReadsKeys.contains(c.name)
      )

  /** `xs.each_with_object(memo) { |x, m| m << x }` returns the memo as the block left it. */
  private def linkMemos(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.name("each_with_object", "with_object").foreach { call =>
          for
            block <- call.argument.collectAll[MethodRef].flatMap(_._refOut).collect {
                case m: Method => m
            }
            memo <- block.parameter.index(2)
            left <- memo.asOutput
            in   <- left._reachingDefIn.collect { case e: Expression => e }
          do link(in, call, dstGraph)
      }

  /** `Mail.new { |mail| mail.subject = x }` and `Builder.new { |xml| xml.name(x) }` of a library
    * hand the new object to the block, which sets it up.
    */
  private def linkObjectsSetUpByBlocks(dstGraph: DiffGraphBuilder): Unit =
      for
        made <- cpg.call.nameExact("initialize")
        if NewWithBlock.findFirstMatchIn(made.code).exists(m => !KeepsOwnBlock.contains(m.group(1)))
        if made._callOut.forall { case m: Method => m.isExternal; case _ => true }
        block     <- made.argument.collectAll[MethodRef].flatMap(_._refOut).collectAll[Method]
        newObject <- made.argumentOption(0)
        handed <- block.parameter.filter(_.index > 0).l match
          case single :: Nil => single :: Nil
          case _             => Nil
        use <- handed._refIn.collectAll[Identifier]
      do
        // `mail.subject = x`
        use._argumentIn.collectAll[Call].filter(RubyDefUse.isAssigned)
            .foreach(link(_, newObject, dstGraph))
        if use.argumentIndex == 0 then
          use._argumentIn.collectAll[Call].filterNot(c => RubyDefUse.isOperator(c.name)).argument
              .filter(a => a.argumentIndex > 0 && !isFunction(a))
              .foreach(link(_, newObject, dstGraph))
  end linkObjectsSetUpByBlocks

  private def linkReturnsFromBlocks(dstGraph: DiffGraphBuilder): Unit =
      cpg.ret.filter(r => r.code.startsWith("return")).foreach { ret =>
          methodsAround(ret.method) match
            case (_, _) :: outer if outer.nonEmpty && !outer.head._2.exists(isKept) =>
                dstGraph.addEdge(
                  ret,
                  outer.last._1.methodReturn,
                  EdgeTypes.REACHING_DEF,
                  PropertyNames.VARIABLE,
                  "<RET>"
                )
            case _ =>
      }
end RubySharedValuePass

object RubySharedValuePass:
  private val NewWithBlock = """^(?:::)?([A-Z][\w:]*)\.new\b""".r

  // the block is run later, or is given something else than the new object
  private val KeepsOwnBlock = Set(
    "Array",
    "Hash",
    "Thread",
    "Fiber",
    "Enumerator",
    "Enumerator::Lazy",
    "Ractor",
    "Proc",
    "Class",
    "Module",
    "Struct",
    "Data",
    "Set"
  )

  // the methods of Enumerable that return some of the items
  private val ReturnsItems = Set(
    "to_a",
    "entries",
    "first",
    "take",
    "drop",
    "select",
    "filter",
    "reject",
    "find",
    "detect",
    "find_all",
    "sort",
    "sort_by",
    "min",
    "max",
    "min_by",
    "max_by",
    "uniq",
    "zip",
    "reverse_each",
    "each_slice",
    "each_with_index",
    "group_by",
    "partition",
    "lazy"
  )
  private val HandsOutItems = ReturnsItems ++ Set(
    "map",
    "collect",
    "flat_map",
    "filter_map",
    "each_entry",
    "any?",
    "all?",
    "none?",
    "sum",
    "to_h"
  )

  private val RecordCallback =
      "(?:before|after|around)_(?:validation|save|create|update|commit|(?:create|update|save)_commit)"

  /** Calls that have a method run in front of the actions of a controller. */
  private val RunsBefore = Set(
    "before_action",
    "prepend_before_action",
    "append_before_action",
    "around_action",
    "before_filter",
    "prepend_before_filter",
    "append_before_filter",
    "around_filter"
  )

  private val KeepsFromRunning =
      Set("skip_before_action", "skip_before_filter", "skip_around_action", "private", "protected")

  /** Calls on a model, or on records of it, whose block is given one record. */
  private val YieldsRecord = Set(
    "build",
    "create",
    "create!",
    "find_or_create_by",
    "find_or_create_by!",
    "find_or_initialize_by",
    "create_or_find_by",
    "create_or_find_by!",
    "first_or_create",
    "first_or_create!",
    "first_or_initialize",
    "each",
    "find_each",
    "tap"
  )

  /** Calls that are given the attributes of an object. */
  private val SetsAttributes = Set(
    "assign_attributes",
    "attributes=",
    "create",
    "create!",
    "build",
    "update",
    "update!",
    "update_attributes",
    "update_attributes!",
    "find_or_create_by",
    "find_or_create_by!",
    "find_or_initialize_by",
    "first_or_create",
    "first_or_create!",
    "first_or_initialize"
  )

  /** Columns that Rails fills in itself. */
  private val SetByDatabase = Set("id", "created_at", "updated_at")

  private val SetsByName = Set("instance_variable_set", "send", "public_send", "__send__")

  private val MainMethod = "<main>"
  private val Program    = "<program>"
  private val Catch      = "CATCH"

  // `Config` and, as the value of a temporary, `(<tmp-0> = Config)`
  private val Constant =
      """^(?:\(<tmp-\d+> = )?(?:self\.)?(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\)?$""".r

  /** The name of a method that is called by an assignment, unlike `==` and `[]=`. */
  private val Writer = """[A-Za-z_]\w*=""".r

  private val ReceiverClass   = """^(?:\(<tmp-\d+> = )?(?:::)?([A-Z][\w:]*)""".r
  private val ClassEvaluation = Set("class_eval", "class_exec", "module_eval")
  private val ConstantName    = """^(?:self\.)?([A-Z]\w*)$""".r
  private val New             = """^(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\.new\b""".r

  private val Yielder = """^(?:::)?(?:Enumerator|Fiber)\.new\b""".r

  private val Stores    = Set("Thread.current", "RequestStore.store")
  private val StoreCall = " = RequestStore).store"

  private val ReadsKeys = Set(
    "keys",
    "each",
    "each_key",
    "each_pair",
    "each_with_index",
    "each_with_object",
    "map",
    "flat_map",
    "filter_map",
    "collect",
    "select",
    "filter",
    "reject",
    "find",
    "detect",
    "sort_by",
    "first",
    "invert",
    "to_a",
    "to_s",
    "inspect",
    "to_json",
    "to_query",
    "key",
    Operators.formattedValue
  )

  private val KeepsBlock = Set(
    "lambda",
    "proc",
    "define_method",
    "define_singleton_method",
    "at_exit",
    "initialize",
    "new",
    "before",
    "after",
    "before_action",
    "after_action",
    "around_action",
    "rescue_from",
    "let",
    "on",
    "subscribe",
    "helper",
    "trap",
    "scope",
    "validate"
  )

  private val StoresElsewhere = Set("insert", "update", "write", "print", "printf", "puts")

  private val StandardStreams =
      Set(
        "$stdout",
        "$stderr",
        "$stdin",
        "$PROGRAM_NAME",
        "$0",
        "$LOAD_PATH",
        "$:",
        "$LOADED_FEATURES",
        "$\""
      )

  private def SetByMatch(name: String): Boolean =
      name == "$~" || name == "$&" || name == "$`" || name == "$'" || name == "$+" ||
          name.length > 1 && name.head == '$' && name.drop(1).forall(_.isDigit) && name != "$0"

  private val MatchingCalls = Set(
    "=~",
    "match",
    "match?",
    "===",
    "sub",
    "sub!",
    "gsub",
    "gsub!",
    "scan",
    "slice",
    "slice!",
    "index",
    "rindex",
    "split",
    "partition",
    "start_with?"
  )

  /** Methods that return an element of the object, and those that return the object. */
  private val GivesPart = Set(
    "first",
    "last",
    "find",
    "detect",
    "fetch",
    "dig",
    "sample",
    "min_by",
    "max_by",
    "values",
    "select",
    "filter",
    "reject",
    "reverse",
    "sort_by",
    "compact",
    "each_slice",
    "each_with_index",
    "each_value",
    "each_pair",
    "where",
    "order",
    "limit",
    "find_by"
  )
  private val GivesSame =
      Set(
        "tap",
        "then",
        "yield_self",
        "itself",
        "each",
        "freeze",
        "presence",
        "with_indifferent_access"
      )

  /** Guards against values and scopes that are nested in a circle. */
  private val MaxNesting = 32

  /** How many calls deep the raises behind a `rescue` are looked for. */
  private val MaxRaiseDepth = 3
end RubySharedValuePass
