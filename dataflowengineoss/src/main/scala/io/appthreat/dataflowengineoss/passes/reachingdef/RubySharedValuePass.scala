package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{
    ControlStructureTypes,
    EdgeTypes,
    Languages,
    Operators,
    PropertyNames
}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{RubyApplications, RubyBlocks}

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
        linkExceptions(dstGraph)
        linkDeclaredHandlers(dstGraph)
        linkThrownValues(dstGraph)
        linkMatches(dstGraph)
        linkMemos(dstGraph)
        linkYieldedValues(dstGraph)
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
        if isAssigned then !call.flatMap(_.argumentOption(2)).exists(_.isInstanceOf[Literal])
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

    def overlaps(other: Occurrence): Boolean =
        key.forall(k => other.key.forall(_ == k))
  end Occurrence

  private def occurrence(variable: Expression): Occurrence =
      variable._argumentIn.collectFirst {
          case access: Call
              if access.name == Operators.indexAccess && variable.argumentIndex == 1 =>
              access
      } match
        case Some(access) =>
            val key = access.argumentOption(2).collect { case l: Literal => l.code }
            Occurrence(variable, access, key)
        case None => Occurrence(variable, variable, None)

  /** Where a read of the element, or of the variable that holds it, takes its value from. */
  private def linkWriteToRead(
    write: Occurrence,
    read: Occurrence,
    dstGraph: DiffGraphBuilder
  ): Unit =
      link(write.at, if write.key.isDefined then read.at else read.variable, dstGraph)

  // ---- values that are replaced again ----

  /** The methods that run while a value is in place that its method replaces before it ends, as
    * `run` does in `@user = user; run; @user = nil`. `all` are the occurrences of the variable.
    */
  private def methodsSeeing(write: Occurrence, all: Iterable[Occurrence]): Set[Long] =
    val place = write.assignment.getOrElse(write.at)
    val next  = order.after(place)
    val replacing = all.filter(_.method == write.method).flatMap(_.assignment).filter(a =>
        a != place && next.contains(a) && !order.after(a).contains(place)
    ).toList
    var found = ownCallsIn(write.method).filter { (call, _) =>
        next.contains(call) && !replacing.exists(order.dominatorsOf(call).contains)
    }.flatMap(_._2).toSet
    var work = found
    while work.nonEmpty && found.size < MaxMethodsSeeing do
      work = work.flatMap(m => ownCallsIn(m).flatMap(_._2) ++ blocksIn(m)) -- found
      found ++= work
    found.map(_.id())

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

  private def linkCapturedVariables(dstGraph: DiffGraphBuilder): Unit =
    val localsByBinding =
        cpg.local.filter(_.closureBindingId.isDefined).l.groupBy(_.closureBindingId.get)
    val outerOf: Map[Long, Declaration] =
        cpg.methodRef.flatMap(_._captureOut).collect { case b: ClosureBinding => b }.flatMap { b =>
            b._refOut.collect { case d: Declaration => d }.flatMap(outer =>
                b.closureBindingId.toList.flatMap(id => localsByBinding.getOrElse(id, Nil))
                    .map(_.id() -> outer)
            )
        }.toMap
    def outermost(d: Declaration): Declaration =
        Iterator.iterate(Option(d))(_.flatMap(x => outerOf.get(x.id()))).takeWhile(_.isDefined)
            .take(MaxNesting).flatten.toList.last

    val copies = localsByBinding.values.flatten.groupBy(outermost)
    copies.foreach { (declared, locals) =>
      val all =
          (declared :: locals.toList).flatMap(d => d._refIn.collect { case i: Identifier => i })
              .distinct.map(occurrence)
      val writes = all.filter(_.isWrite)
      val reads  = all.filterNot(_.isReplaced)
      if writes.size.toLong * reads.size <= MaxPairs then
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
                writing.exists(isKept)
        }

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
        reading.exists(isKept) ||
        from.forall(order.after(_).contains(at)) && !assignments.exists(a =>
            order.dominatorsOf(at).contains(a) && from.forall(f =>
                order.after(f).contains(a) && !order.after(a).contains(f)
            )
        )
    }
  end reaches

  // ---- instance variables, class variables, globals and constants ----

  /** A variable that is no local one, by what it belongs to: a class, a constant or the program. */
  private case class Field(owner: String, name: String)

  private def linkFields(dstGraph: DiffGraphBuilder): Unit =
    val accesses = cpg.call.nameExact(Operators.fieldAccess).filterNot(_._receiverIn.hasNext)
        .flatMap(access => fieldOf(access).orElse(storeOf(access)).map(_ -> access)).l ++
        // a constant of a script is a local variable of its `<main>`
        cpg.identifier.filter(i => i.name.headOption.exists(_.isUpper))
            .map(i => Field(Program, i.name) -> i) ++ changedConstants ++ changedThroughReaders
    accesses.groupMap(_._1.name)(identity).foreach { (name, sameName) =>
      val all    = sameName.map((field, access) => field -> occurrence(access))
      val seeing = mutable.HashMap.empty[Long, Set[Long]]
      def seenIn(write: Occurrence): Set[Long] =
          seeing.getOrElseUpdate(write.at.id(), methodsSeeing(write, all.map(_._2)))
      val writes = all.filter(_._2.isWrite).filter((_, w) => w.isLeft || seenIn(w).nonEmpty)
      if writes.nonEmpty then
        val byOwner = all.groupMap(_._1.owner)(_._2)
        writes.groupMap((field, write) =>
            (field.owner, applications.rootOf(write.method.filename))
        )(_._2).foreach { case ((owner, _), writes) =>
            val file = writes.head.method.filename
            val reads = byOwner.iterator.filter((other, _) => isShared(name, owner, other))
                .flatMap(_._2).filterNot(r =>
                    r.isReplaced || applications.areSeparate(file, r.method.filename)
                ).toList
            val near =
                if writes.size.toLong * reads.size <= MaxPairs then
                  (_: Occurrence, _: Occurrence) =>
                      true
                else
                  (w: Occurrence, r: Occurrence) => w.method.filename == r.method.filename
            val exposed = mutable.HashMap.empty[Long, Boolean]
            (for
              write <- writes.iterator
              read  <- reads.iterator
              if write.at != read.at && write.method != read.method && near(write, read)
              if write.overlaps(read) && (write.isLeft || seenIn(write)(read.method.id()))
              if exposed.getOrElseUpdate(
                read.variable.id(),
                read.isExposed(byOwner.values.flatten.filter(_.method == read.method))
              )
            yield (write, read)).take(MaxEdgesPerVariable).foreach(linkWriteToRead(_, _, dstGraph))
        }
        if name.startsWith("@") && templates.exist then
          linkWithTemplates(
            writes.filter(_._2.isLeft),
            all.filterNot((_, read) =>
                read.isReplaced || !read.isExposed(all.map(_._2).filter(_.method == read.method))
            ),
            dstGraph
          )
      end if
    }
  end linkFields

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

  /** `QUEUE << x`, which is written `(<tmp-0> = QUEUE) << x`: the temporary is the constant. */
  private def changedConstants: Iterator[(Field, Expression)] =
      cpg.call.nameExact(Operators.assignment).flatMap { a =>
          for
            tmp <- a.argumentOption(1).collect {
                case i: Identifier if i.name.startsWith("<tmp-") => i
            }
            constant <- a.argumentOption(2).collect {
                case c: Call if c.name == Operators.fieldAccess => c
            }
            field <- fieldOf(constant).filter(_.name.headOption.exists(_.isUpper))
            call <- Iterator.iterate(a: AstNode)(_.astParent).drop(1).take(3).collectFirst {
                case c: Call if c.name != Operators.fieldAccess && c.name != Operators.assignment =>
                    c
            }
            changed <-
                call.argumentOption(0).collect { case i: Identifier if i.name == tmp.name => i }
            if !RubyDefUse.isUnchangedByCall(changed)
          yield field -> changed
      }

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
      case _                                 => constantIn(base).orElse(madeIn(base))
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
            (if fitting.sizeIs <= MaxWriters then fitting else Nil).flatMap(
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
    val reads = cpg.call.nameExact(Operators.fieldAccess).filterNot(_._receiverIn.hasNext)
        .filter(c => fieldName(c).startsWith("@"))
        .map(occurrence).filterNot(o => o.isReplaced || o.isWrite).l
        .groupBy(o => lastName(classOf(o.method)))
    // a class that writes no constructor has an empty one in the graph, without code
    val created = cpg.call.nameExact("initialize").flatMap(c =>
        New.findFirstMatchIn(c.code).map(m => c -> m.group(1).split("::").last)
    )
    val assigned = cpg.call.nameExact("assign_attributes", "attributes=").flatMap(c =>
        c.argumentOption(0).flatMap {
            case self: Identifier if self.name == "self" => Some(lastName(classOf(c.method)))
            case base                                    => madeIn(base)
        }.map(c -> _)
    )
    (created ++ assigned).filter((c, _) =>
        !c._callOut.exists { case m: Method => m.code.startsWith("def "); case _ => false }
    ).foreach { (made, name) =>
        for
          argument <- made.argument.filter(a =>
              a.argumentIndex != 0 && !a.isInstanceOf[Literal] && !isFunction(a)
          )
          if argument.argumentName.isDefined || activeModels.contains(name)
          owner <- ancestorsByName.getOrElse(name, Set.empty) + name
          read  <- reads.getOrElse(owner, Nil)
          if argument.argumentName.forall(n => fieldName(read.variable) == s"@$n")
          if read.isExposed(reads(owner).filter(_.method == read.method))
        do link(argument, read.variable, dstGraph)
    }
  end linkAttributesOfNew

  private def fieldName(access: Expression): String = access match
    case c: Call => c.argumentOption(2).collect { case f: FieldIdentifier => f.canonicalName }
            .getOrElse("")
    case _ => ""

  /** The classes of the project that are `ActiveModel::Model`, `SimpleDelegator` and the like. */
  private lazy val activeModels: Set[String] =
    val direct = cpg.typeDecl.isExternal(false).filter(
      _.inheritsFromTypeFullName.exists(t => t.contains("ActiveModel") || t.contains("Delegat"))
    ).name.toSet
    direct ++ ancestorsByName.collect {
        case (name, ancestors) if ancestors.exists(direct.contains) => name
    }

  /** `Report` for `report`, when the method has `report = Report.new` */
  private def madeIn(base: Expression): Option[String] = base match
    case variable: Identifier =>
        variable.method.ast.isCall.nameExact(Operators.assignment).filter(a =>
            a.argumentOption(1).exists(_.code == variable.name)
        ).argument(2).collectAll[Block].astChildren.isCall.nameExact("initialize").code
            .flatMap(New.findFirstMatchIn).map(_.group(1).split("::").last).l.distinct match
          case single :: Nil => Some(single)
          case _             => None
    case _ => None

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
                case _ => constantIn(base)
            else None
      yield Field(owner, name)

  /** `Thread.current[:user]` and `RequestStore.store[:user]` are the same everywhere in a request.
    */
  private def storeOf(access: Call): Option[Field] =
      Stores.find(s => access.code == s || access.code.endsWith(StoreCall))
          .map(_ => Field(Program, access.code.replaceAll("[()]|<tmp-\\d+> = ", "")))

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
            else scope
        }
      )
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
      while all.size != size && all.size < MaxAncestors do
        size = all.size
        all ++= all.flatMap(direct.getOrElse(_, Set.empty))
      name -> all
    }

  /** Whether the two classes can have an object in common that holds the variable. */
  private def isShared(field: String, a: String, b: String): Boolean =
      a == b || field.startsWith("@") && a.nonEmpty && b.nonEmpty && {
          val (x, y) = (lastName(a), lastName(b))
          x == y && (a == x || b == y) ||
          ancestorsByName.getOrElse(x, Set.empty).contains(y) ||
          ancestorsByName.getOrElse(y, Set.empty).contains(x)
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
               }.flatten.filter(m => !m.isExternal && seen.size < MaxRaisers && seen.add(m.id()))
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

  /** `h[key] = v` and `h = {key => v}`: the key is no part of the values of the hash. It reaches
    * the calls that go through its keys.
    */
  private def linkKeys(dstGraph: DiffGraphBuilder): Unit =
      for
        access     <- cpg.call.nameExact(Operators.indexAccess).filter(_.argumentIndex == 1)
        assignment <- access._argumentIn.collectFirst { case c: Call => c }
        if assignment.name == Operators.assignment
        key <- access.argumentOption(2)
        if !key.isInstanceOf[Literal]
        base <- access.argumentOption(1).collect { case i: Identifier => i }
        hash <- base :: assignedTo(assignment.astParent)
        use <- hash._refOut.collect { case d: Declaration => d }.flatMap(_._refIn).collect {
            case i: Identifier => i
        }
        if use.method == access.method && readsKeys(use) && order.after(access).contains(use)
      do link(key, use, dstGraph)

  /** `h` for the block that `h = {key => v}` is written as */
  private def assignedTo(block: AstNode): List[Identifier] = block match
    case b: Block =>
        b._argumentIn.collect { case c: Call if c.name == Operators.assignment => c }
            .flatMap(_.argumentOption(1)).collect { case i: Identifier => i }.toList
    case _ => Nil

  private def readsKeys(use: Identifier): Boolean =
      use._argumentIn.collectFirst { case c: Call => c }.exists(c =>
          if c.name == Operators.fieldAccess then
            c.argumentOption(2).exists(f => ReadsKeys.contains(f.code))
          else use.argumentIndex == 0 && ReadsKeys.contains(c.name)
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
  private val MainMethod = "<main>"
  private val Program    = "<program>"
  private val Catch      = "CATCH"

  // `Config` and, as the value of a temporary, `(<tmp-0> = Config)`
  private val Constant =
      """^(?:\(<tmp-\d+> = )?(?:self\.)?(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\)?$""".r

  /** The name of a method that is called by an assignment, unlike `==` and `[]=`. */
  private val Writer = """[A-Za-z_]\w*=""".r

  private val New = """^(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\.new\b""".r

  /** In how many classes the writer `path=` of an object of unknown class is looked for. */
  private val MaxMethodsSeeing = 500
  private val MaxWriters       = 8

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
    "to_query"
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

  private val StandardStreams =
      Set("$stdout", "$stderr", "$stdin", "$PROGRAM_NAME", "$0", "$LOAD_PATH")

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

  private val MaxNesting   = 32
  private val MaxAncestors = 64

  /** How many calls deep, and in how many methods, the raises behind a `rescue` are looked for. */
  private val MaxRaiseDepth = 3
  private val MaxRaisers    = 200

  /** Above this many pairs of a write and a read a variable is linked within each file only. */
  private val MaxPairs            = 5000
  private val MaxEdgesPerVariable = 20000
end RubySharedValuePass
