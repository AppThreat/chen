package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{
    ControlStructureTypes,
    EdgeTypes,
    Languages,
    Operators,
    PropertyNames
}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** Links the places where a PHP value passes from one function to another without being an argument
  * or a result, which reaching definitions, computed per function, cannot see.
  *
  *   - A global variable: `$x` in a file's own code, in a function that declares `global $x`, and
  *     `$GLOBALS["x"]` anywhere are one variable. As for static members and C globals, every write
  *     reaches every read in another function, in whatever order they run. The file scopes of two
  *     files are not linked to each other: they share a variable only where one includes the other,
  *     and `$id` in every page of a site is not one variable.
  *   - A static property, `self::$x`, by the class that declares it, and a variable a function
  *     declares `static`, from one call of the function to the next.
  *   - A reference, `$b = &$a`, `foreach ($a as &$v)` or `use (&$a)`, between its two names.
  *   - An exception, from its `throw` to the variable of the `catch`.
  *   - A generator: `$g->send($x)` makes `$x` the value of the `yield` the generator stopped at.
  *     The call graph links such a call to the generator's function.
  */
class PhpSharedValuePass(cpg: Cpg) extends CpgPass(cpg):

  import PhpDefUse.{Path, outermost}
  import PhpSharedValuePass.*

  override def run(dstGraph: DiffGraphBuilder): Unit =
      if cpg.metaData.language.headOption.contains(Languages.PHP) then
        linkGlobals(dstGraph)
        linkStaticProperties(dstGraph)
        linkStaticVariables(dstGraph)
        linkReferences(dstGraph)
        linkCapturedReferences(dstGraph)
        linkExceptions(dstGraph)
        linkSentValues(dstGraph)

  /** One place that names a shared variable: the element or property of it that is read or written
    * there, as the outermost expression and the path from the variable.
    */
  private case class Occurrence(at: Expression, path: Path):
    val method: Method = at.method

    /** an assignment replaces the whole value here */
    val isTarget: Boolean =
        at.argumentIndex == 1 && at.inCall.exists(_.name == Operators.assignment)

    /** an assignment of something other than a constant puts a value here */
    val isWrite: Boolean =
        at.argumentIndex == 1 && at.inCall.exists(c =>
            (c.name.startsWith(Operators.assignment) || c.name == "array_push") &&
                !c.argumentOption(2).exists(_.isInstanceOf[Literal])
        )

  private def occurrence(variable: Expression, name: String): Occurrence =
    val whole = outermost(variable)
    val keys  = PhpDefUse.pathOf(whole).map(_.keys).getOrElse(Nil)
    val own   = PhpDefUse.pathOf(variable).map(_.keys.size).getOrElse(0)
    Occurrence(whole, Path(name, keys.drop(own)))

  private def link(name: String, all: List[Occurrence], dstGraph: DiffGraphBuilder)(
    share: (Occurrence, Occurrence) => Boolean
  ): Unit =
    val writes = all.filter(_.isWrite)
    val reads  = all.filterNot(_.isTarget)
    def linkAll(writes: List[Occurrence], reads: List[Occurrence]): Unit =
        writes.iterator.flatMap(write => reads.iterator.map(write -> _)).filter((write, read) =>
            write.at != read.at && write.path.overlaps(read.path) && share(write, read)
        ).take(MaxEdgesPerVariable).foreach((write, read) =>
            dstGraph.addEdge(
              write.at,
              read.at,
              EdgeTypes.REACHING_DEF,
              PropertyNames.VARIABLE,
              name
            )
        )
    if writes.size.toLong * reads.size <= MaxPairsBetweenFiles then linkAll(writes, reads)
    else
      val readsIn = reads.groupBy(_.method.filename)
      writes.groupBy(_.method.filename).foreach((file, here) =>
          linkAll(here, readsIn.getOrElse(file, Nil))
      )
  end link

  // ---- globals ----

  private def linkGlobals(dstGraph: DiffGraphBuilder): Unit =
    val declared: Set[(Long, String)] = cpg.call.nameExact(GlobalStatement).flatMap(c =>
        Option(c.method).toList.flatMap(m => c.argument.isIdentifier.map(i => m.id() -> i.name))
    ).toSet
    val viaArray: List[Occurrence] =
        cpg.identifier.nameExact(GlobalsArray).filter(_.argumentIndex == 1).flatMap(
          _.inCall.filter(c => c.name == Operators.indexAccess && c.method != null)
        ).flatMap(c =>
            c.argumentOption(2).flatMap(PhpDefUse.literalValue).map(occurrence(c, _))
        ).l
    val names = declared.map(_._2) ++ viaArray.map(_.path.variable)
    if names.nonEmpty then
      val byName = cpg.identifier.filter(i =>
          names.contains(i.name) && !i.code.startsWith("$$") && i.method != null &&
              (isFileScope(i.method) || declared.contains((i.method.id(), i.name)))
      ).map(i => occurrence(i, i.name)).l
      (byName ++ viaArray).filterNot(o => isDeclaration(o.at)).groupBy(_.path.variable).foreach(
        (name, all) =>
            link(name, all, dstGraph)((write, read) =>
                write.method != read.method &&
                    !(isFileScope(write.method) && isFileScope(read.method))
            )
      )
  end linkGlobals

  private def isFileScope(method: Method): Boolean = method.name == FileScope

  private def isDeclaration(e: Expression): Boolean =
      e.inCall.exists(c => c.name == GlobalStatement || c.name == "unset" || c.name == "isset")

  // ---- static properties ----

  private def linkStaticProperties(dstGraph: DiffGraphBuilder): Unit =
    val accesses =
        cpg.call.nameExact(Operators.fieldAccess).filter(_.method != null).flatMap { access =>
            for
              field <- access.argumentOption(2).collect {
                  case f: FieldIdentifier if f.code.startsWith("$") => f.canonicalName
              }
              cls <- access.argumentOption(1).flatMap(classNamed(_, access.method))
            yield occurrence(access, s"${declaring(cls, field)}::$field")
        }.l
    accesses.filterNot(o => isDeclaration(o.at)).groupBy(_.path.variable).foreach((name, all) =>
        link(name, all, dstGraph)((write, read) => write.method != read.method)
    )

  private def classNamed(base: Expression, method: Method): Option[String] =
    val written = base match
      case t: TypeRef                               => Some(t.typeFullName)
      case i: Identifier if !i.code.startsWith("$") => Some(i.name)
      case i: Identifier if i.name == "this"        => Some("static")
      case _                                        => None
    written.flatMap(_.stripPrefix("\\") match
      case "self" | "static" | "parent" => method.typeDecl.fullName.headOption
      case name                         => Some(name)
    )

  private lazy val typesByName: Map[String, TypeDecl] =
      cpg.typeDecl.isExternal(false).map(td => td.fullName -> td).toMap

  /** The class, among this one and those it inherits from, that declares the property. */
  private def declaring(cls: String, property: String): String =
    def search(name: String, depth: Int): Option[String] =
        typesByName.get(name).filter(_ => depth < MaxInheritance).flatMap { td =>
            if td.member.name.exists(_ == property) then Some(name)
            else
              td.inheritsFromTypeFullName.iterator.flatMap(b =>
                  search(b.stripPrefix("\\"), depth + 1)
              ).nextOption()
        }
    search(cls, 0).getOrElse(cls)

  // ---- static variables ----

  /** `static $x` keeps its value from one call of the function to the next, so what is left in it
    * at the end reaches a read at the start.
    */
  private def linkStaticVariables(dstGraph: DiffGraphBuilder): Unit =
      cpg.local.filter(_.code.startsWith("static ")).foreach { local =>
        val method = local.method.headOption
        val all = method.toList.flatMap(m =>
            m.ast.isIdentifier.filter(i => i.name == local.name && i.method == m)
                .map(i => occurrence(i, i.name))
        )
        val assigned = all.filter(o => o.isTarget && o.path.keys.isEmpty).flatMap(_.at.inCall)
        link(local.name, all, dstGraph)((write, read) =>
            method.exists(m => write.at._reachingDefOut.contains(m.methodReturn)) &&
                !read.at.dominatedBy.exists(assigned.contains)
        )
      }

  // ---- references ----

  /** `$bound = &$to`: from there on both name one value. */
  private case class Reference(at: Call, bound: Path, to: Path)

  /** A value written under one of the names of a reference is read under the other. */
  private def linkReferences(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.nameExact(Operators.assignment).filter(c =>
          TakesReference.findFirstIn(c.code).isDefined && c.method != null
      ).flatMap(referenceTaken).l.groupBy(_.at.method).foreach { (method, references) =>
        val names = references.flatMap(r => List(r.bound.variable, r.to.variable)).toSet
        val all = method.ast.isIdentifier.filter(i => names.contains(i.name) && i.method == method)
            .map(i => occurrence(i, i.name)).l.groupBy(_.path.variable)
        val links = new ReferenceLinks(all, dstGraph)
        references.foreach { r =>
          links.add(r, r.bound, r.to)
          links.add(r, r.to, r.bound)
        }
      }

  private def referenceTaken(call: Call): Option[Reference] =
      for
        target <- call.argumentOption(1)
        bound  <- PhpDefUse.pathOf(target)
        source <- call.argumentOption(2)
        to     <- PhpDefUse.pathOf(source).orElse(iterated(source))
      yield Reference(call, bound, to)

  /** `foreach ($a as &$v)`, where `$v` is bound to `$iter->current()`: some element of `$a`. */
  private def iterated(source: Expression): Option[Path] =
      for
        current <- source match
          case c: Call if c.name == Operators.addressOf => c.argumentOption(1)
          case _                                        => None
        iterator <- Option(current).collect { case c: Call if c.name == "current" => c }
            .flatMap(_.argumentOption(0)).collect { case i: Identifier => i }
        array <- iterator.method.ast.isIdentifier.nameExact(iterator.name).filter(
          _.argumentIndex == 1
        ).inCall.nameExact(Operators.assignment).argument(2).headOption
        path <- PhpDefUse.pathOf(array)
      yield path.copy(keys = path.keys :+ None)

  /** The links of one method, whose variables are named in `all`. */
  private class ReferenceLinks(all: Map[String, List[Occurrence]], dstGraph: DiffGraphBuilder):
    private val order  = new CfgOrder
    private val linked = mutable.HashSet.empty[(Long, Long)]
    private val counts = mutable.HashMap.empty[(String, String), Int].withDefaultValue(0)

    def add(reference: Reference, written: Path, read: Path): Unit =
        for
          write <- all.getOrElse(written.variable, Nil)
          if write.isWrite && write.path.keys.size >= written.keys.size &&
              write.path.overlaps(written)
          call <- write.at.inCall
          if call != reference.at && order.after(reference.at).contains(call)
          seen = Path(read.variable, read.keys ++ write.path.keys.drop(written.keys.size))
          use <- all.getOrElse(read.variable, Nil)
          if !use.isTarget && use.path.overlaps(seen) && order.after(call).contains(use.at)
          ends = (write.at.id(), use.at.id())
          if !linked(ends) && counts(written.variable -> read.variable) < MaxEdgesPerVariable
          if !isReplaced(use, call)
        do
          linked += ends
          counts(written.variable -> read.variable) += 1
          dstGraph.addEdge(
            write.at,
            use.at,
            EdgeTypes.REACHING_DEF,
            PropertyNames.VARIABLE,
            write.at.code
          )

    /** The assignments of each variable as a whole. */
    private val assignments: Map[String, List[Call]] = all.view.mapValues(
      _.filter(o => o.isTarget && o.path.keys.isEmpty).flatMap(_.at.inCall)
    ).toMap

    /** Whether the variable is assigned as a whole on every way from `write` to `use`. */
    private def isReplaced(use: Occurrence, write: Call): Boolean =
        assignments.getOrElse(use.path.variable, Nil).exists(assignment =>
            order.dominatorsOf(use.at).contains(assignment) &&
                order.after(write).contains(assignment) &&
                !order.after(assignment).contains(write)
        )
  end ReferenceLinks

  /** `function() use (&$a)`: what the closure writes to `$a` is there after the closure is made. */
  private def linkCapturedReferences(dstGraph: DiffGraphBuilder): Unit =
      cpg.methodRef.foreach { ref =>
          ref.referencedMethod.foreach { closure =>
              closure.ast.isLocal.filter(l =>
                  l.closureBindingId.isDefined && l.code.startsWith("&")
              ).name.l.distinct.foreach { name =>
                def of(method: Method) =
                    method.ast.isIdentifier.filter(i => i.name == name && i.method == method)
                        .map(i => occurrence(i, i.name)).l
                Option(ref.method).foreach { outer =>
                  val after = (new CfgOrder).after(ref)
                  link(name, of(closure) ++ of(outer), dstGraph)((write, read) =>
                      write.method == closure && read.method == outer &&
                          after.contains(read.at)
                  )
                }
              }
          }
      }

  // ---- exceptions ----

  /** `throw new E($x)` hands the exception to the variable of a `catch` around it, or around a call
    * that leads to it.
    */
  private def linkExceptions(dstGraph: DiffGraphBuilder): Unit =
      cpg.controlStructure.controlStructureTypeExact(ControlStructureTypes.TRY).foreach {
          tryBlock =>
            val handlers =
                tryBlock.ast.isBlock.filter(b => b.code.startsWith("catch (")).filter(b =>
                    nearestTry(b).contains(tryBlock)
                ).l
            val uses = handlers.flatMap { handler =>
                CaughtVariable.findFirstMatchIn(handler.code).map(_.group(1)).toList.flatMap(name =>
                    handler.ast.isIdentifier.filter(i =>
                        i.name == name && i.method == handler.method
                    )
                )
            }
            if uses.nonEmpty then
              for
                body  <- tryBlock.astChildren.order(1).l
                value <- thrownIn(body)
                use   <- uses
              do
                dstGraph.addEdge(
                  value,
                  use,
                  EdgeTypes.REACHING_DEF,
                  PropertyNames.VARIABLE,
                  use.code
                )
      }

  private def nearestTry(node: AstNode): Option[ControlStructure] =
      Iterator.iterate(Option(node.astParent))(_.flatMap(n => Option(n.astParent)))
          .takeWhile(_.isDefined).flatten.collectFirst {
              case c: ControlStructure if c.controlStructureType == ControlStructureTypes.TRY => c
          }

  private def thrownIn(body: AstNode): List[Expression] =
    val seen = mutable.HashSet.empty[Long]
    def in(node: AstNode, depth: Int): List[Expression] =
      val scope = node match
        case m: Method  => m
        case n: CfgNode => n.method
        case _          => null
      val own = node.ast.collectAll[CfgNode].filter(_.method == scope).l
      own.collect {
          case c: ControlStructure if c.controlStructureType == ControlStructureTypes.THROW =>
              PhpDefUse.valuesOf(c)
      }.flatten ++
          (if depth >= MaxThrowDepth then Nil
           else
             own.collect { case c: Call => c }.flatMap(_._callOut.collectAll[Method]).filter(m =>
                 !m.isExternal && seen.size < MaxThrowers && seen.add(m.id())
             ).flatMap(in(_, depth + 1))
          )
    in(body, 0)

  // ---- generators ----

  private def linkSentValues(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.nameExact(Send).foreach { call =>
          for
            value     <- call.argumentOption(1)
            generator <- call._callOut.collectAll[Method]
            if generator.name != Send
            yielded <- yieldsOf(generator)
            target  <- receiverOf(yielded)
          do
            dstGraph.addEdge(
              value,
              target,
              EdgeTypes.REACHING_DEF,
              PropertyNames.VARIABLE,
              value.code
            )
      }

  private def yieldsOf(generator: Method): Iterator[ControlStructure] =
      generator.ast.collect { case GeneratorYield(y) => y }.filter(_.method == generator)

  /** What the value of a `yield` goes to: the variable it is assigned to, or the call it is an
    * operand of.
    */
  private def receiverOf(yielded: ControlStructure): Option[Expression] =
      Option(yielded.astParent).collect {
          case c: Call if c.name.startsWith(Operators.assignment) => c.argumentOption(1)
          case c: Call                                            => Some(c)
      }.flatten
end PhpSharedValuePass

object PhpSharedValuePass:
  private val GlobalStatement = "global"
  private val GlobalsArray    = "GLOBALS"
  private val FileScope       = "<global>"
  private val Send            = "send"
  private val CaughtVariable  = "\\$(\\w+)\\)$".r
  private val TakesReference  = "=\\s*&\\s*\\$".r
  private val MaxInheritance  = 32

  /** How many calls deep, and in how many functions, the throws behind a `try` are looked for. */
  private val MaxThrowDepth = 3
  private val MaxThrowers   = 200

  /** Above this many pairs of a write and a read a variable is linked within each file only. The
    * globals that a whole site shares, such as WordPress's `$wpdb` and `$post`, would otherwise
    * connect everything to everything.
    */
  private val MaxPairsBetweenFiles = 500

  /** The most edges a variable gets in one file. */
  private val MaxEdgesPerVariable = 20000
end PhpSharedValuePass
