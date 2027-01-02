package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{
    ControlStructureTypes,
    EdgeTypes,
    EvaluationStrategies,
    Languages,
    ModifierTypes,
    Operators,
    PropertyNames
}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{Limits, PhpCallbacks, PhpConstants}

import scala.annotation.tailrec
import scala.collection.mutable
import scala.util.chaining.*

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
  *   - A property that a class reads in its destructor, or in a method the destructor calls: PHP
  *     runs `__destruct` by itself, so no call leads there.
  *   - A property of an object that its class keeps in a static property, as a singleton is, since
  *     every function that asks for the object is given the same one.
  *   - A property that the class does not have, from and to its `__get` and `__set`.
  *   - A reference, `$b = &$a`, `foreach ($a as &$v)` or `use (&$a)`, between its two names, and a
  *     property of an object that has two names after `$b = $a`, or that an array, another object
  *     or a method's result holds under a second name.
  *   - A constant, from its `define("X", $x)` to every `X`.
  *   - An exception, from its `throw` to the variable of the `catch`.
  *   - A generator: `$g->send($x)` makes `$x` the value of the `yield` the generator stopped at.
  *     The call graph links such a call to the generator's function.
  *   - Text that a function prints after `ob_start()`, to the `ob_get_clean()` that returns it.
  */
class PhpSharedValuePass(cpg: Cpg) extends CpgPass(cpg):

  import PhpDefUse.{Path, outermost}
  import PhpSharedValuePass.*

  override def run(dstGraph: DiffGraphBuilder): Unit =
      if cpg.metaData.language.headOption.contains(Languages.PHP) then
        linkGlobals(dstGraph)
        linkStaticProperties(dstGraph)
        linkStaticVariables(dstGraph)
        linkDestructors(dstGraph)
        linkSingletons(dstGraph)
        linkMagicProperties(dstGraph)
        linkReferences(dstGraph)
        linkCapturedReferences(dstGraph)
        linkConstants(dstGraph)
        linkExceptions(dstGraph)
        linkSentValues(dstGraph)
        linkOutputBuffers(dstGraph)
        linkTokens(dstGraph)

  /** One place that names a shared variable: the element or property of it that is read or written
    * there, as the outermost expression and the path from the variable.
    *
    * @param isSetByCall
    *   whether `at` is an object whose method, called there, writes the property
    */
  private case class Occurrence(at: Expression, path: Path, isSetByCall: Boolean = false):
    val method: Method = at.method

    /** an assignment replaces the whole value here */
    val isTarget: Boolean =
        at.argumentIndex == 1 && at.inCall.exists(_.name == Operators.assignment)

    /** an assignment of something other than a constant puts a value here */
    val isWrite: Boolean =
        isSetByCall || at.argumentIndex == 1 && at.inCall.exists(c =>
            (c.name.startsWith(Operators.assignment) || c.name == "array_push") &&
                !c.argumentOption(2).exists(_.isInstanceOf[Literal])
        )

  private def occurrence(variable: Expression, name: String): Occurrence =
    val whole = outermost(variable)
    Occurrence(whole, Path(name, PhpDefUse.keysBetween(variable, whole)))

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

  // ---- tokens ----

  /** `strtok(" ")` goes on with the text that `strtok($text, " ")` was given before. */
  private def linkTokens(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.nameExact("strtok").filter(_.method != null).l.groupBy(_.method).valuesIterator
          .foreach { calls =>
            val (starts, next) = calls.partition(_.argumentOption(2).isDefined)
            for
              call  <- next
              start <- starts.filter(_.id() < call.id()).sortBy(_.id()).lastOption
              text  <- start.argumentOption(1)
              rest  <- call.argumentOption(1)
            do
              dstGraph.addEdge(
                text,
                rest,
                EdgeTypes.REACHING_DEF,
                PropertyNames.VARIABLE,
                text.code
              )
          }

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

  // ---- destructors ----

  private def linkDestructors(dstGraph: DiffGraphBuilder): Unit =
    val destructors = cpg.method.nameExact(Destructor).isExternal(false).filter(m =>
        m.typeDecl.nonEmpty
    ).l
    if destructors.nonEmpty then
      destructors.foreach { destructor =>
        val run = methodsRunBy(destructor)
        propertiesOf(destructor.typeDecl.fullName.head).foreach((property, all) =>
            link(property, all, dstGraph)((write, read) =>
                run.contains(read.method) && !run.contains(write.method)
            )
        )
      }

  /** Where each property of the objects of a class is, by its name. */
  private def propertiesOf(cls: String): Map[String, List[Occurrence]] =
      accessesByClass.filter((other, _) => inherits(other, cls) || inherits(cls, other))
          .values.flatten.toList.groupBy(_.path.variable)

  private lazy val accessesByClass: Map[String, List[Occurrence]] =
      cpg.call.nameExact(Operators.fieldAccess).filter(_.method != null).flatMap { access =>
          for
            field <- access.argumentOption(2).collect {
                case f: FieldIdentifier if !f.code.startsWith("$") => f.canonicalName
            }
            cls <- access.argumentOption(1).flatMap(classOfObject(_, access.method))
          yield cls -> occurrence(access, field)
      }.l.groupMap(_._1)(_._2)

  // ---- singletons ----

  private def linkSingletons(dstGraph: DiffGraphBuilder): Unit =
      singletons.foreach { cls =>
          propertiesOf(cls).foreach((property, all) =>
              link(property, all, dstGraph)((write, read) =>
                  write.method != read.method && !isLeftToConstructor(read)
              )
          )
      }

  // the constructor runs before anything else is written to the object
  private def isLeftToConstructor(read: Occurrence): Boolean = read.method.name == Constructor

  /** The classes that keep an object of their own in a static property. */
  private lazy val singletons: Set[String] =
      cpg.call.nameExact(Constructor).filter(_.method != null).flatMap { call =>
          for
            made <- Option(call.astParent).collect { case b: Block => b }
            kept <- made.inCall.filter(c =>
                c.name.startsWith(Operators.assignment)
            ).argument(1).collect { case c: Call if isStaticProperty(c) => c }.headOption
            cls <- classMeant(call.methodFullName.stripSuffix(s"->$Constructor"), call.method)
            own <- kept.argumentOption(1).flatMap(classNamed(_, call.method))
            if inherits(cls, own) || inherits(own, cls)
          yield cls
      }.toSet

  private def isStaticProperty(access: Call): Boolean =
      access.name == Operators.fieldAccess && access.argumentOption(2).exists {
          case f: FieldIdentifier => f.code.startsWith("$")
          case _                  => false
      }

  private def classMeant(written: String, method: Method): Option[String] =
      (written.stripPrefix("\\") match
        case "self" | "static" => method.typeDecl.fullName.headOption
        case name              => Some(name)
      ).filter(typesByName.contains)

  /** The functions that return the object which the class of a singleton keeps. */
  private lazy val singletonGetters: Map[String, String] =
      if singletons.isEmpty then Map.empty
      else
        cpg.method.isExternal(false).filter(_.typeDecl.nonEmpty).flatMap { method =>
            method.ast.isReturn.astChildren.collect { case c: Call => c }.flatMap(c =>
                if isStaticProperty(c) then Some(c)
                else if c.name == CoalesceAssignment then
                  c.argumentOption(1).collect { case t: Call if isStaticProperty(t) => t }
                else None
            ).flatMap(_ => method.typeDecl.fullName).find(singletons.contains)
                .map(method.fullName -> _)
        }.toMap

  // ---- properties that __get and __set stand for ----

  private def linkMagicProperties(dstGraph: DiffGraphBuilder): Unit =
    val getters = magicMethods(MagicGet)
    val setters = magicMethods(MagicSet)
    if getters.nonEmpty || setters.nonEmpty then
      accessesByClass.foreach { (cls, all) =>
        val getter = inherited(cls, getters)
        val setter = inherited(cls, setters)
        all.filter(o => isMissing(cls, o)).foreach { o =>
            if o.isTarget && o.path.keys.isEmpty then
              for
                method <- setter
                value  <- o.at.inCall.flatMap(_.argumentOption(2)) if !value.isInstanceOf[Literal]
                param  <- method.parameter.index(2)
                use    <- method.ast.isIdentifier.nameExact(param.name)
              do addEdge(value, use, o.path.variable, dstGraph)
            else
              for
                method <- getter
                value <- method.ast.isReturn.filter(_.method == method).astChildren
                    .collect { case e: Expression if !e.isInstanceOf[Literal] => e }
              do addEdge(value, accessIn(o.at), o.path.variable, dstGraph)
        }
      }
    end if
  end linkMagicProperties

  private def linkOutputBuffers(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.filter(c => BufferReads.contains(c.name) && c.methodFullName == c.name)
          .filter(_.method != null).l.groupBy(_.method).foreach { (method, reads) =>
            val order  = new CfgOrder
            val calls  = method._callViaContainsOut.l
            val starts = calls.filter(_.name == "ob_start")
            val prints = calls.filter(c => Prints.contains(c.name) && c.methodFullName == c.name)
            for
              print <- prints
              after = order.after(print)
              if starts.exists(order.after(_).contains(print))
              read  <- reads.filter(after.contains)
              value <- print.argument if !value.isInstanceOf[Literal]
            do addEdge(value, read, "", dstGraph)
          }

  private def addEdge(
    from: Expression,
    to: Expression,
    name: String,
    dstGraph: DiffGraphBuilder
  ): Unit = dstGraph.addEdge(from, to, EdgeTypes.REACHING_DEF, PropertyNames.VARIABLE, name)

  /** The property itself in `$o->list["a"]`. */
  @tailrec
  private def accessIn(at: Expression): Expression =
      at match
        case c: Call if c.name == Operators.indexAccess =>
            c.argumentOption(1) match
              case Some(base) => accessIn(base)
              case None       => at
        case _ => at

  private def magicMethods(name: String): Map[String, Method] =
      cpg.method.nameExact(name).isExternal(false).flatMap(m => m.typeDecl.fullName.map(_ -> m))
          .toMap

  private def inherited(cls: String, methods: Map[String, Method]): Option[Method] =
      if methods.isEmpty then None
      else methods.collectFirst { case (owner, m) if inherits(cls, owner) => m }

  /** Whether the class has no such property, or has it only for its own code. */
  private def isMissing(cls: String, o: Occurrence): Boolean =
    val property = o.path.variable
    val declared = declaring(cls, property)
    typesByName.get(declared).flatMap(_.member.find(_.name == property)) match
      case None => true
      case Some(member) =>
          !member.modifier.modifierType.exists(_ == ModifierTypes.PUBLIC) &&
          !o.method.typeDecl.fullName.exists(in => inherits(in, cls) || inherits(cls, in)) &&
          member.modifier.modifierType.exists(m =>
              m == ModifierTypes.PRIVATE || m == ModifierTypes.PROTECTED
          )

  // ---- classes of objects ----

  /** The class of `$this`, or of a variable that is known to hold one of the project's. */
  private def classOfObject(base: Expression, method: Method): Option[String] =
      base match
        case i: Identifier if i.name == "this" => method.typeDecl.fullName.headOption
        case i: Identifier =>
            (i.typeFullName +: (i.dynamicTypeHintFullName ++ i._refOut.collect {
                case p: MethodParameterIn => p.typeFullName
            })).find(typesByName.contains)
                .orElse(classesOfNew.get((method.id(), i.name)))
        case c: Call => c._callOut.collectAll[Method].map(_.fullName)
                .flatMap(singletonGetters.get).nextOption()
        case _ => None

  /** The class of each variable that a function assigns a `new C`, which is a block. */
  private lazy val classesOfNew: Map[(Long, String), String] =
      cpg.call.nameExact(Constructor).filter(_.method != null).flatMap { call =>
        val cls = call.methodFullName.stripSuffix(s"->$Constructor")
        call.astParent match
          case made: Block if typesByName.contains(cls) =>
              made.inCall.nameExact(Operators.assignment).argument(1).isIdentifier
                  .map(i => (call.method.id(), i.name) -> cls)
          case _ => Iterator.empty
      }.toMap ++
          (if singletonGetters.isEmpty then Nil
           else
             cpg.call.nameExact(Operators.assignment).filter(_.method != null).flatMap { c =>
                 for
                   target <- c.argumentOption(1).collect { case i: Identifier => i }
                   value  <- c.argumentOption(2).collect { case v: Call => v }
                   cls <- value._callOut.collectAll[Method].map(_.fullName)
                       .flatMap(singletonGetters.get).nextOption()
                 yield (c.method.id(), target.name) -> cls
             }.l
          )

  private def inherits(cls: String, from: String): Boolean =
    def search(name: String, depth: Int): Boolean =
        name == from || depth < MaxInheritance && typesByName.get(name).exists(
          _.inheritsFromTypeFullName.exists(b => search(b.stripPrefix("\\"), depth + 1))
        )
    search(cls, 0)

  /** The destructor and the methods it calls on its own object, and those they call on it. */
  private def methodsRunBy(destructor: Method): Set[Method] =
    val found   = mutable.LinkedHashSet(destructor)
    val pending = mutable.Queue(destructor)
    while pending.nonEmpty do
      pending.dequeue()._callViaContainsOut.filter(
        _.argumentOption(0).exists {
            case i: Identifier => i.name == "this"
            case _             => false
        }
      ).flatMap(_._callOut).foreach {
          case m: Method if !m.isExternal && found.add(m) => pending.enqueue(m)
          case _                                          => ()
      }
    found.toSet

  // ---- references ----

  /** `$bound = &$to`: from there on both name one value. After `$bound = $to` they do so only if it
    * is an object, and then only a write to a property of it is seen under the other name.
    */
  private case class Reference(at: Call, bound: Path, to: Path, ofObject: Boolean = false)

  /** A value written under one of the names of a reference is read under the other. */
  private def linkReferences(dstGraph: DiffGraphBuilder): Unit =
      cpg.call.nameExact(Operators.assignment).filter(c =>
          c.method != null
      ).flatMap(c =>
          if TakesReference.findFirstIn(c.code).isDefined then referenceTaken(c).toList
          else objectTaken(c).toList ++ objectsStored(c)
      ).l.++(objectsGiven).groupBy(_.at.method).pipe(found =>
          found ++ throughResults.keys.filterNot(found.contains).map(_ -> Nil)
      ).foreach { (method, found) =>
        val references = found ++ throughOthers(found)
        val results    = throughResults.getOrElse(method, Nil)
        val names = references.flatMap(r => List(r.bound.variable, r.to.variable)).toSet ++
            results.map(_.path.variable)
        val all = method.ast.isIdentifier.filter(i => names.contains(i.name) && i.method == method)
            .map(i => occurrence(i, i.name)).l.++(results).groupBy(_.path.variable)
            .map((name, found) => name -> (found ++ found.flatMap(setByCall)))
        val links = new ReferenceLinks(all, dstGraph)
        // the object itself in `$b->me()->c`, where the property has an occurrence of its own
        val bases = results.filterNot(_.isSetByCall).flatMap(o =>
            o.at.ast.isIdentifier.nameExact(o.path.variable).id
        ).toSet
        results.filter(_.isWrite).foreach(links.addResult(_, bases))
        references.foreach { r =>
          links.add(r, r.bound, r.to)
          links.add(r, r.to, r.bound)
        }
      }

  /** The properties written and read through what a call returns, `$b->me()->c = $v`, under the
    * name that the object has in the caller: `$b->c` where the method returns `$this`. They are
    * only looked for in the methods that write one, there or by a call that is given the object.
    */
  private lazy val throughResults: Map[Method, List[Occurrence]] =
    def ofAccess(access: Call): Option[Occurrence] =
        if outermost(access) != access || PhpDefUse.pathOf(access).isDefined then None
        else objectNamed(access, MaxReturned).map(Occurrence(access, _))
    def ofGiven(result: Call): List[Occurrence] =
        for
          call <- result.inCall.l
          if !call.name.startsWith("<operator>") && call.name != Constructor
          method  <- onlyMethodOf(call).toList
          written <- writtenIn(method, call, result)
          if written.nonEmpty
          path <- objectNamed(result, MaxReturned).toList
        yield Occurrence(result, path.copy(keys = path.keys ++ written), isSetByCall = true)
    def isAccess(c: Call): Boolean =
        c.name == Operators.fieldAccess || c.name == Operators.indexAccess
    val assigned = cpg.call.filter(c =>
        c.name.startsWith(Operators.assignment) && c.method != null
    ).flatMap(_.argumentOption(1)).collectAll[Call].filter(isAccess).flatMap(ofAccess)
        .filter(_.isWrite)
    val set = cpg.call.filter(c =>
        !c.name.startsWith("<operator>") && c.method != null && c.argumentIndex >= 0
    ).flatMap(ofGiven)
    val givenIn = set.toList.groupBy(_.method)
    (assigned.map(_.method).toSet ++ givenIn.keys).iterator.map(m =>
        m -> (m._callViaContainsOut.filter(isAccess).flatMap(ofAccess).l ++
            givenIn.getOrElse(m, Nil))
    ).toMap
  end throughResults

  /** The properties that `method` writes to what `call` gives it as `result`, as their keys. */
  private def writtenIn(
    method: Method,
    call: Call,
    result: Expression
  ): List[List[Option[String]]] =
    val names =
        if result.argumentIndex == 0 then List("this")
        else method.parameter.filter(p => argumentFor(call, p).contains(result)).name.l
    method._callViaContainsOut.filter(_.name.startsWith(Operators.assignment))
        .filterNot(_.argumentOption(2).exists(_.isInstanceOf[Literal]))
        .flatMap(_.argumentOption(1)).filter(PhpDefUse.isPropertyWrite)
        .flatMap(PhpDefUse.pathOf).filter(p => names.contains(p.variable)).map(_.keys).l.distinct

  /** The name that an object has where `value` is: its own, or the one of what a method returns. */
  private def objectNamed(value: Expression, depth: Int): Option[Path] =
      PhpDefUse.pathOf(value).orElse(value match
        case access: Call
            if access.name == Operators.fieldAccess || access.name == Operators.indexAccess =>
            for
              base  <- access.argumentOption(1)
              named <- objectNamed(base, depth)
            yield named.copy(keys = named.keys ++ PhpDefUse.keysBetween(base, access))
        case call: Call if depth > 0 && !call.name.startsWith("<operator>") =>
            for
              method   <- onlyMethodOf(call)
              returned <- returnedObject(method, depth - 1)
              passed <-
                  if returned.variable == "this" then call.argumentOption(0)
                  else
                    method.parameter.nameExact(returned.variable).nextOption()
                        .flatMap(argumentFor(call, _))
              named <- objectNamed(passed, depth)
            yield named.copy(keys = named.keys ++ returned.keys)
        case _ => None
      )

  /** The object that is all a method ever returns, as a path from `$this` or a parameter. */
  private def returnedObject(method: Method, depth: Int): Option[Path] =
      method._returnViaContainsOut.map(
        _.astChildren.collectAll[Expression].headOption.flatMap(objectNamed(_, depth))
      ).toSet.toList match
        case List(Some(only)) =>
            Some(only).filter(path =>
                path.variable == "this" || method.parameter.name.contains(path.variable) &&
                    !method._callViaContainsOut.exists(c =>
                        c.name.startsWith(Operators.assignment) &&
                            c.argumentOption(1).flatMap(PhpDefUse.pathOf)
                                .contains(Path(path.variable, Nil))
                    )
            )
        case _ => None

  /** The methods that write a property, themselves or by a method they call on the object. */
  private lazy val methodsWithPropertyWrites: Set[Method] =
      cpg.call.nameExact(Operators.assignment).filter(c =>
          c.method != null && c.argumentOption(1).exists(PhpDefUse.isPropertyWrite)
      ).map(_.method).toSet ++ cpg.call.filter(c =>
          !c.name.startsWith("<operator>") && c.name != Constructor && c.method != null &&
              c.argumentOption(0).isDefined && onlyMethodOf(c).exists(keptIn(_, 0).nonEmpty) ||
              c.name == "array_push" && TakesReference.findFirstIn(c.code).isDefined
      ).map(_.method) ++ throughResults.keys

  private def objectTaken(call: Call): Option[Reference] =
      if !methodsWithPropertyWrites.contains(call.method) then None
      else
        for
          target <- call.argumentOption(1)
          bound  <- PhpDefUse.pathOf(target)
          source <- call.argumentOption(2)
          to     <- PhpDefUse.pathOf(source).orElse(iterated(source))
        yield Reference(call, bound, to, ofObject = true)

  /** The objects that `$a = ["k" => $b]`, `$a = new C($b)` and `$a = $b->get()` leave under two
    * names: `$a["k"]` and `$b`, `$a->p` and `$b` where the constructor keeps its argument in `p`,
    * and `$a` and `$b->p` where the method returns it.
    */
  private def objectsStored(assignment: Call): List[Reference] =
      if !methodsWithPropertyWrites.contains(assignment.method) then Nil
      else
        for
          target <- assignment.argumentOption(1).toList
          bound  <- PhpDefUse.pathOf(target).toList
          value  <- assignment.argumentOption(2).toList
          (keys, held) <- heldBy(value, MaxChained).map {
              // one property of the new object that is also in another
              case (keys, Path("this", others)) if isMade(value) =>
                  keys -> bound.copy(keys = bound.keys ++ others)
              case other => other
          }
        yield Reference(assignment, bound.copy(keys = bound.keys ++ keys), held, ofObject = true)

  /** What `value` holds under a name of its own, with the keys that lead there from `value`. */
  private def heldBy(value: Expression, depth: Int): List[(List[Option[String]], Path)] =
      value match
        case block: Block =>
            elementsHeld(block, MaxNestedArrays) ++ block.astChildren.isCall
                .filter(_.name == Constructor)
                .flatMap(c => keptBy(c).map((to, from) => to.keys -> from)).l
        case get: Call if depth > 0 && !get.name.startsWith("<operator>") =>
            returnedBy(get) match
              // `(new C)->set($b)`, where the method returns its object
              case Some(Path("this", Nil)) =>
                  val receiver = get.argumentOption(0).toList
                  receiver.flatMap(PhpDefUse.pathOf).map(Nil -> _) ++
                      receiver.flatMap(heldBy(_, depth - 1)) ++
                      keptBy(get).map((to, from) => to.keys -> from)
              case Some(returned) =>
                  get.argumentOption(0).flatMap(PhpDefUse.pathOf)
                      .map(o => Nil -> o.copy(keys = o.keys ++ returned.keys)).toList
              case None => objectNamed(get, MaxReturned).map(Nil -> _).toList
        case _ => Nil

  /** Whether the value is an object made in place, `new C` or `(new C)->set($b)`. */
  @tailrec
  private def isMade(value: Expression): Boolean =
      value match
        case _: Block => true
        case call: Call =>
            call.argumentOption(0) match
              case Some(receiver) => isMade(receiver)
              case None           => false
        case _ => false

  /** The variables that are elements of an array written in place, with the keys that lead there.
    */
  private def elementsHeld(array: Block, depth: Int): List[(List[Option[String]], Path)] =
      PhpCallbacks.elementsOf(array).getOrElse(Nil).flatMap {
          case (key, _, inner: Block) if depth > 0 =>
              elementsHeld(inner, depth - 1).map((keys, held) => (key :: keys, held))
          case (key, _, value) => PhpDefUse.pathOf(value).map(List(key) -> _)
      }

  /** `$a[] = $b` and `$a->set($b)`, where the method keeps its argument. */
  private def objectsGiven: List[Reference] =
      methodsWithPropertyWrites.toList.flatMap(_._callViaContainsOut).flatMap {
          case push if push.name == "array_push" =>
              for
                array <- push.argumentOption(1).flatMap(PhpDefUse.pathOf).toList
                held  <- push.argumentOption(2).flatMap(PhpDefUse.pathOf).toList
              yield Reference(
                push,
                array.copy(keys = array.keys :+ None),
                held,
                ofObject = TakesReference.findFirstIn(push.code).isEmpty
              )
          case call if call.name.startsWith("<operator>") || call.name == Constructor => Nil
          case call =>
              for
                target     <- call.argumentOption(0).flatMap(PhpDefUse.pathOf).toList
                (to, from) <- keptBy(call)
                if from.variable != "this" || call.argument.exists(a =>
                    PhpDefUse.pathOf(a).contains(from)
                )
              yield Reference(
                call,
                target.copy(keys = target.keys ++ to.keys),
                from,
                ofObject = true
              )
      }

  /** What the method that `call` runs keeps in properties of its object, as the paths from `$this`
    * and from the variable of the caller, or from `$this` again for `$this->a = $this->b`.
    */
  private def keptBy(call: Call): List[(Path, Path)] =
      for
        method     <- onlyMethodOf(call).toList
        (to, from) <- keptIn(method, MaxParentConstructors)
        passed <-
            if from.variable == "this" then List(from)
            else
              method.parameter.nameExact(from.variable).flatMap(p => argumentFor(call, p))
                  .flatMap(PhpDefUse.pathOf).map(a => a.copy(keys = a.keys ++ from.keys)).l
      yield to -> passed

  private def argumentFor(call: Call, param: MethodParameterIn): Option[Expression] =
      call.argument.find(_.argumentName.contains(param.name))
          .orElse(call.argumentOption(param.index).filter(_.argumentName.isEmpty))

  private def onlyMethodOf(call: Call): Option[Method] =
      call._callOut.collectAll[Method].filterNot(_.isExternal).l match
        case List(method) => Some(method)
        case _            => None

  private val kept = mutable.LongMap.empty[List[(Path, Path)]]

  /** `$this->p = $x` for a parameter that is not assigned itself, or for another property. */
  private def keptIn(method: Method, depth: Int): List[(Path, Path)] =
      kept.getOrElseUpdate(
        method.id(), {
            val assignments = method._callViaContainsOut.filter(_.name == Operators.assignment).l
            val targets     = assignments.flatMap(_.argumentOption(1)).flatMap(PhpDefUse.pathOf)
            val changed     = targets.filter(_.keys.isEmpty).map(_.variable).toSet
            val parameters  = method.parameter.name.toSet
            val pushes      = method._callViaContainsOut.filter(_.name == "array_push").l
            val own = (assignments ++ pushes).flatMap(a =>
                for
                  target <- a.argumentOption(1).flatMap(PhpDefUse.pathOf)
                  from   <- a.argumentOption(2).flatMap(PhpDefUse.pathOf)
                  to = if a.name == Operators.assignment then target
                  else target.copy(keys = target.keys :+ None)
                  if to.variable == "this" && to.keys.nonEmpty && !changed.contains(from.variable)
                  if parameters.contains(from.variable) && (from.variable != "this" ||
                      from.keys.nonEmpty)
                yield to -> from
            )
            val parents =
                if depth == 0 then Nil
                else
                  method._callViaContainsOut.filter(c =>
                      c.name == Constructor && c.code.startsWith("parent::")
                  ).flatMap(c =>
                      for
                        parent     <- onlyMethodOf(c).toList
                        (to, from) <- keptIn(parent, depth - 1)
                        passed <-
                            if from.variable == "this" then List(from)
                            else
                              parent.parameter.nameExact(from.variable)
                                  .flatMap(p => argumentFor(c, p)).flatMap(PhpDefUse.pathOf)
                                  .map(a => a.copy(keys = a.keys ++ from.keys)).l
                      yield to -> passed
                  ).l
            own ++ parents
        }
      )

  /** `$this` or a property of it, where that is all the method ever returns. */
  private def returnedBy(call: Call): Option[Path] =
      onlyMethodOf(call).flatMap(returnedObject(_, MaxReturned)).filter(_.variable == "this")

  /** After `$l = [$a]`, `$b = $l[0]` is `$a` too, and so is each `$b` of `foreach ($l as $b)`. */
  private def throughOthers(references: List[Reference]): List[Reference] =
    val objects = references.filter(_.ofObject)
    val order   = new CfgOrder
    objects.iterator.flatMap(later =>
        objects.iterator.filter(earlier =>
            earlier != later && earlier.bound.variable == later.to.variable &&
                earlier.bound.keys.nonEmpty &&
                earlier.bound.keys.size >= later.to.keys.size &&
                earlier.bound.overlaps(later.to) && order.after(earlier.at).contains(later.at)
        ).map(earlier =>
          val below = earlier.bound.keys.drop(later.to.keys.size)
          later.copy(
            bound = later.bound.copy(keys = later.bound.keys ++ below),
            to = earlier.to
          )
        )
    ).filter(r => r.bound != r.to).take(MaxComposed).toList.distinct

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
          case c: Call                                  => Some(c)
          case _                                        => None
        iterator <- Option(current).collect { case c: Call if c.name == "current" => c }
            .flatMap(_.argumentOption(0)).collect { case i: Identifier => i }
        array <- iterator.method.ast.isIdentifier.nameExact(iterator.name).filter(
          _.argumentIndex == 1
        ).inCall.nameExact(Operators.assignment).argument(2).headOption
        path <- PhpDefUse.pathOf(array)
      yield path.copy(keys = path.keys :+ None)

  /** The properties that `$o->set($x)` writes, for the object it is called on. */
  private def setByCall(receiver: Occurrence): List[Occurrence] =
      if receiver.at.argumentIndex != 0 then Nil
      else
        receiver.at.inCall.filter(c =>
            !c.name.startsWith("<operator>") && c.name != Constructor
        ).flatMap(onlyMethodOf).flatMap(keptIn(_, 0)).map(_._1.keys).l.distinct.map(keys =>
            receiver.copy(
              path = receiver.path.copy(keys = receiver.path.keys ++ keys),
              isSetByCall = true
            )
        )

  /** Whether the object that `use` names is used for the property at the end of `seen`. It is not
    * where a method is called on the object that reads only other properties.
    */
  private def mayRead(use: Occurrence, seen: Path): Boolean =
    val rest = seen.keys.drop(use.path.keys.size)
    rest.isEmpty || use.at.argumentIndex != 0 || use.at.inCall.forall(call =>
        readsIn(call, rest, MaxReaders, Set.empty)
    )

  private def readsIn(
    call: Call,
    rest: List[Option[String]],
    depth: Int,
    passed: Set[Method]
  ): Boolean =
      onlyMethodOf(call) match
        case Some(method) if depth > 0 =>
            val wanted = Path("this", rest)
            !passed.contains(method) && method.ast.isIdentifier.nameExact("this").exists { self =>
              val named = occurrence(self, "this")
              !named.isTarget && named.path.overlaps(wanted) && (
                if named.at == self && self.argumentIndex == 0 then
                  self.inCall.exists(readsIn(_, rest, depth - 1, passed + method))
                else true
              )
            }
        case _ => true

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
          below = write.path.keys.drop(written.keys.size)
          if !reference.ofObject || below.headOption.flatten.exists(_.startsWith("->"))
          call <- write.at.inCall
          if call != reference.at && order.after(reference.at).contains(call)
          if !(reference.ofObject && (holdsAnother(written.variable, reference.at, call) ||
              holdsAnother(read.variable, reference.at, call)))
          seen = Path(read.variable, read.keys ++ below)
          _    = addToCaller(write, seen)
          use <- all.getOrElse(read.variable, Nil)
          if !use.isTarget && !use.isSetByCall && use.path.overlaps(seen) && order.after(call)
              .contains(use.at)
          ends = (write.at.id(), use.at.id())
          if !linked(ends) && counts(written.variable -> read.variable) < MaxEdgesPerVariable
          if !isReplaced(use, call) && !isWrittenAgain(write, call, use)
          if !reference.ofObject || mayRead(use, seen)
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

    /** `$b->me()->c = $v` is read as `$b->c`, where `me` returns its object. */
    def addResult(write: Occurrence, bases: Set[Long]): Unit =
        for
          call <- write.at.inCall
          _ = addToCaller(write, write.path)
          use <- all.getOrElse(write.path.variable, Nil)
          if !bases.contains(use.at.id()) && use.at != write.at && !use.isTarget && !use.isSetByCall &&
              use.path.overlaps(write.path) && order.after(call).contains(use.at)
          ends = (write.at.id(), use.at.id())
          if !linked(ends) && !isReplaced(use, call) && !isWrittenAgain(write, call, use)
          if mayRead(use, write.path)
        do
          linked += ends
          dstGraph.addEdge(
            write.at,
            use.at,
            EdgeTypes.REACHING_DEF,
            PropertyNames.VARIABLE,
            write.at.code
          )

    /** The caller sees a property written to an object it gave, and any part of a variable it gave
      * by reference.
      */
    private def addToCaller(write: Occurrence, seen: Path): Unit =
        for
          param <- write.method.parameter.nameExact(seen.variable)
          if seen.keys.headOption.flatten.exists(_.startsWith("->")) ||
              param.evaluationStrategy == EvaluationStrategies.BY_REFERENCE
          out <- param.asOutput
          if linked.add((write.at.id(), out.id()))
        do
          dstGraph.addEdge(
            write.at,
            out,
            EdgeTypes.REACHING_DEF,
            PropertyNames.VARIABLE,
            write.at.code
          )

    /** The assignments of each variable as a whole. */
    private val assignments: Map[String, List[Call]] = all.view.mapValues(
      _.filter(o => o.isTarget && o.path.keys.isEmpty).flatMap(_.at.inCall)
    ).toMap

    /** Whether the variable is given another object on every way from `taken` to `write`. */
    private def holdsAnother(variable: String, taken: Call, write: Call): Boolean =
        assignments.getOrElse(variable, Nil).exists(assignment =>
            assignment != taken && assignment != write &&
                order.dominatorsOf(write).contains(assignment) &&
                order.after(taken).contains(assignment) &&
                !order.after(assignment).contains(taken)
        )

    /** Whether the same property is written again, by the same name, on every way to `use`. */
    private def isWrittenAgain(write: Occurrence, call: Call, use: Occurrence): Boolean =
        write.path.keys.forall(_.isDefined) &&
            all.getOrElse(write.path.variable, Nil).exists(o =>
                o.isTarget && o.path == write.path && o.at != write.at && o.at.inCall.exists(
                  again =>
                      order.dominatorsOf(use.at).contains(again) &&
                          order.after(call).contains(again) &&
                          !order.after(again).contains(call)
                )
            )

    /** Whether the variable is assigned as a whole on every way from `write` to `use`. */
    private def isReplaced(use: Occurrence, write: Call): Boolean =
        assignments.getOrElse(use.path.variable, Nil).exists(assignment =>
            order.dominatorsOf(use.at).contains(assignment) &&
                order.after(write).contains(assignment) &&
                !order.after(assignment).contains(write)
        )
  end ReferenceLinks

  /** What a closure writes to a variable it captured is there after the closure is made: to `$a` in
    * `function() use (&$a)`, and to a property of the object that `$a` holds, or of `$this`, in any
    * closure. The caller of the function around the closure sees the property too.
    */
  private def linkCapturedReferences(dstGraph: DiffGraphBuilder): Unit =
      cpg.methodRef.foreach { ref =>
          ref.referencedMethod.foreach { closure =>
              closure.ast.isLocal.filter(_.closureBindingId.isDefined).foreach { captured =>
                val name        = captured.name
                val byReference = captured.code.startsWith("&")
                def of(method: Method) =
                    method.ast.isIdentifier.filter(i => i.name == name && i.method == method)
                        .map(i => occurrence(i, i.name)).l
                val writes = of(closure).filter(o =>
                    o.isWrite && (byReference || PhpDefUse.isPropertyWrite(o.at))
                )
                if writes.nonEmpty then
                  enclosing(ref, name).foreach { (ref, outer) =>
                    val after = (new CfgOrder).after(ref)
                    link(name, writes ++ of(outer).filterNot(_.isTarget), dstGraph)((write, read) =>
                        write.method == closure && read.method == outer &&
                            after.contains(read.at)
                    )
                    for
                      param <- outer.parameter.nameExact(name)
                      out   <- param.asOutput
                      write <- writes if PhpDefUse.isPropertyWrite(write.at)
                    do
                      dstGraph.addEdge(
                        write.at,
                        out,
                        EdgeTypes.REACHING_DEF,
                        PropertyNames.VARIABLE,
                        name
                      )
                  }
                end if
              }
          }
      }

  /** The function in which a closure is made at `ref`, and the one around that if it is a closure
    * that captured the variable itself, and so on, each with the place where the closure inside is
    * made.
    */
  private def enclosing(ref: MethodRef, name: String): List[(MethodRef, Method)] =
    val found   = mutable.LinkedHashMap.empty[Method, MethodRef]
    val pending = mutable.Queue(ref)
    while pending.nonEmpty do
      val inner = pending.dequeue()
      Option(inner.method).filterNot(found.contains).foreach { outer =>
        found(outer) = inner
        if outer.ast.isLocal.exists(l => l.name == name && l.closureBindingId.isDefined) then
          pending ++= refsByName.getOrElse(outer.fullName, Nil)
      }
    found.toList.map(_.swap)

  private lazy val refsByName: Map[String, List[MethodRef]] =
      cpg.methodRef.l.groupBy(_.methodFullName)

  // ---- constants ----

  /** A constant has the value it is defined with wherever the project reads it. */
  private def linkConstants(dstGraph: DiffGraphBuilder): Unit =
    val defined = cpg.call.nameExact("define").flatMap { call =>
        for
          name  <- call.argumentOption(1).flatMap(PhpDefUse.literalValue)
          value <- call.argumentOption(2)
        yield name.stripPrefix("\\") -> value
    }.l.groupMap(_._1)(_._2)
    if defined.nonEmpty then
      val byAccess = cpg.fieldAccess.filter(_.argumentOption(1).exists {
          case i: Identifier => i.name == FileScope
          case _             => false
      }).flatMap(a =>
          a.argumentOption(2).collect { case f: FieldIdentifier => f.canonicalName -> a }
      )
      val byName = cpg.call.nameExact("constant").flatMap(c =>
          c.argumentOption(1).flatMap(PhpDefUse.literalValue).map(_ -> c)
      )
      (byAccess ++ byName).foreach { (name, read) =>
        val values = defined.getOrElse(name.stripPrefix("\\"), Nil)
        PhpConstants.readBy(read, values).filterNot(_.isInstanceOf[Literal]).foreach(value =>
            dstGraph.addEdge(
              value,
              read,
              EdgeTypes.REACHING_DEF,
              PropertyNames.VARIABLE,
              name
            )
        )
      }
    end if
  end linkConstants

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
                use   <- uses.flatMap(u => List(u, outermost(u)).distinct)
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
  private val BufferReads           = Set("ob_get_clean", "ob_get_contents", "ob_get_flush")
  private val Prints                = Set("echo", "print", "printf", "print_r", "var_dump")
  private val MaxNestedArrays       = 3
  private val MaxParentConstructors = 3
  private val MaxReaders            = 5
  private val MaxReturned           = 4
  private val MaxComposed           = 200
  private val MaxChained            = 10
  private val Destructor            = "__destruct"
  private val Constructor           = "__construct"
  private val CoalesceAssignment    = "<operator>.assignmentCoalesce"
  private val MagicGet              = "__get"
  private val MagicSet              = "__set"
  private val GlobalStatement       = "global"
  private val GlobalsArray          = "GLOBALS"
  private val FileScope             = "<global>"
  private val Send                  = "send"
  private val CaughtVariable        = "\\$(\\w+)\\)$".r
  private val TakesReference        = "=\\s*&\\s*\\$".r
  private val MaxInheritance        = 32

  /** How many calls deep, and in how many functions, the throws behind a `try` are looked for. */
  private val MaxThrowDepth = 3
  private val MaxThrowers   = 200

  /** Above this many pairs of a write and a read a variable is linked within each file only. The
    * globals that a whole site shares, such as WordPress's `$wpdb` and `$post`, would otherwise
    * connect everything to everything.
    */
  private def MaxPairsBetweenFiles = Limits.PhpPairsBetweenFiles

  /** The most edges a variable gets in one file. */
  private val MaxEdgesPerVariable = 20000
end PhpSharedValuePass
