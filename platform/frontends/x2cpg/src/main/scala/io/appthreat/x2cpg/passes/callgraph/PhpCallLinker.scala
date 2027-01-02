package io.appthreat.x2cpg.passes.callgraph

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{
    DispatchTypes,
    EdgeTypes,
    Languages,
    ModifierTypes,
    Operators
}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, Limits, PhpCallbacks}

import java.util.Locale
import scala.collection.mutable
import scala.jdk.CollectionConverters.*

/** Links PHP method calls by PHP's own method resolution. For PHP graphs it runs in place of
  * [[DynamicCallLinker]], whose full-name splitting cannot read `C->run`, and after
  * [[StaticCallLinker]].
  *
  * A method is looked up in the class itself, then in its traits (with `insteadof` and `as`, which
  * the frontend records in [[PhpCallLinker.TraitAdaptationTag]] tags), then in its parents, private
  * methods of a parent excepted. Class and method names compare case-insensitively.
  *
  *   - `$this->m()` and `static::m()` reach the method of the enclosing class and its overrides in
  *     subclasses; in a trait, those of every class that uses the trait.
  *   - `self::m()` reaches the method of the enclosing class, `parent::m()` that of its parents.
  *   - `C::m()` reaches the method of `C`, static or not.
  *   - A receiver of a declared class (a typed parameter or property, a return type) reaches the
  *     class's method and its overrides; one created by `new C` only `C`'s.
  *   - `new C` without a constructor of its own reaches the inherited one.
  *
  * A receiver of no declared class has the classes of the objects the project stores in it, which
  * [[PhpValues]] finds. When all that is known of it is that it is a parameter no call in the
  * project passes, or a property nothing in the project sets, the call is linked by name if the
  * project declares one method of that name, with a matching number of parameters. A receiver that
  * comes from a library is not linked by name.
  *
  * A function held in a value is found the same way: `$f($x)`, `[$this, "run"]($x)`, `$o->$m()`,
  * and the functions that `call_user_func`, `array_map`, WordPress's `do_action` and others call
  * back ([[io.shiftleft.semanticcpg.utils.PhpCallbacks]]). The edge to such a dispatcher's own
  * target stays. `$g->send($x)` on a generator is linked to the generator's function. A method the
  * class does not have reaches its `__call` or `__callStatic`.
  *
  * No call is renamed: only `CALL` edges change. When the project declares the method, the edge to
  * the external stub of the written name is removed; when it does not (the class extends a library
  * class) the stub stays.
  *
  * The maps are built once. Lookups and override sets are memoised per class and method name, and a
  * call that would reach more than [[PhpCallLinker.MaxTargets]] methods is linked to the statically
  * resolved ones only.
  */
class PhpCallLinker(cpg: Cpg) extends CpgPass(cpg):

  import PhpCallLinker.*

  override def run(dstGraph: DiffGraphBuilder): Unit =
      if cpg.metaData.language.headOption.contains(Languages.PHP) then
        // What a filter returns depends on its handlers, and the values were read without them
        hooks
        areHooksKnown = true
        values.forget()
        cpg.call.filterNot(_.name.startsWith("<operator")).foreach(link(_, dstGraph))

  private def lower(name: String): String = name.stripPrefix("\\").toLowerCase(Locale.ROOT)

  private lazy val classes: List[TypeDecl] = cpg.typeDecl.isExternal(false).l

  private lazy val classesByName: Map[String, List[TypeDecl]] =
      classes.groupBy(td => lower(td.fullName))

  private lazy val children: Map[String, List[TypeDecl]] =
      classes.flatMap(td => td.inheritsFromTypeFullName.map(base => lower(base) -> td)).groupMap(
        _._1
      )(_._2)

  private lazy val ownMethods = mutable.HashMap.empty[TypeDecl, Map[String, List[Method]]]

  /** The methods a class declares itself; the constructor the frontend makes up for a class that
    * declares none is not one of them.
    */
  private def declared(td: TypeDecl, name: String): List[Method] =
      ownMethods.getOrElseUpdate(
        td,
        td._methodViaAstOut.l.filterNot(isDefaultConstructor).groupBy(m => lower(m.name))
      ).getOrElse(name, Nil)

  private def isDefaultConstructor(m: Method): Boolean =
    val modifiers = m.modifier.modifierType.toSetImmutable
    modifiers.contains(ModifierTypes.VIRTUAL) && modifiers.contains(ModifierTypes.CONSTRUCTOR)

  private def isTrait(td: TypeDecl): Boolean     = td.code.startsWith("trait ")
  private def isInterface(td: TypeDecl): Boolean = td.code.startsWith("interface ")

  private def bases(td: TypeDecl): List[TypeDecl] =
      td.inheritsFromTypeFullName.toList.flatMap(n => classesByName.getOrElse(lower(n), Nil))

  private def traitsOf(td: TypeDecl): List[TypeDecl] = bases(td).filter(isTrait)
  private def parentsOf(td: TypeDecl): List[TypeDecl] =
      bases(td).filterNot(b => isTrait(b) || isInterface(b))

  private lazy val adaptations: Map[String, List[Adaptation]] =
      cpg.tag.nameExact(TraitAdaptationTag).value.l.distinct.flatMap { value =>
          value.split(AdaptationSeparator, -1).toList match
            case cls :: traitName :: method :: alias :: visibility :: insteadOf :: Nil =>
                Some(
                  lower(cls) -> Adaptation(
                    lower(traitName),
                    lower(method),
                    lower(alias),
                    visibility,
                    insteadOf.split(",").toList.filter(_.nonEmpty).map(lower)
                  )
                )
            case _ => None
      }.groupMap(_._1)(_._2)

  /** A method as a class sees it: `use T { run as private; }` changes its visibility there. */
  private case class Found(method: Method, isPrivate: Boolean)

  private def found(m: Method): Found =
      Found(m, m.modifier.modifierType.toSetImmutable.contains(ModifierTypes.PRIVATE))

  private val inClassCache = mutable.HashMap.empty[(TypeDecl, String), List[Found]]
  private val lookupCache  = mutable.HashMap.empty[(TypeDecl, String), List[Found]]

  /** The methods `name` names among those the class declares or takes from its traits. */
  private def inClass(td: TypeDecl, name: String): List[Found] =
      inClassCache.get((td, name)) match
        case Some(result) => result
        case None =>
            inClassCache((td, name)) = Nil // a trait that uses itself
            val own    = declared(td, name).map(found)
            val result = if own.nonEmpty then own else fromTraits(td, name)
            inClassCache((td, name)) = result
            result

  private def fromTraits(td: TypeDecl, name: String): List[Found] =
    val used = traitsOf(td)
    if used.isEmpty then return Nil
    val rules = adaptations.getOrElse(lower(td.fullName), Nil)

    def from(traitName: String, method: String): List[Found] =
        used.filter(t => traitName.isEmpty || lower(t.fullName) == traitName)
            .flatMap(inClass(_, method))

    val aliased = rules.filter(_.alias == name).flatMap { rule =>
        from(rule.traitName, rule.method).map(f =>
            if rule.visibility.isEmpty then f else f.copy(isPrivate = rule.visibility == Private)
        )
    }
    val excluded = rules.filter(_.method == name).flatMap(_.insteadOf).toSet
    val direct = used.filterNot(t => excluded.contains(lower(t.fullName))).flatMap(
      inClass(_, name)
    )
    val visibility = rules.find(r =>
        r.alias.isEmpty && r.method == name && r.visibility.nonEmpty
    )
    val adjusted = visibility.fold(direct)(r =>
        direct.map(_.copy(isPrivate = r.visibility == Private))
    )
    (aliased ++ adjusted).distinct
  end fromTraits

  /** The method a call to `name` on an object of exactly this class runs. */
  private def lookup(td: TypeDecl, name: String): List[Found] =
      lookupCache.get((td, name)) match
        case Some(result) => result
        case None =>
            lookupCache((td, name)) = Nil // a cyclic hierarchy
            val here = inClass(td, name)
            val result =
                if here.nonEmpty then here
                else parentsOf(td).flatMap(lookup(_, name)).filterNot(_.isPrivate).distinct
            lookupCache((td, name)) = result
            result

  private val overrideCache = mutable.HashMap.empty[(TypeDecl, String), List[Method]]

  /** The methods of this name that the subclasses (and implementations) declare. No more are looked
    * for when there are more than [[PhpCallLinker.MaxTargets]] of them, where the copies of one
    * class count once.
    */
  private def overrides(td: TypeDecl, name: String): List[Method] =
      overrideCache.get((td, name)) match
        case Some(result) => result
        case None =>
            overrideCache((td, name)) = Nil
            val result = mutable.LinkedHashSet.empty[Method]
            val names  = mutable.HashSet.empty[String]
            val subs   = children.getOrElse(lower(td.fullName), Nil).iterator
            def add(methods: List[Method]): Unit =
              result ++= methods
              names ++= methods.map(_.fullName)
            while subs.hasNext && names.size <= MaxTargets && result.size <= MaxCallbacks do
              val sub = subs.next()
              if !isTrait(sub) then
                if isRunOnAnObject(sub, name) then add(inClass(sub, name).map(_.method))
                add(overrides(sub, name))
            val list = result.toList
            overrideCache((td, name)) = list
            list

  private val subclassCache = mutable.HashMap.empty[TypeDecl, List[TypeDecl]]

  /** The classes below this one that objects can be made of. */
  private def concreteSubclasses(td: TypeDecl): List[TypeDecl] =
      subclassCache.getOrElseUpdate(
        td, {
            val seen  = mutable.LinkedHashSet(td)
            val queue = mutable.Queue(td)
            while queue.nonEmpty do
              children.getOrElse(lower(queue.dequeue().fullName), Nil).foreach(sub =>
                  if !isTrait(sub) && seen.add(sub) then queue += sub
              )
            seen.iterator.drop(1).filterNot(sub => isInterface(sub) || isAbstractClass(sub)).toList
        }
      )

  private def isAbstractClass(td: TypeDecl): Boolean =
      abstractClasses.getOrElseUpdate(
        td.id(),
        td.modifier.modifierType.exists(_ == ModifierTypes.ABSTRACT)
      )

  private val abstractClasses = mutable.LongMap.empty[Boolean]
  private val runCache        = mutable.HashMap.empty[(TypeDecl, String), Boolean]

  /** Whether a call to `name` on some object runs the method as this class has it. There is no
    * object of an abstract class itself, so one of its subclasses has to inherit the method. When
    * the project has none, a class outside of it is assumed to.
    */
  private def isRunOnAnObject(td: TypeDecl, name: String): Boolean =
      !isAbstractClass(td) || runCache.getOrElseUpdate(
        (td, name), {
            val subclasses = concreteSubclasses(td)
            lazy val own   = lookup(td, name).map(_.method)
            subclasses.isEmpty || subclasses.exists(
              lookup(_, name).exists(f => own.contains(f.method))
            )
        }
      )

  private val userCache = mutable.HashMap.empty[TypeDecl, List[TypeDecl]]

  /** The classes whose methods a trait's code runs in; the trait itself when no class uses it. */
  private def contexts(td: TypeDecl): List[TypeDecl] =
      if !isTrait(td) then List(td)
      else
        userCache.getOrElseUpdate(
          td, {
              val seen  = mutable.Set(td)
              val queue = mutable.Queue(td)
              val users = mutable.ListBuffer.empty[TypeDecl]
              while queue.nonEmpty && users.size <= MaxTargets do
                children.getOrElse(lower(queue.dequeue().fullName), Nil).foreach { c =>
                    if seen.add(c) then
                      if isTrait(c) then queue.enqueue(c) else users += c
                }
              if users.isEmpty then List(td) else users.toList
          }
        )

  /** What a call resolves to: the methods PHP finds statically, and the overrides it may run. */
  private case class Resolution(static: List[Method], virtual: List[Method]):
    def ++(other: Resolution): Resolution =
        Resolution(static ++ other.static, virtual ++ other.virtual)

    def isEmpty: Boolean = static.isEmpty && virtual.isEmpty

  private val Unresolved = Resolution(Nil, Nil)

  /** `__callStatic` answers for a static call to a method the class does not have, and `__call` for
    * any other, `self::missing()` inside an object included.
    */
  private def resolveIn(
    td: TypeDecl,
    name: String,
    virtual: Boolean,
    magic: String = MagicCall
  ): Resolution =
    val declaredOnes = resolveDeclared(td, name, virtual)
    if declaredOnes.isEmpty && !name.startsWith("__") then
      val answering = resolveDeclared(td, magic, virtual)
      if answering.isEmpty && magic != MagicCall then resolveDeclared(td, MagicCall, virtual)
      else answering
    else declaredOnes

  private def resolveDeclared(td: TypeDecl, name: String, virtual: Boolean): Resolution =
    val static          = lookup(td, name)
    val mayBeOverridden = virtual && !static.exists(_.isPrivate)
    val dynamic =
        if mayBeOverridden || static.exists(f => isAbstract(f.method)) then overrides(td, name)
        else Nil
    val isReplaced = mayBeOverridden && static.nonEmpty && !isRunOnAnObject(td, name)
    // the overrides then stand for the method, which the project does declare
    if isReplaced && dynamic.nonEmpty && dynamic.sizeIs <= MaxTargets then Resolution(dynamic, Nil)
    else Resolution(static.map(_.method), dynamic)

  private val abstractMethods = mutable.LongMap.empty[Boolean]

  private def isAbstract(m: Method): Boolean =
      abstractMethods.getOrElseUpdate(
        m.id(),
        m.modifier.modifierType.toSetImmutable.contains(ModifierTypes.ABSTRACT) ||
            m.typeDecl.exists(isInterface)
      )

  /** The class the call is written in. */
  private def lexicalClass(call: Call): Option[TypeDecl] =
      Option(call.method).flatMap(m => writingClasses.getOrElseUpdate(m.id(), m.typeDecl))

  private val writingClasses = mutable.LongMap.empty[Option[TypeDecl]]

  private def resolve(call: Call, name: String, depth: Int): Resolution =
    val first = call.argumentOption(0)
    val isThis = first.exists {
        case i: Identifier => i.name == "this"
        case _             => false
    }
    // `parent::m()` has the object it runs on, and the name of the class says which method
    val receiver =
        if isThis && call.dispatchType == DispatchTypes.STATIC_DISPATCH &&
          !call.name.startsWith("$")
        then None
        else first
    if call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH && isThis then
      lexicalClass(call).toList.flatMap { cls =>
        // a private method of the writing class is not overridden
        val mine = lookup(cls, name).filter(_.isPrivate)
        if mine.nonEmpty && !isTrait(cls) then List(Resolution(mine.map(_.method), Nil))
        else contexts(cls).map(resolveIn(_, name, virtual = true))
      }.foldLeft(Unresolved)(_ ++ _)
    else
      call.methodFullName match
        // `$f(...)`, `C::$m(...)`: the function or the name of the method is a value
        case _ if call.dispatchType == DispatchTypes.STATIC_DISPATCH && receiver.isDefined =>
            resolveValue(call, receiver, name, depth + 1)
        case InstanceName(cls) if call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH =>
            resolveNamed(call, cls, name, virtual = hasDeclaredClass(receiver))
        case StaticName(cls) if call.dispatchType == DispatchTypes.STATIC_DISPATCH =>
            val written = call.code.takeWhile(_ != ':').toLowerCase(Locale.ROOT)
            val keyword = if Keywords.contains(written) then written else cls
            resolveNamed(call, keyword, name, virtual = false, MagicCallStatic)
        case _ if call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH =>
            receiver.fold(Unresolved)(resolveOn(call, _, name, depth + 1))
        case _ if call.dispatchType == DispatchTypes.STATIC_DISPATCH =>
            resolveValue(call, receiver, name, depth + 1)
        case _ => Unresolved
    end if
  end resolve

  /** `$receiver->name()` and `$receiver->$name()`, by the values the receiver may have. */
  private def resolveOn(call: Call, receiver: Expression, name: String, depth: Int): Resolution =
      receiver match
        case access: Call if isDynamicMember(call, access) =>
            val held  = access.argumentOption(2).toList.flatMap(values.of(_, depth))
            val names = held.collect { case PhpValue.Text(m) => lower(m) }
            // `($o->f)()` and `$o->$f()` with a function in `$f`
            val found = access.argumentOption(1).toList.flatMap(target =>
                names.distinct.map(resolveObject(call, target, _, depth))
            ).foldLeft(Unresolved)(_ ++ _)
            // the method may also be another one, whose name is not known
            if held.size == names.size then found
            else Resolution(Nil, found.static ++ found.virtual)
        case _ => resolveObject(call, receiver, name, depth)

  private def isDynamicMember(call: Call, access: Call): Boolean =
      access.name == Operators.fieldAccess && access.argumentOption(2).exists {
          case _: FieldIdentifier => false
          case member             => member.code == call.name
      }

  private def resolveObject(
    call: Call,
    receiver: Expression,
    name: String,
    depth: Int
  ): Resolution =
    val found   = values.of(receiver, depth)
    val objects = found.collect { case i: PhpValue.Instance => i }
    if objects.nonEmpty then
      val on = objects.map { o =>
          if isStepOfForeach(call) then resolveDeclared(o.cls, name, virtual = !o.exact)
          else resolveIn(o.cls, name, virtual = !o.exact)
      }.foldLeft(Unresolved)(_ ++ _)
      // the library class among them keeps the stub of the written name
      if found.contains(PhpValue.External) then Resolution(Nil, on.static ++ on.virtual) else on
    else if name == Send && found.exists(_.isInstanceOf[PhpValue.Generator]) then
      Resolution(Nil, found.toList.collect { case PhpValue.Generator(m) => m })
    else if isInvocation(name) && functions(found).nonEmpty then Resolution(functions(found), Nil)
    else if found.contains(PhpValue.Open) && !found.contains(PhpValue.External) then
      Resolution(Nil, onlyMethodNamed(name, call))
    else Unresolved
  end resolveObject

  /** Whether the call stands for a step of a `foreach`. PHP goes over the properties of an object
    * that is no iterator, and does not run its `__call`.
    */
  private def isStepOfForeach(call: Call): Boolean = call.methodFullName.startsWith("Iterator.")

  private def isInvocation(name: String): Boolean = name == Invoke || name == "call"

  private lazy val methodsByName: Map[String, List[Method]] =
      classes.flatMap(_._methodViaAstOut.l).filterNot(isDefaultConstructor)
          .groupBy(m => lower(m.name))

  /** The method of this name, when the project declares it once and the call's arguments fit; its
    * overrides and implementations count as the same method.
    */
  private def onlyMethodNamed(name: String, call: Call): List[Method] =
    val candidates = methodsByName.getOrElse(name, Nil)
    if name.startsWith("__") || candidates.isEmpty || candidates.sizeIs > MaxTargets then Nil
    else
      val declaring = candidates.flatMap(_.typeDecl).distinct
      val roots     = declaring.filterNot(td => ancestors(td).exists(declaring.contains))
      if roots.size == 1 && candidates.filter(_.typeDecl.exists(roots.contains)).forall(accepts(
          _,
          call
        ))
      then candidates
      else Nil

  private def accepts(method: Method, call: Call): Boolean =
    val params = method.parameter.l.filter(_.index > 0)
    val args   = call.argument.l.filter(_.argumentIndex > 0)
    args.exists(a => a.argumentName.isDefined || isUnpack(a)) ||
    (args.size <= params.size || params.exists(_.isVariadic)) &&
    args.size >= params.count(p => !p.isVariadic && !ArgumentBinding.isOptional(p))

  private def isUnpack(e: Expression): Boolean =
      e match
        case c: Call => ArgumentBinding.IterableUnpackCalls.contains(c.name)
        case _       => false

  private val ancestorCache = mutable.HashMap.empty[TypeDecl, Set[TypeDecl]]

  private def ancestors(td: TypeDecl): Set[TypeDecl] =
      ancestorCache.getOrElseUpdate(
        td, {
            val seen  = mutable.LinkedHashSet.empty[TypeDecl]
            val queue = mutable.Queue(td)
            while queue.nonEmpty do
              bases(queue.dequeue()).foreach(b => if seen.add(b) then queue += b)
            seen.toSet
        }
      )

  /** `$f(...)`, `[$o, "run"](...)`, `C::$m()` and `$class::run()`. */
  private def resolveValue(
    call: Call,
    receiver: Option[Expression],
    name: String,
    depth: Int
  ): Resolution =
    val written  = call.code.takeWhile(_ != '(')
    val at       = written.indexOf("::")
    val isMember = at > 0 && call.code.startsWith("::" + call.name, at)
    receiver match
      case Some(member) if isMember =>
          val names = values.of(member, depth).collect { case PhpValue.Text(m) => lower(m) }
          val on    = classesWritten(call, written.substring(0, at), depth)
          on.flatMap(td => names.toList.map(resolveIn(td, _, virtual = false, MagicCallStatic)))
              .foldLeft(Unresolved)(_ ++ _)
      case Some(function) =>
          // one that is not in the project, such as PHP's own `trim`, keeps the stub
          val found = callbacks(values.of(function, depth))
          if found.areAll then Resolution(found.functions, Nil)
          else Resolution(Nil, found.functions)
      case None if at > 1 && written.head == '$' && !call.name.startsWith("$") =>
          classesWritten(call, written.substring(0, at), depth)
              .map(resolveIn(_, name, virtual = false, MagicCallStatic))
              .foldLeft(Unresolved)(_ ++ _)
      case _ => Unresolved
  end resolveValue

  /** The classes the text before a `::` names: a class, a keyword or a variable. */
  private def classesWritten(call: Call, written: String, depth: Int): List[TypeDecl] =
      if written.startsWith("$") then
        Option(call.method).toList.flatMap(m => values.ofVariable(m, written.drop(1), depth))
            .collect {
                case PhpValue.Instance(td, _) => List(td)
                case PhpValue.Text(cls)       => classesByName.getOrElse(lower(cls), Nil)
            }.flatten.distinct
      else classesNamed(written, Option(call.method))

  /** The project's classes of this name, `self`, `static` and `parent` as the method means them. */
  private def classesNamed(name: String, method: Option[Method]): List[TypeDecl] =
    def enclosing = method.flatMap(enclosingClass).toList.flatMap(contexts)
    lower(name) match
      case "self" | "static" => enclosing
      case "parent"          => enclosing.flatMap(parentsOf).distinct
      case other             => classesByName.getOrElse(other, Nil)

  /** The class whose `$this` a method has: a closure has that of the method it is written in. */
  private def enclosingClass(method: Method): Option[TypeDecl] =
      enclosingClasses.getOrElseUpdate(
        method.id(),
        method.typeDecl.orElse(outerMethod(method).flatMap(enclosingClass))
      )

  private val enclosingClasses = mutable.HashMap.empty[Long, Option[TypeDecl]]

  private lazy val referencesTo: Map[String, MethodRef] =
      cpg.methodRef.map(r => r.methodFullName -> r).toMap

  private def outerMethod(method: Method): Option[Method] =
      referencesTo.get(method.fullName).flatMap(r => Option(r.method)).filter(_ != method)

  private lazy val functionsByName: Map[String, List[Method]] =
      cpg.method.isExternal(false).filterNot(m =>
          m.fullName.contains("::") || m.fullName.contains("->") || m.name.startsWith("<")
      ).l.groupBy(m => lower(m.fullName))

  /** The functions that the values are, or name, as PHP reads a `callable`. */
  private def functions(found: Iterable[PhpValue]): List[Method] =
      found.toList.flatMap {
          case PhpValue.Function(method) => List(method)
          case PhpValue.Instance(td, _)  => lookup(td, Invoke).map(_.method)
          case PhpValue.Text(name) =>
              val at = name.indexOf("::")
              if at > 0 then
                classesNamed(name.substring(0, at), None).flatMap(
                  lookup(_, lower(name.substring(at + 2)))
                ).map(_.method)
              else functionsByName.getOrElse(lower(name), Nil)
          case PhpValue.Elements(entries) => methodPair(entries)
          case _                          => Nil
      }.distinct

  /** `[$object, "method"]` and `["Class", "method"]`. */
  private def methodPair(entries: List[(Option[String], Expression)]): List[Method] =
    def at(key: String) = entries.collect { case (Some(k), v) if k == key => v }
    val names = at("1").flatMap(values.of(_, 1)).collect { case PhpValue.Text(m) => lower(m) }
    if names.isEmpty then Nil
    else
      at("0").flatMap { owner =>
          values.of(owner, 1).toList.flatMap {
              case PhpValue.Instance(td, exact) =>
                  names.map(resolveIn(td, _, virtual = !exact))
              case PhpValue.Text(cls) =>
                  classesNamed(cls, Option(owner.method)).flatMap(td =>
                      names.map(resolveIn(td, _, virtual = false, MagicCallStatic))
                  )
              case _ => Nil
          }
      }.flatMap(r => r.static ++ r.virtual).distinct

  /** The project's functions a call is linked to before this pass. */
  private val linkedCallees = mutable.LongMap.empty[List[Method]]

  private lazy val values = new PhpValues(
    cpg,
    new PhpValues.Classes:
      def named(name: String, method: Method): List[TypeDecl] =
          classesNamed(name, Option(method))
      def isClass(name: String): Boolean = classesNamed(name, None).nonEmpty
      def enclosing(method: Method): List[TypeDecl] =
          enclosingClass(method).toList.flatMap(contexts)
      def related(a: TypeDecl, b: TypeDecl): Boolean =
          a == b || ancestors(a).contains(b) || ancestors(b).contains(a)
      def outer(method: Method): Option[Method] = outerMethod(method)
      def callees(call: Call, depth: Int): List[Method] =
        val linked = linkedCallees.getOrElseUpdate(
          call.id(),
          call._callOut.collectAll[Method].filterNot(_.isExternal).toList
        )
        if linked.nonEmpty then linked
        else
          val r   = resolve(call, lower(call.name), depth)
          val all = (r.static ++ r.virtual).distinct
          if all.sizeIs <= MaxTargets then all
          else nearestCopies(all, call).take(MaxTargets)
      def subclasses(td: TypeDecl): List[TypeDecl] = concreteSubclasses(td)
      def writtenClass(call: Call): Option[String] =
          Option.when(call.dispatchType == DispatchTypes.STATIC_DISPATCH)(call.code.indexOf("::"))
              .filter(_ > 0).map(call.code.substring(0, _))
      def handlers(call: Call, depth: Int): (List[Method], Boolean) =
          if !areHooksKnown then (Nil, false)
          else
            val found = handlersOf(call, depth)
            (found.functions, found.areAll)
      def functions(found: Iterable[PhpValue]): List[Method] =
          PhpCallLinker.this.functions(found)
  )

  /** The functions something may be, and whether there can be no others. */
  private case class Callbacks(functions: List[Method], areAll: Boolean):
    def ++(other: Callbacks): Callbacks =
        Callbacks((functions ++ other.functions).distinct, areAll && other.areAll)

  private val NoCallbacks = Callbacks(Nil, areAll = true)

  private def callbacks(held: Set[PhpValue]): Callbacks =
      Callbacks(functions(held), held.nonEmpty && held.forall(isKnown))

  /** Whether [[functions]] finds every function that a value may be. */
  private def isKnown(value: PhpValue): Boolean =
      value match
        case PhpValue.Instance(td, false) if overrides(td, Invoke).nonEmpty => false
        case PhpValue.Elements(entries) =>
            def at(key: String) =
                entries.filter(_._1.contains(key)).flatMap(e => values.of(e._2, 1))
            val owners = at("0")
            val names  = at("1")
            entries.forall(_._1.isDefined) && owners.nonEmpty && names.nonEmpty &&
            names.forall(_.isInstanceOf[PhpValue.Text]) && owners.forall {
                case PhpValue.Instance(_, _) => true
                case PhpValue.Text(cls)      => classesNamed(cls, None).nonEmpty || Keywords(cls)
                case _                       => false
            } && functions(List(value)).nonEmpty
        case _ => functions(List(value)).nonEmpty

  /** The functions registered for each WordPress hook, by the name of the hook. */
  private lazy val hooks: Map[String, Callbacks] =
      cpg.call.filter(c =>
          PhpCallbacks.HookRegistrations.contains(c.name) && !isPassedOn(c)
      ).l.flatMap { call =>
          call.argumentOption(2).toList.map(f => callbacks(values.of(f, 0))).flatMap { registered =>
              call.argumentOption(1).toList.flatMap(values.of(_, 0)).collect {
                  case PhpValue.Text(hook) => hook -> registered
              }
          }
      }.groupMapReduce(_._1)(_._2)(_ ++ _)

  /** Whether a registration is made by a function for it that hands on its own hook and function,
    * as WordPress's `add_action` does to `add_filter`. The calls to that function are read
    * themselves. Taken together, their hooks and their functions would no longer say which belongs
    * to which. A function that takes them in another order, or builds one of them, is no such case.
    */
  private def isPassedOn(registration: Call): Boolean =
      PhpCallbacks.HookRegistrations.contains(registration.method.name) &&
          List(1, 2).forall(i => registration.argumentOption(i).exists(isParameter(_, i)))

  private def isParameter(argument: Expression, index: Int): Boolean =
      argument match
        case i: Identifier => i._refOut.exists {
                case p: MethodParameterIn => p.index == index
                case _                    => false
            }
        case _ => false

  private var areHooksKnown = false

  /** The handlers of the hook that a call runs. */
  private def handlersOf(call: Call, depth: Int): Callbacks =
      call.argumentOption(1).toList.flatMap(values.of(_, depth)).map {
          case PhpValue.Text(hook) => hooks.getOrElse(hook, NoCallbacks)
          case _                   => Callbacks(Nil, areAll = false)
      }.foldLeft(NoCallbacks)(_ ++ _)

  /** The functions a call to a function that calls back runs. */
  private def calledBack(call: Call): Callbacks =
      PhpCallbacks.of(call).fold(NoCallbacks) { dispatcher =>
        val found =
            if dispatcher.function == PhpCallbacks.NoFunction then
              handlersOf(call, 0)
            else
              PhpCallbacks.functionArgument(call, dispatcher).fold(NoCallbacks) { function =>
                val held = values.of(function, 0)
                if lower(call.name) != PhpCallbacks.PatternMap then callbacks(held)
                else
                  held.toList.flatMap {
                      case PhpValue.Elements(entries) =>
                          entries.map((_, f) => callbacks(values.of(f, 1)))
                      case _ => List(Callbacks(Nil, areAll = false))
                  }.foldLeft(NoCallbacks)(_ ++ _)
              }
        if found.functions.sizeIs <= MaxCallbacks then found
        else Callbacks(Nil, areAll = false)
      }

  private def resolveNamed(
    call: Call,
    cls: String,
    name: String,
    virtual: Boolean,
    magic: String = MagicCall
  ): Resolution =
    def enclosing = lexicalClass(call).toList.flatMap(contexts)
    val resolved = lower(cls) match
      case "self"   => enclosing.map(resolveIn(_, name, virtual = false, magic))
      case "static" => enclosing.map(resolveIn(_, name, virtual = true, magic))
      case "parent" =>
          enclosing.flatMap(parentsOf).map(resolveIn(_, name, virtual = false, magic))
      case other =>
          classesByName.getOrElse(other, Nil).map(td =>
              resolveIn(td, name, virtual || isInterface(td), magic)
          )
    resolved.foldLeft(Unresolved)(_ ++ _)

  /** A typed parameter or property may hold a subclass; `new C` and a local only ever assigned `new
    * C` hold exactly `C`.
    */
  private def hasDeclaredClass(receiver: Option[Expression]): Boolean =
      receiver.exists {
          case i: Identifier =>
              i._refOut.exists {
                  case _: MethodParameterIn => true
                  case l: Local             => l.closureBindingId.isDefined
                  case _                    => false
              }
          case _: Block => false
          case _        => true
      }

  private lazy val methodsByFullName: Map[String, Method] =
      cpg.method.filterNot(_.name.startsWith("<operator>")).map(m => m.fullName -> m).toMap

  /** The functions the project does not have that a call runs by a value, `$f($x)` or
    * `call_user_func($f, $x)`, when every value is known.
    */
  private def outsideFunctions(call: Call): List[String] =
    val isMember = call.code.takeWhile(_ != '(').endsWith("::" + call.name)
    val function =
        if call.dispatchType == DispatchTypes.STATIC_DISPATCH && !isMember then
          call.argumentOption(0).filterNot {
              case i: Identifier => i.name == "this"
              case _             => false
          }
        else None
    val passed = PhpCallbacks.of(call).filter(_ => call.methodFullName == call.name)
        .flatMap(PhpCallbacks.functionArgument(call, _))
    (function ++ passed).filterNot(_.isInstanceOf[Literal]).toList.flatMap { f =>
      val held = values.of(f, 1)
      val isAllKnown = held.forall {
          case PhpValue.External | PhpValue.Open | PhpValue.Unknown => false
          case _                                                    => true
      }
      if !isAllKnown then Nil
      else
        held.collect {
            case text @ PhpValue.Text(name) if functions(List(text)).isEmpty => lower(name)
        }
    }.distinct.sorted
  end outsideFunctions

  /** Of several methods with one full name, those whose files are nearest to the call. A program
    * has a class only once, but the chapters of a book or the versions of a site each bring their
    * own copy.
    */
  private def nearestCopies(methods: List[Method], call: Call): List[Method] =
    def folders(m: Method) = Option(m.filename).getOrElse("").split("[/\\\\]").toList.dropRight(1)
    val here               = Option(call.method).fold(Nil)(folders)
    def shared(m: Method)  = folders(m).zip(here).takeWhile(_ == _).size
    methods.groupBy(m => lower(m.fullName)).valuesIterator.flatMap { copies =>
      val nearest = copies.map(shared).max
      copies.filter(shared(_) == nearest)
    }.toList

  private def link(call: Call, dstGraph: DiffGraphBuilder): Unit =
    val alreadyLinked = call._callOut.collectAll[Method].toSet
    val callbacks     = calledBack(call)
    callbacks.functions.filterNot(m => isAbstract(m) || alreadyLinked.contains(m)).foreach(
      dstGraph.addEdge(call, _, EdgeTypes.CALL)
    )
    if callbacks.functions.nonEmpty && !callbacks.areAll then
      dstGraph.addEdge(
        call,
        NewTag().name(PhpCallbacks.UnknownCallbackTag).value(""),
        EdgeTypes.TAGGED_BY
      )
    outsideFunctions(call).foreach(name =>
        dstGraph.addEdge(
          call,
          NewTag().name(PhpCallbacks.RunsTag).value(name),
          EdgeTypes.TAGGED_BY
        )
    )
    val resolution = resolve(call, lower(call.name), depth = 0)
    val static     = resolution.static.distinct.filterNot(isAbstract)
    val all        = (static ++ resolution.virtual.filterNot(isAbstract)).distinct
    // `$f($x)` calls back as `call_user_func($f, $x)` does
    val most =
        if call.dispatchType == DispatchTypes.STATIC_DISPATCH && call.name.startsWith("$") then
          MaxCallbacks
        else MaxTargets
    val targets =
        if all.size <= most then all
        else
          val nearest = nearestCopies(all, call)
          if nearest.size <= most then nearest
          else if static.size <= most then static
          else Nil

    val linked = call._callOut.collectAll[Method].toSet
    targets.filterNot(linked.contains).foreach(dstGraph.addEdge(call, _, EdgeTypes.CALL))

    // the project declares the method the call names, so the stub for the written name is not
    // one of its targets
    if targets.nonEmpty && resolution.static.nonEmpty then
      call.outE(EdgeTypes.CALL).asScala.toList.foreach { edge =>
          edge.inNode match
            case m: Method if m.isExternal => dstGraph.removeEdge(edge)
            case _                         =>
      }
    // a call the project does not answer on its own keeps the stub of its written name
    else if call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH then
      methodsByFullName.get(call.methodFullName).filterNot(linked.contains)
          .foreach(dstGraph.addEdge(call, _, EdgeTypes.CALL))
  end link

end PhpCallLinker

object PhpCallLinker:
  /** The tag php2atom puts on a file's top-level method for each `as` and `insteadof` of a trait
    * use: class, trait, method, alias, visibility and the excluded traits, joined by
    * [[AdaptationSeparator]].
    */
  val TraitAdaptationTag: String  = "php-trait-adaptation"
  val AdaptationSeparator: String = ";"

  /** The most methods one call is linked to. */
  def MaxTargets: Int = Limits.PhpTargets

  /** The most functions one call is linked to that calls functions back; a WordPress hook, or the
    * table of an application's routes, has more of them than a method has overrides.
    */
  def MaxCallbacks: Int = Limits.PhpCallbacks

  private val Constructor     = "__construct"
  private val Send            = "send"
  private val Invoke          = "__invoke"
  private val MagicCall       = "__call"
  private val MagicCallStatic = "__callstatic"
  private val Private         = ModifierTypes.PRIVATE
  private val Keywords        = Set("self", "static", "parent")

  private case class Adaptation(
    traitName: String,
    method: String,
    alias: String,
    visibility: String,
    insteadOf: List[String]
  )

  /** `C->m`, the frontend's name for a call on a receiver whose class is known. */
  private object InstanceName:
    def unapply(fullName: String): Option[String] =
      val at = fullName.lastIndexOf("->")
      Option.when(at > 0 && !fullName.substring(0, at).exists(c => c == '$' || c == '<'))(
        fullName.substring(0, at)
      )

  private object StaticName:
    def unapply(fullName: String): Option[String] =
      val at = fullName.lastIndexOf("::")
      Option.when(at > 0 && !fullName.substring(0, at).exists(c => c == '$' || c == '<'))(
        fullName.substring(0, at)
      )
end PhpCallLinker
