package io.appthreat.x2cpg.passes.callgraph

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{DispatchTypes, EdgeTypes, Languages, ModifierTypes}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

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
  * A receiver whose class is unknown is not linked by name. No call is renamed: only `CALL` edges
  * change. When the project declares the method, the edge to the external stub of the written name
  * is removed; when it does not (the class extends a library class) the stub stays.
  *
  * The maps are built once. Lookups and override sets are memoised per class and method name, and a
  * call that would reach more than [[PhpCallLinker.MaxTargets]] methods is linked to the statically
  * resolved ones only.
  */
class PhpCallLinker(cpg: Cpg) extends CpgPass(cpg):

  import PhpCallLinker.*

  override def run(dstGraph: DiffGraphBuilder): Unit =
      if cpg.metaData.language.headOption.contains(Languages.PHP) then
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

  /** The methods of this name that the subclasses (and implementations) declare, at most one more
    * than [[PhpCallLinker.MaxTargets]] of them.
    */
  private def overrides(td: TypeDecl, name: String): List[Method] =
      overrideCache.get((td, name)) match
        case Some(result) => result
        case None =>
            overrideCache((td, name)) = Nil
            val result = mutable.LinkedHashSet.empty[Method]
            val subs   = children.getOrElse(lower(td.fullName), Nil).iterator
            while subs.hasNext && result.size <= MaxTargets do
              val sub = subs.next()
              if !isTrait(sub) then
                result ++= inClass(sub, name).map(_.method)
                result ++= overrides(sub, name)
            val list = result.take(MaxTargets + 1).toList
            overrideCache((td, name)) = list
            list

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

  private val Unresolved = Resolution(Nil, Nil)

  private def resolveIn(td: TypeDecl, name: String, virtual: Boolean): Resolution =
    val static = lookup(td, name)
    val mayBeOverridden =
        virtual && !static.exists(_.isPrivate) && name != Constructor
    val dynamic =
        if mayBeOverridden || static.exists(f => isAbstract(f.method)) then overrides(td, name)
        else Nil
    Resolution(static.map(_.method), dynamic)

  private def isAbstract(m: Method): Boolean =
      m.modifier.modifierType.toSetImmutable.contains(ModifierTypes.ABSTRACT) ||
          m.typeDecl.exists(isInterface)

  /** The class the call is written in. */
  private def lexicalClass(call: Call): Option[TypeDecl] =
      Option(call.method).flatMap(_.typeDecl)

  private def resolve(call: Call, name: String, depth: Int): Resolution =
    val receiver = call.argumentOption(0)
    val isThis = receiver.exists {
        case i: Identifier => i.name == "this"
        case _             => false
    }
    if call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH && isThis then
      lexicalClass(call).toList.flatMap { cls =>
        // a private method of the writing class is not overridden
        val mine = lookup(cls, name).filter(_.isPrivate)
        if mine.nonEmpty && !isTrait(cls) then List(Resolution(mine.map(_.method), Nil))
        else contexts(cls).map(resolveIn(_, name, virtual = true))
      }.foldLeft(Unresolved)(_ ++ _)
    else
      call.methodFullName match
        case InstanceName(cls) if call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH =>
            resolveNamed(call, cls, name, virtual = hasDeclaredClass(receiver))
        case StaticName(cls) if call.dispatchType == DispatchTypes.STATIC_DISPATCH =>
            val written = call.code.takeWhile(_ != ':').toLowerCase(Locale.ROOT)
            val keyword = if Keywords.contains(written) then written else cls
            resolveNamed(call, keyword, name, virtual = false)
        case _ if call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH =>
            receiver match
              case Some(inner: Call) if depth < MaxChain =>
                  returnedClasses(inner, depth + 1).map(resolveIn(_, name, virtual = true))
                      .foldLeft(Unresolved)(_ ++ _)
              case _ => Unresolved
        case _ => Unresolved
    end if
  end resolve

  private def resolveNamed(call: Call, cls: String, name: String, virtual: Boolean): Resolution =
    def enclosing = lexicalClass(call).toList.flatMap(contexts)
    val resolved = lower(cls) match
      case "self"   => enclosing.map(resolveIn(_, name, virtual = false))
      case "static" => enclosing.map(resolveIn(_, name, virtual = true))
      case "parent" =>
          enclosing.flatMap(parentsOf).map(resolveIn(_, name, virtual = false))
      case other =>
          classesByName.getOrElse(other, Nil).map(td =>
              resolveIn(td, name, virtual || isInterface(td))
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

  /** The classes a call's result has, from the declared return type or `return $this`. */
  private def returnedClasses(call: Call, depth: Int): List[TypeDecl] =
    val resolution = resolve(call, lower(call.name), depth)
    (resolution.static ++ resolution.virtual).distinct.take(MaxTargets).flatMap { m =>
      def own = m.typeDecl.toList.flatMap(contexts)
      lower(m.methodReturn.typeFullName) match
        case "self" | "static" => own
        case "any"             => if returnsThis(m) then own else Nil
        case named             => classesByName.getOrElse(named, Nil)
    }.distinct

  private val fluentCache = mutable.HashMap.empty[Method, Boolean]

  /** Whether every `return` of the method is `return $this`. */
  private def returnsThis(m: Method): Boolean =
      fluentCache.getOrElseUpdate(
        m, {
            val returns = m.ast.isReturn.l
            returns.nonEmpty && returns.forall(_.astChildren.l match
              case List(i: Identifier) => i.name == "this"
              case _                   => false
            )
        }
      )

  private lazy val methodsByFullName: Map[String, Method] =
      cpg.method.filterNot(_.name.startsWith("<operator>")).map(m => m.fullName -> m).toMap

  private def link(call: Call, dstGraph: DiffGraphBuilder): Unit =
    val resolution = resolve(call, lower(call.name), depth = 0)
    val static     = resolution.static.distinct.filterNot(isAbstract)
    val all        = (static ++ resolution.virtual.filterNot(isAbstract)).distinct
    val targets =
        if all.size <= MaxTargets then all
        else if static.size <= MaxTargets then static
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
  val MaxTargets: Int = 32

  private val MaxChain    = 8
  private val Constructor = "__construct"
  private val Private     = ModifierTypes.PRIVATE
  private val Keywords    = Set("self", "static", "parent")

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
