package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** The names that are not plain storage, read once per graph. A getter builds what is read from
  * other fields, and a setter writes what it is given to other fields, so the field filter does not
  * apply to such a name. It applies to nothing where a class answers or writes the fields it does
  * not name.
  */
private[queryengine] object FieldAccessors:

  /** The names that stand for every field of an object, as `__dict__` does in Python. */
  private val WholeViews = Set("__dict__")

  /** Methods through which a class reads or writes fields under other names. */
  private val AnyFieldMethods =
      Set("__get", "__getattr__", "__getattribute__", "__setattr__", "__get__", "__set__")

  private val DefineCalls =
      Set("defineProperty", "defineProperties", "__defineSetter__", "__defineGetter__")

  private val PhpMagic = Set("__get", "__set")

  private final case class Accessors(
    names: Set[String],
    anyField: Boolean,
    phpClassesWithMagic: Option[Set[String]],
    phpClasses: Set[String],
    phpNewPlainObjects: Set[(Long, String)]
  )

  private val byGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Accessors]()
  )

  def isWholeView(field: String): Boolean = WholeViews.contains(field)

  /** Whether reading or writing `field` may run a method that works on other fields. */
  def isAccessor(access: Call, field: String): Boolean =
    val accessors = byGraph.computeIfAbsent(access.graph, read)
    accessors.anyField && !isPlainPhpObject(access, accessors) || isWholeView(field) ||
    accessors.names.contains(field)

  /** Whether the object is of a PHP class that neither has `__get` or `__set` itself nor shares an
    * object with a class that does, as its parents and children do.
    */
  private def isPlainPhpObject(access: Call, accessors: Accessors): Boolean =
      accessors.phpClassesWithMagic.exists { magic =>
          access.argumentOption(1).exists {
              case i: Identifier if i.name == "this" =>
                  access.method.typeDecl.exists(td => !magic.contains(td.fullName))
              case i: Identifier =>
                  val classes = i.typeFullName +: i.dynamicTypeHintFullName
                  if classes.exists(accessors.phpClasses.contains) then
                    !classes.exists(magic.contains)
                  else accessors.phpNewPlainObjects.contains(i.method.id() -> i.name)
              case _ => false
          }
      }

  /** The variables that only ever hold a `new C` of a class of the project without `__get` and
    * `__set`. A parameter or a `global $o` may hold something else.
    */
  private def newPlainObjects(
    cpg: Cpg,
    classes: Set[String],
    magic: Set[String]
  ): Set[(Long, String)] =
    def isNewPlain(value: Expression): Boolean =
        value match
          case made: Block =>
              val types = made.astChildren.isCall.nameExact(Operators.assignment).argument(2)
                  .isCall.nameExact(Operators.alloc).typeFullName.l
              types.nonEmpty && types.forall(t => classes.contains(t) && !magic.contains(t))
          case _ => false
    val held = cpg.call.filter(c => c.name.startsWith(Operators.assignment)).flatMap { c =>
        c.argumentOption(1).collect { case i: Identifier =>
            (i.method.id(), i.name) -> c.argumentOption(2).exists(isNewPlain)
        }
    }.l.groupMap(_._1)(_._2)
    val globals  = cpg.call.nameExact("global").argument.isIdentifier.l
    val topLevel = cpg.method.nameExact("<global>").id.l
    val shared = globals.map(i => i.method.id() -> i.name).toSet ++
        globals.map(_.name).distinct.flatMap(name => topLevel.map(_ -> name))
    val parameters = cpg.parameter.filter(_.method != null)
        .map(p => p.method.id() -> p.name).toSet
    held.collect { case (variable, isPlain) if isPlain.forall(identity) => variable }.toSet --
        shared -- parameters
  end newPlainObjects

  /** The PHP classes with `__get` or `__set`, their parents, their children, and the children of
    * those.
    */
  private def phpClassesWithMagic(cpg: Cpg): Set[String] =
    val classes             = cpg.typeDecl.isExternal(false).l
    def names(td: TypeDecl) = td.inheritsFromTypeFullName.map(_.stripPrefix("\\"))
    val parents             = classes.map(td => td.fullName -> names(td)).toMap
    val children = classes.flatMap(td => names(td).map(_ -> td.fullName)).groupMap(_._1)(_._2)
    def closure(from: Set[String], next: String => Iterable[String]): Set[String] =
      val seen  = scala.collection.mutable.LinkedHashSet.from(from)
      val queue = scala.collection.mutable.Queue.from(from)
      while queue.nonEmpty do next(queue.dequeue()).foreach(n => if seen.add(n) then queue += n)
      seen.toSet
    val magic = cpg.method.isExternal(false).filter(m => PhpMagic.contains(m.name.toLowerCase))
        .typeDecl.fullName.toSet
    closure(closure(magic, parents.getOrElse(_, Nil)), children.getOrElse(_, Nil))

  private def read(graph: overflowdb.Graph): Accessors =
    val cpg = Cpg(using graph)
    // A JavaScript accessor is told apart by the `get` or `set` before its name where it is
    // declared. The graph has no node or modifier for it.
    val declared = cpg.method.filter { method =>
        (method.code.contains("get ") || method.code.contains("set ")) &&
        s"(\\b[gs]et\\s+)?(?<![\\w$$])\\Q${method.name}\\E\\s*\\(".r
            .findFirstMatchIn(method.code)
            .exists(_.group(1) != null)
    }.name.toSet

    // `Object.defineProperty(o, 'name', descriptor)` names one property. Any other form of these
    // calls can define a property of any name.
    val defining = cpg.call.filter(c => DefineCalls.contains(c.name)).l
    val named = defining.flatMap { call =>
      val position = if call.name.startsWith("__define") then 1 else 2
      call.argumentOption(position).collect { case literal: Literal => literal.code }
          .filter(code => code.length > 2 && "\"'`".contains(code.head))
          .map(code => code.substring(1, code.length - 1))
    }
    val unnamed = named.size < defining.size

    val handedOn =
        if cpg.metaData.language.headOption.contains(Languages.PYTHONSRC) then pythonNames(cpg)
        else cpg.call.name(".*property").argument.isMethodRef.referencedMethod.name.toSet

    val isPhp = cpg.metaData.language.headOption.contains(Languages.PHP)
    val anyField = unnamed || cpg.method.isExternal(false).name.exists(n =>
        AnyFieldMethods.contains(n) || isPhp && PhpMagic.contains(n.toLowerCase)
    )
    val magic      = Option.when(isPhp)(phpClassesWithMagic(cpg))
    val phpClasses = if isPhp then cpg.typeDecl.isExternal(false).fullName.toSet else Set.empty
    Accessors(
      declared ++ named ++ handedOn,
      anyField,
      magic,
      phpClasses,
      magic.filter(_ => anyField).fold(Set.empty)(newPlainObjects(cpg, phpClasses, _))
    )
  end read

  /** In Python a method that is handed to a call is decorated by it, whatever the decorator is
    * called, and a class attribute can be made a property by a call, as in `cmd = property(_get)`.
    */
  private def pythonNames(cpg: Cpg): Set[String] =
    // a definition assigns the method to its name, which decorates nothing
    val decorated = cpg.call.filterNot(_.name.startsWith("<operator>")).argument.isMethodRef
        .referencedMethod.name.toSet
    val methods = cpg.method.isExternal(false).name.toSet
    val assigned = cpg.call.nameExact(Operators.assignment).l.flatMap { assignment =>
        assignment.argumentOption(2).collect {
            case value: Call
                if value.name.endsWith("property") || value.argument.exists {
                    case id: Identifier => id.method.name == "<body>" && methods.contains(id.name)
                    case _              => false
                } => assignment.argumentOption(1)
        }.flatten.map {
            case id: Identifier => id.name
            case target         => target.code.split('.').last
        }
    }
    decorated ++ assigned
end FieldAccessors
