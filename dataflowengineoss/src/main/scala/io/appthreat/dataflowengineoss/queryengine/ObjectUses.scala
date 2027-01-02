package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding

import scala.annotation.tailrec
import scala.collection.concurrent.TrieMap
import scala.collection.mutable

/** Which fields of an object may be written where the walk does not see it.
  *
  * The walk can only skip the writes to other fields while every write to the asked field is one it
  * meets: an assignment to `o.p` in the method that declares `o`, or in a method that `o` is passed
  * to and that is in the graph. The answer is read from the uses of the name. A field is open when
  * it is written in a closure, through a second name or with brackets (which write an element of
  * the field's own array in PHP), or when a method is called on the field's value. The whole object
  * is open when it is handed to a call that is not in the graph, stored somewhere else, or written
  * with a computed key.
  *
  * One object can be held by two fields, as after `o.b = o.a`. Where a field was given a value that
  * existed before and something is written through such a field, all of those fields are open.
  *
  * The engine does not follow a value into a function that captured it. So where a function is held
  * by an object, as `queryFn` is by `{ queryFn: () => f(id) }`, anything it captured may come out
  * of any field. The object that holds it is open, and so are the objects that the function builds
  * from what it captured and those whose fields it captured.
  *
  * The answer depends on the graph alone and is kept per method and name.
  */
private[queryengine] object ObjectUses:

  /** The open fields of one object. `all` stands for every field, known or not. */
  final case class Open(all: Boolean = false, fields: Set[String] = Set.empty):
    def apply(field: String): Boolean = all || fields.contains(field)
    def isEmpty: Boolean              = !all && fields.isEmpty
    def ++(other: Open): Open         = Open(all || other.all, fields ++ other.fields)

  private val Closed     = Open()
  private val Everything = Open(all = true)

  /** How far an object is followed into the methods it is passed to. The engine follows a write two
    * calls down and no further.
    */
  private val MaxCalls = 2

  /** How many calls deep the uses are read before the object counts as open. It only bounds the
    * stack: a method is read once for each of the depths up to `MaxCalls`.
    */
  private val MaxDepth = 64

  private val MemberAccess =
      Set(Operators.fieldAccess, Operators.indirectFieldAccess, Operators.indexAccess)

  private val SameValue = Set(Operators.cast, Operators.notNullAssert, "<operator>.await")

  /** Operators that read a value and keep no reference to it. */
  private val ReadOnly = Set(
    Operators.logicalNot,
    Operators.equals,
    Operators.notEquals,
    Operators.lessThan,
    Operators.greaterThan,
    Operators.lessEqualsThan,
    Operators.greaterEqualsThan,
    Operators.instanceOf,
    Operators.addition,
    Operators.formatString,
    Operators.delete,
    "<operator>.formattedValue",
    "<operator>.typeOf",
    "<operator>.in",
    "<operator>.notIn",
    "<operator>.is",
    "<operator>.isNot"
  )

  private val PhpUnresolved = "<unresolvedNamespace>"

  /** Functions of PHP that look at an object without calling its methods. `foreach` makes a call of
    * `is_null` for each element.
    */
  val PhpReadOnly: Set[String] = Set(
    "is_null",
    "is_object",
    "is_array",
    "is_string",
    "is_int",
    "is_bool",
    "is_numeric",
    "is_callable",
    "is_iterable",
    "is_a",
    "clone",
    "is_subclass_of",
    "isset",
    "gettype",
    "get_class",
    "get_debug_type",
    "get_object_vars",
    "method_exists",
    "property_exists",
    "spl_object_id",
    "spl_object_hash"
  )

  private val TakesReference = "=\\s*&\\s*\\$".r

  private val Temporary    = "_tmp_\\d+".r
  private val PhpTemporary = "tmp\\d+".r

  /** The method name of the call that the JavaScript frontend makes of a rest element. */
  val RestElement = "<operator>.rest"

  private final class Cache:
    val names   = TrieMap.empty[Long, Map[String, Array[Long]]]
    val objects = TrieMap.empty[(Long, String), Open]
    val held    = TrieMap.empty[Long, Boolean]

  private val caches =
      java.util.Collections.synchronizedMap(
        new java.util.WeakHashMap[overflowdb.Graph, Cache]()
      )

  /** The open fields of the object that `node` names, `o` or `o.a`. Nothing is known of a node
    * without a name.
    */
  def of(node: AstNode): Open =
      node match
        case identifier: Identifier =>
            enclosingMethod(identifier).fold(Closed)(
              open(identifier.graph, _, identifier.name)
            )
        case parameter: MethodParameterIn =>
            open(parameter.graph, parameter.method, parameter.name)
        case parameter: MethodParameterOut =>
            open(parameter.graph, parameter.method, parameter.name)
        case access: Call if isNamed(access) =>
            // whatever opens a field opens all that is under it
            val outer = access.argument.headOption.fold(Closed)(of)
            if memberName(access).exists(outer(_)) then Everything
            else enclosingMethod(access).fold(Closed)(open(access.graph, _, access.code))
        // the value of a literal is the temporary at the end of its block
        case block: Block => block.astChildren.lastOption.fold(Closed)(of)
        case _            => Closed

  /** Whether `field` is open on the object that `node` holds under `members`, on `node` itself
    * where there are none.
    */
  def isOpen(node: AstNode, members: List[String], field: String): Boolean =
      members match
        case Nil => of(node)(field)
        case first :: _ =>
            val within = node match
              case identifier: Identifier =>
                  enclosingMethod(identifier).map(method => (method, identifier.name))
              case parameter: MethodParameterIn => Some((parameter.method, parameter.name))
              case access: Call if isNamed(access) =>
                  enclosingMethod(access).map(method => (method, access.code))
              case _ => None
            of(node)(first) || within.exists { (method, name) =>
                open(node.graph, method, written(node, name, members))(field)
            }

  /** The members of an object as the code writes them, `o.a.b` or PHP's `$o->a->b`. */
  private def written(node: AstNode, name: String, members: List[String]): String =
      if !ArgumentBinding.isPhp(node) then (name :: members).mkString(".")
      else ((if name.startsWith("$") then name else "$" + name) :: members).mkString("->")

  /** Whether `value` is the object in a member access. Bytecode numbers that argument -1. */
  private def isBase(value: Expression): Boolean =
      value.argumentIndex == 1 || value.argumentIndex == -1

  private def isNamed(access: Call): Boolean =
      access.name == Operators.fieldAccess || access.name == Operators.indirectFieldAccess

  private def cacheOf(graph: overflowdb.Graph): Cache =
      caches.computeIfAbsent(graph, _ => new Cache)

  private def open(graph: overflowdb.Graph, method: Method, name: String): Open =
    val cache = cacheOf(graph)
    val key   = (method.id(), name)
    cache.objects.get(key) match
      case Some(known) => known
      case None =>
          val use = usesOf(Scope(graph, declaring(method, name), name, 0, mutable.Map.empty))
          val aliased =
              if use.shared.exists(use.through.contains) then Open(fields = use.shared)
              else Closed
          val found = aliased ++ (if use.renamed then use.open ++ use.written else use.open)
          cache.objects.put(key, found)
          found

  private def enclosingMethod(node: AstNode): Option[Method] =
      Iterator.iterate(node._astIn.nextOption())(_.flatMap(_._astIn.nextOption()))
          .takeWhile(_.isDefined)
          .collectFirst { case Some(method: Method) => method }

  /** The method that declares `name`, which is an outer one for a captured variable. The
    * declaration of `o.a` is that of `o`.
    */
  private def declaring(method: Method, name: String): Method =
    // `$this->p` is a property of what PHP's graph calls `this`; in JavaScript `$` is a letter
    val variable = if ArgumentBinding.isPhp(method) then name.stripPrefix("$") else name
    val root     = variable.takeWhile(c => c != '.' && c != '-' && c != '?' && c != '!')
    @scala.annotation.tailrec
    def from(inner: Method): Method =
        if !inner.local.nameExact(root).exists(_.closureBindingId.isDefined) then inner
        else
          enclosingMethod(inner) match
            case Some(outer) => from(outer)
            case None        => inner
    from(method)

  /** The expressions in `method` and its closures that are written as `name`. */
  private def namedIn(
    graph: overflowdb.Graph,
    method: Method,
    name: String
  ): Iterator[Expression] =
      cacheOf(graph).names
          .getOrElseUpdate(
            method.id(),
            method.ast.toList
                .collect {
                    case id: Identifier                  => id.name     -> id.id()
                    case access: Call if isNamed(access) => access.code -> access.id()
                }
                .groupMap(_._1)(_._2)
                .view
                .mapValues(_.toArray)
                .toMap
          )
          .getOrElse(name, Array.empty[Long])
          .iterator
          .map(graph.node(_).asInstanceOf[Expression])

  /** One name of an object in one method. `calls` is the number of calls the object was passed
    * through to get here, and `seen` the names that were read already, by the depth they were read
    * at, see [[isUnread]]. `fields` is the number of fields passed to a method to get here, and
    * `path` says for each name on the way how many were passed before it.
    */
  private final case class Scope(
    graph: overflowdb.Graph,
    home: Method,
    name: String,
    calls: Int,
    seen: mutable.Map[(Long, String, Int), Int],
    fields: Int = 0,
    path: Map[(Long, String, Int), Int] = Map.empty
  )

  /** Whether the name is still to be read here. One read before has added what it says, but for one
    * thing: whether it leads back to a method on the way, which is then passed a field of what it
    * was given. That was asked for as many fields as had been passed at that time. Where `g(o)` was
    * read before `g(o.next)`, `g` is therefore read again.
    */
  private def isUnread(scope: Scope, name: (Long, String, Int)): Boolean =
    val isUnread = scope.seen.get(name).forall(_ < scope.fields)
    if isUnread then scope.seen(name) = scope.fields
    isUnread

  /** What one use says: the fields it opens, the fields it writes where the walk sees it, and
    * whether it gives the object a second name. `shared` are the fields that hold a value that may
    * be held elsewhere too, `through` those whose value is changed.
    */
  private final case class Use(
    open: Open = Closed,
    written: Open = Closed,
    renamed: Boolean = false,
    shared: Set[String] = Set.empty,
    through: Set[String] = Set.empty
  ):
    def ++(other: Use): Use =
        Use(
          open ++ other.open,
          written ++ other.written,
          renamed || other.renamed,
          shared ++ other.shared,
          through ++ other.through
        )

  private val Unused  = Use()
  private val Escapes = Use(open = Everything)

  private def usesOf(scope: Scope): Use =
    val key = (scope.home.id(), scope.name, scope.calls.min(MaxCalls + 1))
    // a method that passes itself a field again could be followed without end
    if scope.calls > MaxDepth || scope.path.get(key).exists(_ < scope.fields) then Escapes
    else if !isUnread(scope, key) then Unused
    else
      val inner = scope.copy(path = scope.path.updated(key, scope.fields))
      namedIn(scope.graph, scope.home, scope.name)
          .filterNot(ImplicitReceiver.matches)
          .foldLeft(Unused)((found, value) =>
              if found.open.all then found
              else if isInHeldBelow(value, scope.home) then Escapes
              else found ++ objectUse(inner, value)
          )

  /** What becomes of the object where `value` stands for it. */
  private def objectUse(scope: Scope, value: Expression): Use =
      value._astIn.nextOption() match
        case Some(call: Call) if MemberAccess.contains(call.name) =>
            if isBase(value) then memberUse(scope, call) else Unused
        case Some(call: Call) if call.name == Operators.assignment =>
            if value.argumentIndex == 1 && !value.isInstanceOf[Identifier] then Unused
            else aliasUse(scope, value, call)
        case Some(call: Call) if PhpTexts.isTextOf(call, value)     => Unused
        case Some(call: Call) if SameValue.contains(call.name)      => objectUse(scope, call)
        case Some(call: Call) if call.methodFullName == RestElement => restUse(scope, value, call)
        case Some(call: Call) if isOperator(call) =>
            if ReadOnly.contains(call.name) || call.name.startsWith(Operators.assignment) then
              Unused
            else Escapes
        case Some(call: Call) =>
            // every constructor in bytecode calls this one, which has no field to write
            if call.methodFullName.startsWith("java.lang.Object.<init>") then Unused
            else if PhpReadOnly.contains(call.name.toLowerCase) && ArgumentBinding.isPhp(call) &&
              call.argumentOption(0).isEmpty
            then Unused
            else if returnsItself(value, call) then
              passedTo(scope, value, call) ++ objectUse(scope, call)
            else passedTo(scope, value, call)
        case Some(block: Block) =>
            // The value of an object literal is the temporary at the end of its block. Storing it
            // is how the literal gets its name, and is no second name for it.
            if !block.astChildren.lastOption.contains(value) then Unused
            else
              block._astIn.nextOption() match
                case Some(call: Call)
                    if call.name == Operators.assignment && isTemporary(value) =>
                    Unused
                case _ => objectUse(scope, block)
        // a caller sees the writes to an object its callee made, but not to one the callee was
        // given or took from the method around it
        case Some(_: Return) if scope.calls > 0 && isThisOfPhp(value) =>
            // the caller reads what is done with the result of the call, see `returnsItself`
            Unused
        case Some(_: Return) =>
            if scope.calls > 0 || !enclosingMethod(value).contains(scope.home) then Escapes
            else Unused
        case _ => Unused

  private def isThisOfPhp(value: Expression): Boolean =
      value match
        case i: Identifier => i.name == "this" && ArgumentBinding.isPhp(i)
        case _             => false

  /** Whether a method that `call` runs on the PHP object `value` ends with `return $this`. */
  private def returnsItself(value: Expression, call: Call): Boolean =
      value.argumentIndex == 0 && ArgumentBinding.isPhp(call) &&
          call._callOut.collectAll[Method].exists(
            _.methodReturn.toReturn.exists(_.astChildren.exists {
                case e: Expression => isThisOfPhp(e)
                case _             => false
            })
          )

  /** `const { a, ...rest } = o` makes a new object for `rest` and hands it the other fields of `o`.
    * What is done with `rest` says what may happen to them.
    */
  private def restUse(scope: Scope, value: Expression, rest: Call): Use =
      if value.argumentIndex == 2 then Unused
      else
        rest.argumentOption(2) match
          case Some(id: Identifier) =>
              usesOf(scope.copy(home = declaring(scope.home, id.name), name = id.name)) ++
                  Use(renamed = true)
          case _ => Escapes

  private def aliasUse(scope: Scope, value: Expression, assignment: Call): Use =
    def nameOf(node: Expression): Option[String] =
        node match
          case id: Identifier                  => Some(id.name)
          case access: Call if isNamed(access) => Some(access.code)
          case _                               => None
    def follow(name: String): Use =
        usesOf(scope.copy(home = declaring(scope.home, name), name = name)) ++
            Use(renamed = true)
    if value.argumentIndex == 2 then
      assignment.argumentOption(1) match
        case Some(target: Identifier) => follow(target.name)
        // handed to a member or an element, where it is found under another object
        case _ if ArgumentBinding.isPhp(value) =>
            PhpPropertyWrites.names(scope.graph).fold(Escapes)(changed =>
                Use(open = Open(fields = changed), written = Open(fields = changed))
            )
        case _ => Escapes
    else
      assignment.argumentOption(2) match
        case Some(literal: Block) => Use(shared = sharedIn(literal))
        case source               => source.flatMap(nameOf).fold(Unused)(follow)
  end aliasUse

  /** Whether `value` may be held somewhere else than where it is written to here. */
  private def mayBeHeld(value: Expression): Boolean =
      value match
        case _: Literal | _: MethodRef | _: Block => false
        case _                                    => true

  /** The fields of an object literal that are given a value which may be held elsewhere. */
  private def sharedIn(literal: Block): Set[String] =
      literal.astChildren.isCall.nameExact(Operators.assignment).l.flatMap { assignment =>
          assignment.argumentOption(1).collect {
              case access: Call
                  if isNamed(access) && assignment.argumentOption(2).exists(mayBeHeld) =>
                  memberName(access)
          }.flatten
      }.toSet

  /** The field that `access` writes, with the fields of the same object that its value may come
    * from, where that value may be held elsewhere too.
    */
  private def sharedBy(access: Call): Set[String] =
      access.inCall.headOption.flatMap(_.argumentOption(2)).filter(mayBeHeld).fold(Set.empty)(
        value =>
          val base = access.argument.headOption.map(_.code)
          val sources = value.ast.isCall.filter(source =>
              isNamed(source) && source.argument.headOption.map(_.code) == base
          ).l
          (access :: sources).flatMap(memberName).toSet
      )

  /** Whether a member of the value that `value` reads off an object is written. */
  private def isWrittenThrough(value: Expression): Boolean =
      value._astIn.nextOption() match
        case Some(call: Call) if MemberAccess.contains(call.name) =>
            isBase(value) && (isWritten(call) || isWrittenThrough(call))
        case _ => false

  /** What becomes of the object where `access` reads or writes a member of it. */
  private def memberUse(scope: Scope, access: Call): Use =
    val field = memberName(access)
    def only(flag: Boolean = true): Open =
        if !flag then Closed else field.fold(Everything)(f => Open(fields = Set(f)))
    // a view of the whole object, and a setter, work on other fields than the one named
    if field.exists(FieldAccessors.isWholeView) ||
      isWritten(access) && field.exists(FieldAccessors.isAccessor(access, _))
    then Escapes
    else if isWritten(access) && givesOutCaptured(access) then Escapes
    else if !isWritten(access) && isTaken(scope, access) then Escapes
    else if isWritten(access) then
      // a computed key may be any field
      val seenByWalk = field.isDefined && access.name != Operators.indexAccess &&
          enclosingMethod(access).contains(scope.home)
      val shared = sharedBy(access)
      if seenByWalk then Use(written = only(), shared = shared)
      else Use(open = only(), written = only(), shared = shared)
    else if elementWritten(access).exists(e => !givesOutCaptured(e) && !takesReference(e)) then
      val seenByWalk = field.isDefined && enclosingMethod(access).contains(scope.home)
      Use(open = only(!seenByWalk), written = only(), through = field.toSet)
    else
      // a field starts with an empty set, and the fields passed on below it share that set
      val asked   = if scope.fields > 0 then scope else scope.copy(seen = mutable.Map.empty)
      val changed = changesValue(asked, access, aliased = false)
      val through = changed || isWrittenThrough(access)
      Use(open = only(changed), through = field.filter(_ => through).toSet)
    end if
  end memberUse

  /** `$o->list["a"]` where it or an element of it is written and `value` is `$o->list`. An array is
    * a value in PHP, so that this is a write to the property like `$o->list = ...`.
    */
  @tailrec
  private def elementWritten(value: Call): Option[Call] =
      value._astIn.nextOption() match
        case Some(element: Call)
            if element.name == Operators.indexAccess && isBase(value) &&
                ArgumentBinding.isPhp(element) =>
            if isWritten(element) then Some(element) else elementWritten(element)
        // what the frontend makes of `$o->list[] = ...`
        case Some(push: Call)
            if push.name == "array_push" && isBase(value) && ArgumentBinding.isPhp(push) =>
            Some(value)
        case _ => None

  /** `$o->list[] = &$x`, after which a write to `$x` changes the element. */
  private def takesReference(element: Call): Boolean =
      element.inCall.exists(c => TakesReference.findFirstIn(c.code).isDefined)

  /** Whether the write stores a function that captured something, or stores, in such a function,
    * something that it captured.
    */
  private def givesOutCaptured(access: Call): Boolean =
      access.inCall.headOption.flatMap(_.argumentOption(2)).exists {
          case ref: MethodRef => isHolder(ref.referencedMethod)
          case id: Identifier =>
              enclosingMethod(access).exists(method =>
                  functionsNamed(method, id.name).exists(isHolder) ||
                      isHeld(method) && captures(method, id.name)
              )
          case _ => false
      }

  /** Whether the value read off the object goes into a name that a held function captured. */
  private def isTaken(scope: Scope, access: Call): Boolean =
      access.inCall.headOption
          .filter(_.name == Operators.assignment)
          .flatMap(_.argumentOption(1))
          .exists {
              case name: Identifier =>
                  namedIn(access.graph, scope.home, name.name)
                      .exists(isInHeldBelow(_, scope.home))
              case _ => false
          }

  /** Whether `value` is inside a held function that is itself inside `home`. */
  private def isInHeldBelow(value: AstNode, home: Method): Boolean =
      Iterator.iterate(enclosingMethod(value))(_.flatMap(enclosingMethod))
          .takeWhile(_.exists(_ != home))
          .flatten
          .exists(isHeld)

  private def functionsNamed(method: Method, name: String): Iterator[Method] =
      declaring(method, name).ast.isCall
          .nameExact(Operators.assignment)
          .filter(_.argumentOption(1).exists(_.code == name))
          .flatMap(_.argumentOption(2))
          .collect { case ref: MethodRef => ref.referencedMethod }

  /** Whether the function is stored in a member of an object and captured something that can hold
    * an input.
    */
  private def isHeld(method: Method): Boolean =
      cacheOf(method.graph).held.getOrElseUpdate(method.id(), isHolder(method) && isStored(method))

  /** Whether the function captured something other than an import or a top-level constant. A method
    * of a class is no function that an object holds.
    */
  private def isHolder(method: Method): Boolean =
      !method._astIn.nextOption().exists(_.isInstanceOf[TypeDecl]) &&
          method.local.exists(local => captures(method, local.name))

  private def captures(method: Method, name: String): Boolean =
      method.local.nameExact(name).exists(_.closureBindingId.isDefined) && {
          val home = declaring(method, name)
          home.name != ":program" || home.ast.isCall
              .nameExact(Operators.assignment)
              .filter(_.argumentOption(1).exists(_.code == name))
              .size > 1
      }

  private def isStored(method: Method): Boolean =
    def storedInMember(value: Expression): Boolean =
        value.argumentIndex == 2 && value._astIn.nextOption().exists {
            case call: Call if call.name == Operators.assignment =>
                call.argumentOption(1).exists {
                    case access: Call => MemberAccess.contains(access.name)
                    case _            => false
                }
            case _ => false
        }
    MethodRefIndex.referencing(method.graph, method.fullName).exists { ref =>
        storedInMember(ref) || ref._astIn.nextOption().exists {
            case call: Call if call.name == Operators.assignment =>
                call.argumentOption(1).exists {
                    case id: Identifier =>
                        enclosingMethod(id).exists(home =>
                            namedIn(id.graph, home, id.name).exists(storedInMember)
                        )
                    case _ => false
                }
            case _ => false
        }
    }
  end isStored

  /** Whether the value that `value` reads off the object is changed in place, as `o.args` is by
    * `o.args.push(x)`. A write to a member of the value is one the walk meets, unless it is made
    * with brackets or through a second name of the value.
    */
  private def changesValue(scope: Scope, value: Expression, aliased: Boolean): Boolean =
      value._astIn.nextOption() match
        case Some(call: Call) if MemberAccess.contains(call.name) =>
            isBase(value) && (
              if isWritten(call) then aliased || call.name == Operators.indexAccess
              else changesValue(scope, call, aliased)
            )
        case Some(call: Call) if SameValue.contains(call.name) =>
            changesValue(scope, call, aliased)
        case Some(call: Call) if call.name == Operators.assignment =>
            value.argumentIndex == 2 && (call.argumentOption(1) match
              case Some(alias: Identifier) => isAliasChanged(scope, alias)
              case _                       => true
            )
        case Some(call: Call) if isOperator(call) => false
        case Some(call: Call) =>
            callees(call) match
              case Nil =>
                  val others = call.argument.filter(a => a.argumentIndex > 0 && a != value).l
                  if value.argumentIndex == 0 then others.nonEmpty
                  else
                    value.argumentIndex == 1 && others.exists {
                        case _: Literal | _: MethodRef => false
                        case _                         => true
                    }
              case methods =>
                  !intoCallees(scope.copy(fields = scope.fields + 1), value, methods).open.isEmpty
        case _ => false

  private def isAliasChanged(scope: Scope, alias: Identifier): Boolean =
    val home = declaring(scope.home, alias.name)
    // a depth below zero, since `usesOf` can have read the same name as the object itself
    isUnread(scope, (home.id(), alias.name, -1 - scope.calls.min(MaxCalls + 1))) &&
    namedIn(scope.graph, home, alias.name).exists(value =>
        !(value.argumentIndex == 1 && value.inCall.exists(_.name == Operators.assignment)) &&
            changesValue(scope, value, aliased = true)
    )

  private def passedTo(scope: Scope, value: Expression, call: Call): Use =
      callees(call) match
        case Nil     => Escapes
        case methods => intoCallees(scope, value, methods)

  private def intoCallees(scope: Scope, value: Expression, methods: List[Method]): Use =
      methods.foldLeft(Unused) { (found, method) =>
          ArgumentBinding.parametersBound(value, method.parameter.l).foldLeft(found) {
              (inner, param) =>
                val use = usesOf(
                  scope.copy(home = method, name = param.name, calls = scope.calls + 1)
                )
                val beyondReach =
                    if scope.calls >= MaxCalls then use.written
                    else Closed
                val renamed = if use.renamed then use.written else Closed
                inner ++ Use(
                  open = use.open ++ beyondReach ++ renamed,
                  shared = use.shared,
                  through = use.through
                )
          }
      }

  /** The methods of a call that the walk enters. None where any of them is not in the graph. A PHP
    * call on an object of unknown class has the methods of that name, and a stub for a class that
    * is not in the graph. The walk is about an object of a class that is.
    */
  private def callees(call: Call): List[Method] =
    val found        = Engine.methodsForCall(call)
    val (stubs, own) = found.partition(_.fullName.startsWith(PhpUnresolved))
    val methods = if own.nonEmpty && stubs.nonEmpty && ArgumentBinding.isPhp(call) then own
    else found
    if methods.forall(MethodExplorability.stopsWalkAtCallSite) then methods else Nil

  private def isOperator(call: Call): Boolean =
      call.name.startsWith("<operator>") && call.name != "<operator>.new"

  private def isTemporary(node: Expression): Boolean =
      node match
        case id: Identifier =>
            Temporary.matches(id.name) ||
            PhpTemporary.matches(id.name) && ArgumentBinding.isPhp(id)
        case _ => false

  private def isWritten(access: Call): Boolean =
      access.argumentIndex == 1 && access.inCall.exists(_.name.startsWith(Operators.assignment))

  /** The field a member access names, None for a computed key. */
  def memberName(access: Call): Option[String] =
      access.argumentOption(2).flatMap {
          case field: FieldIdentifier => Some(field.canonicalName)
          case literal: Literal =>
              val code = literal.code
              Option.when(code.length > 2 && "\"'`".contains(code.head))(
                code.substring(1, code.length - 1)
              )
          case _ => None
      }
end ObjectUses
