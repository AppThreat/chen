package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.{Cpg, ModifierTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

import JsShapes.*
import JsTags.*

/** Carries a source across the methods of a class through the class's fields.
  *
  * Component code keeps what it read in a field and uses it later: `ngOnInit` stores `this.orderId
  * \= params.get('id')` and a click handler builds `window.open(...this.orderId...)`; a Vue
  * `created()` hook keeps `this.q = this.$route.query.q` for a method to render. The dataflow
  * engine follows a value through a field only within one method, so the read in the handler starts
  * a new, untainted value and the flow is lost.
  *
  * The bridge closes that gap from the field's side: a field that some method of the class assigns
  * from a source - checked along the reaching definitions inside that method - makes every read
  * `this.<field>` in the class's other methods a source of the same kind. Writes through a signal
  * or subject (`this.q.set(v)`, `this.q$.next(v)`) count as assignments.
  *
  * Runs after every recognizer, over the tags they emitted, and repeats until no new field is found
  * (a field computed from another tainted field).
  */
object MemberTaintBridge:

  private[js] val SourceTags = Seq(INPUT, INGRESS)

  /** Methods of a signal/subject that store their argument. */
  private val StoringMethods = Set("set", "next")

  private val MaxRounds = 4

  /** Visits at most this many nodes per write when looking for a source. */
  private val MaxVisits = 400

  /** How far the search goes on after the first source, and how many more it names. */
  private val MaxVisitsAfterFound = 120
  private val MaxOtherSources     = 6

  /** Whether `value` reads a parameter of its method, through locals of that method:
    * `remember(value) { this.q = value; }`, `this.q = value.trim()`, and `const kept = value;
    * this.q = kept;` all hand the caller's argument to the field, so a source reaching a caller
    * reaches the field - the method itself need hold no source. A local carries its parameter
    * through a bare copy or a call rooted at it (`const t = value.trim(); this.q = t;`), not
    * through an arithmetic combination (`const size = Math.ceil(15 / columns) * columns` builds a
    * layout number, not the caller's argument handed on).
    */
  private def readsParameter(value: Expression): Boolean =
    val m          = value.method
    val paramNames = m.parameter.filterNot(_.name == "this").map(_.name).toSet
    if paramNames.isEmpty then false
    else
      var seen  = Set.empty[String]
      var queue = value.ast.isIdentifier.name.l.filterNot(_ == "this")
      var found = false
      while queue.nonEmpty && !found do
        val name = queue.head
        queue = queue.tail
        if paramNames.contains(name) then found = true
        else if !seen.contains(name) then
          seen += name
          queue ++= JsIndexes.assignedValues(m, name).flatMap {
              case id: Identifier => List(id.name)
              // a call rooted at the sought name (`value.trim()`); operator calls are
              // arithmetic combinations, not hand-ons, and do not carry the expansion
              case c: Call if !c.name.startsWith("<operator>") =>
                  c.ast.isIdentifier.name.l
              case _ => Nil
          }
      found
    end if
  end readsParameter

  /** Whether a field write is worth following: its method already holds a source, or the value
    * written is built from the method's own parameter - a parameter property's parameter counts by
    * construction.
    */
  private def writeEligible(withSources: Set[Long], value: AstNode): Boolean =
      value match
        case e: Expression        => withSources.contains(e.method.id()) || readsParameter(e)
        case _: MethodParameterIn => true
        case _                    => false

  def run(ctx: JsContext): Unit =
    val classWrites = ctx.memberWrites
    val localWrites = localRefWrites(ctx)
    if classWrites.isEmpty && localWrites.isEmpty then return
    // an Angular component's template reads its members by bare name
    val templateOf =
        AngularRecognizer.componentTemplates(ctx).map((td, html) => td.id() -> html).toMap
    val done  = mutable.HashSet.empty[(String, String)]
    var round = 0
    var grew  = true
    while grew && round < MaxRounds do
      grew = false
      round += 1
      val withSources = ctx.methodsWithSources
      classWrites.foreach { case (td, member, value) =>
          if !done.contains((td.fullName, member)) && writeEligible(withSources, value) then
            sourceOfNode(ctx, value).foreach { found =>
              val (lost, reads) = classMethods(td).iterator
                  .flatMap(_.ast.isCall)
                  .nameExact(Operators.fieldAccess)
                  .codeExact(s"this.$member")
                  .filterNot(isAssignmentTarget)
                  .filterNot(isStoreReceiver)
                  .l
                  .partition(r => hasOtherThis(td, r) || isOverwrittenBefore(value, member, r))
              // another write of the field may still reach a read this one does not
              if lost.isEmpty then done += ((td.fullName, member))
              if reads.exists(r => !ctx.tagger.has(r.id(), found.tag)) || lost.isEmpty then
                grew = true
              ctx.tagger.tagVia(readChains(reads), found.tag, found.places(value)*)
              // and from outside, off an instance: `alerts.latest` after `new LiveAlerts()`
              ctx.tagger.tagVia(
                readChains(instanceReads(ctx, td, member)),
                found.tag,
                found.places(value)*
              )
              templateOf.get(td.id()).foreach(html =>
                  ctx.tagger.tagVia(
                    AngularRecognizer.templateReads(ctx, html, member),
                    found.tag,
                    found.places(value)*
                  )
              )
            }
      }
      localWrites.foreach { case (declMethod, local, member, value) =>
          val key = (declMethod.fullName + "|" + local, member)
          if !done.contains(key) then
            sourceOfNode(ctx, value).foreach { found =>
              done += key
              grew = true
              val reads = JsIndexes
                  .methodsUnder(ctx.cpg.graph, declMethod.fullName + ":")
                  .iterator
                  .flatMap(_.ast.isCall.nameExact(Operators.fieldAccess))
                  .filter(c =>
                      fieldName(c).contains(member) && fieldBase(c).exists {
                          case id: Identifier => id.name == local
                          case _              => false
                      } && !isAssignmentTarget(c)
                  )
              ctx.tagger.tagVia(readChains(reads), found.tag, found.places(value)*)
            }
      }
    end while
  end run

  /** Writes through a CAPTURED LOCAL that holds a reactive container - `term.value = v` on a ref,
    * `q.set(v)` / `q.next(v)` on a signal or subject - in a method that closes over the local. Like
    * a class field, the container's value crosses methods only through this bridge. The owner is
    * the innermost method that binds the local (assigns it, takes it as a parameter, or the module
    * top level); the reads tagged are `<local>.<member>` in it and the methods nested under it.
    */
  private def localRefWrites(ctx: JsContext): List[(Method, String, String, Expression)] =
    def declaringMethod(name: String, m: Method): Method =
      def binds(mid: Method): Boolean =
          mid.parameter.nameExact(name).nonEmpty || JsIndexes.assignedValues(mid, name).nonEmpty
      val segments = m.fullName.split(':')
      // innermost binding first, so a shadowing declaration wins; the write's method included
      (segments.length to 1 by -1).iterator
          .map(n => JsIndexes.methodByFullName(m.graph, segments.take(n).mkString(":")))
          .collectFirst { case Some(mid) if binds(mid) => mid }
          .getOrElse(m)
    val assignments = ctx.cpg.call.nameExact(Operators.assignment).l.flatMap { a =>
        (a.argumentOption(1), a.argumentOption(2)) match
          // x.value = v, x.<member> = v on a local of an enclosing scope
          case (Some(fa: Call), Some(v)) if fa.name == Operators.fieldAccess =>
              (fieldBase(fa), fieldName(fa)) match
                case (Some(id: Identifier), Some(field))
                    if id.name != "this" && !id.name.startsWith("_tmp_") =>
                    Some((declaringMethod(id.name, a.method), id.name, field, v))
                case _ => None
          case _ => None
    }
    val stores = ctx.cpg.call.filter(c => StoringMethods.contains(c.name)).l.flatMap { c =>
        receiverOf(c) match
          case Some(id: Identifier)
              if id.name != "this" && !id.name.startsWith("_tmp_") =>
              c.argument.filter(_.argumentIndex == 1).headOption.map(v =>
                  (declaringMethod(id.name, c.method), id.name, "value", v)
              )
          case _ => None
    }
    assignments ++ stores
  end localRefWrites

  /** (class, field, value written) for every field write in a class. */
  private[js] def memberWrites(ctx: JsContext): List[(TypeDecl, String, AstNode)] =
    val assignments = ctx.cpg.call.nameExact(Operators.assignment).l.flatMap { a =>
        (a.argumentOption(1), a.argumentOption(2)) match
          // this.x = v, which is also how a field initialiser `x = v` is lowered; a static
          // initialiser or method writes the class, not an instance
          case (Some(fa: Call), Some(v)) if fa.name == Operators.fieldAccess =>
              (fieldBase(fa), fieldName(fa)) match
                case (Some(b: Identifier), Some(field))
                    if b.name == "this" && !isStatic(a.method) =>
                    enclosingTypeDecl(a.method).map(td => (td, field, v))
                case _ => None
          case _ => None
    }
    val stores = ctx.cpg.call.filter(c => StoringMethods.contains(c.name)).l.flatMap { c =>
        receiverOf(c) match
          case Some(fa: Call) if fa.name == Operators.fieldAccess && fa.code.startsWith("this.") =>
              (fieldName(fa), c.argument.filter(_.argumentIndex == 1).headOption) match
                case (Some(field), Some(v)) =>
                    enclosingTypeDecl(c.method).map(td => (td, field, v))
                case _ => None
          case _ => None
    }
    // a TypeScript parameter property (`constructor(private readonly cmd: string) {}`) is a field
    // the constructor fills from its parameter, with no assignment anywhere to enumerate
    val paramProps = ctx.cpg.method.nameExact("<init>").l.flatMap { ctor =>
        params(ctor).filter(isParamProperty).flatMap { p =>
            enclosingTypeDecl(ctor).map(td => (td, p.name, p: AstNode))
        }
    }
    assignments ++ stores ++ paramProps
  end memberWrites

  /** `private readonly cmd: string` in a constructor parameter list declares the field `cmd`;
    * decorators may precede the modifiers (`@Inject(forwardRef(() => Token)) private cmd: string`).
    */
  private def isParamProperty(p: MethodParameterIn): Boolean =
    val code              = p.code
    var i                 = 0
    def skipSpace(): Unit = while i < code.length && code.charAt(i).isWhitespace do i += 1
    // decorators, each a dotted name with an optional argument list of balanced parentheses
    skipSpace()
    while i < code.length && code.charAt(i) == '@' do
      i += 1
      while i < code.length && (code.charAt(i).isLetterOrDigit || "_$.".contains(code.charAt(i)))
      do i += 1
      if i < code.length && code.charAt(i) == '(' then
        var depth = 0
        var done  = false
        while !done && i < code.length do
          val c = code.charAt(i)
          if c == '(' then depth += 1
          else if c == ')' then
            depth -= 1
            if depth == 0 then done = true
          i += 1
      skipSpace()
    val rest = code.substring(i)
    val mods = """^(?:(?:public|private|protected|readonly|override|abstract|declare)\s+)+"""
    rest.matches(mods + java.util.regex.Pattern.quote(p.name) + "\\b(?s).*")
  end isParamProperty

  /** A static initialiser or static method, or a function nested in one (whose full name extends
    * the enclosing method's).
    */
  private def isStatic(m: Method): Boolean =
    val parts = m.fullName.split(':')
    (1 to parts.length).iterator
        .map(n => parts.take(n).mkString(":"))
        .flatMap(JsIndexes.methodsNamed(m.graph, _))
        .exists(x =>
            x.name == io.appthreat.x2cpg.Defines.StaticInitMethodName ||
                x.modifier.modifierTypeExact(ModifierTypes.STATIC).nonEmpty
        )

  /** True for a read in a `function` nested in a method of the class, whose `this` is whatever its
    * caller gives it: one handed straight to a call (`setTimeout(function () {...})`), or one
    * nested in such a function. A function bound to `this` is the argument of `bind`, not of the
    * call, and one handed over with `this` beside it (`forEach(fn, this)`) keeps the instance. A
    * function that is stored first may be called on the instance, so its reads stay.
    */
  private def hasOtherThis(td: TypeDecl, read: Call): Boolean =
    val segments = read.method.fullName.split(':')
    (segments.length to 1 by -1).iterator
        .map(n => segments.take(n).mkString(":"))
        // what is outside the class (the function of a module wrapper) says nothing about `this`
        .takeWhile(_.startsWith(td.fullName + ":"))
        .flatMap(JsIndexes.methodByFullName(read.method.graph, _))
        .exists(m =>
            (m.code.startsWith("function") || m.code.startsWith("async function")) &&
                JsIndexes.methodRefsTo(m).exists(ref =>
                    ref.astParent match
                      case c: Call if !c.name.startsWith("<operator>") =>
                          !c.argument.filter(_.argumentIndex >= 1).isIdentifier.exists(
                            _.name == "this"
                          )
                      case _ => false
                )
        )

  /** True when `read` comes after the writing method has replaced the value with a constant, in the
    * method itself or in a closure it creates afterwards: `this.cmd = req.query.a; this.cmd = 'ls';
    * setTimeout(() => exec(this.cmd))`. Only for a write and its replacement as statements of one
    * block with no branch, loop or return between them; inside a `try` the replacement has to
    * follow at once, since anything between may throw past it.
    */
  private def isOverwrittenBefore(value: AstNode, member: String, read: Call): Boolean =
      value.astParent match
        case write: Call if write.name == Operators.assignment =>
            val writer   = write.method
            val inWriter = read.method.id() == writer.id()
            (inWriter || read.method.fullName.startsWith(writer.fullName + ":")) && {
                val later = write.astParent.astChildren.l.sortBy(_.order)
                    .dropWhile(_.id() != write.id()).drop(1)
                val (between, rest) = later.span {
                    case a: Call if a.name == Operators.assignment =>
                        !(a.argumentOption(1).exists(_.code == s"this.$member") &&
                            a.argumentOption(2).exists(isConstantExpr))
                    case _ => true
                }
                rest.headOption.exists { replacement =>
                    !between.exists(_.ast.exists {
                        case _: ControlStructure | _: Return => true
                        case c: Call                         => c.name == "<operator>.throw"
                        case _                               => false
                    }) &&
                    (between.isEmpty || !inTry(write)) &&
                    (if inWriter then isAfter(read, replacement)
                     else closureWithin(writer, read.method).exists(isAfter(_, replacement)))
                }
            }
        case _ => false

  private def inTry(node: AstNode): Boolean =
      node.inAstMinusLeaf.isControlStructure.controlStructureType("TRY").nonEmpty

  /** The reference in `outer` to the closure that is, or holds, `inner`. */
  private def closureWithin(outer: Method, inner: Method): Option[MethodRef] =
    val depth    = outer.fullName.split(':').length + 1
    val fullName = inner.fullName.split(':').take(depth).mkString(":")
    JsIndexes.methodByFullName(inner.graph, fullName)
        .flatMap(JsIndexes.methodRefsTo(_).headOption)

  private def isAfter(a: AstNode, b: AstNode): Boolean =
    def at(n: AstNode) =
        (n.lineNumber.map(_.intValue).getOrElse(0), n.columnNumber.map(_.intValue).getOrElse(0))
    Ordering[(Int, Int)].gt(at(a), at(b))

  /** `this.q` in `this.q.set(v)`: written through, not read. */
  private def isStoreReceiver(fa: Call): Boolean =
      fa.astParent match
        case a: Call if a.name == Operators.assignment =>
            // lowered through a temporary: `(_tmp = this.q).set(v)`
            a.astParent match
              case callee: Call if callee.name == Operators.fieldAccess =>
                  fieldName(callee).exists(StoringMethods.contains)
              case _ => false
        case callee: Call if callee.name == Operators.fieldAccess =>
            fieldName(callee).exists(StoringMethods.contains)
        case _ => false

  /** The source tag that reaches `value` inside its method, if any: a tagged node in the value
    * itself, or in what the variables it reads were last assigned.
    *
    * A variable is followed only to its assignments - and then into what they assign - and to
    * parameters, never into other calls that merely took it as an argument: the reaching
    * definitions count a call's identifier arguments as possibly redefined, and following those
    * wanders off into whatever else that call touched. An import binding (`require(...)`) carries
    * nothing.
    */
  private[js] def sourceTagOf(ctx: JsContext, value: Expression): Option[String] =
      sourceTagThrough(ctx, value)._1

  /** A source found behind a value: its kind, the node that carries it, and the call-site arguments
    * the value crossed on the way (`setTerm(route.query.term)`).
    */
  final case class Found(
    tag: String,
    at: StoredNode,
    hops: List[StoredNode] = Nil,
    others: List[StoredNode] = Nil
  ):
    /** Where the value came from, for provenance: the source, the crossings, the other sources an
      * object built from several carries (`{ props: { id, notice } }`), and `value`.
      */
    def places(value: StoredNode): Seq[StoredNode] = ((at :: hops) ++ others) :+ value

  /** [[sourceTagOf]], with the node the source was found at, for provenance. The value may be an
    * expression or, for a parameter property, the parameter itself.
    */
  private[js] def sourceOfNode(ctx: JsContext, value: AstNode): Option[Found] =
    val (tag, _, at, hops, others) = search(ctx, value)
    tag.zip(at).map((t, a) => Found(t, a, hops, others))

  /** [[sourceTagOf]], and whether the source was found behind a reactive derivation - a wrapper
    * holding what its callback returns (`useActionState(fn)`, `computed(() => ...)`), which no
    * dataflow edge connects to its result.
    */
  private[js] def sourceTagThrough(ctx: JsContext, value: Expression): (Option[String], Boolean) =
    val (tag, derived, _, _, _) = search(ctx, value)
    (tag, derived)

  /** `<x>.<member>` reads where `x` holds an instance of the class: made by `new <Class>(...)` in
    * the same file or in one importing the class.
    */
  private def instanceReads(ctx: JsContext, td: TypeDecl, member: String): Iterator[Call] =
      ctx.fieldAccessesOf(member).iterator
          .tapEach(_ => JsStats.visited("instanceReads"))
          .filter(fa => !isAssignmentTarget(fa))
          .filter(fa =>
              fieldBase(fa).exists {
                  case id: Identifier if id.name != "this" =>
                      JsValues.origin(id) match
                        case made: Expression =>
                            constructedClass(made).exists(name =>
                                name == td.name && seesClass(ctx, fa.method.filename, td)
                            )
                  case _ => false
              }
          )

  /** True when `file` names project class `td` by its own name: the class is declared there, or
    * imported from the module that declares it. A same-named class imported from a package, or from
    * another project module, is a different class.
    */
  private def seesClass(ctx: JsContext, file: String, td: TypeDecl): Boolean =
      td.filename == file || ctx.modules.resolve(file, td.name).exists(importsModuleOf(_, td))

  private val SourceExtension = "\\.(?:[cm]?[jt]sx?|vue|svelte)$".r

  /** True when the import names the project module that declares `td`. */
  private def importsModuleOf(i: JsImport, td: TypeDecl): Boolean =
    def stem(path: String) = SourceExtension.replaceFirstIn(path, "")
    i.packageName.isEmpty && {
        val target = stem(JsModules.resolveRelative(i.file, i.module))
        val decl   = stem(td.filename)
        decl == target || decl == target + "/index"
    }

  /** What `name` refers to where `m` reads it, looked up from `m` outwards: the values assigned in
    * the innermost function that binds it (none for a parameter), or else the file's import of that
    * name, if there is one.
    */
  private def valuesOrImport(
    ctx: JsContext,
    m: Method,
    name: String
  ): Either[List[Expression], Option[JsImport]] =
    val segments = m.fullName.split(':')
    val values = (segments.length to 1 by -1).iterator
        .flatMap(n => JsIndexes.methodByFullName(m.graph, segments.take(n).mkString(":")))
        .map(s => (s, JsIndexes.assignedValues(s, name)))
        .collectFirst {
            case (s, vs) if vs.nonEmpty || s.parameter.nameExact(name).nonEmpty => vs
        }
    val imported = ctx.modules.resolve(m.filename, name)
    // an import is itself lowered to an assignment of a `require`
    def lowersImport(e: Expression) =
        e.code.startsWith("require(") || e.code.startsWith("_tmp_")
    values match
      case Some(vs) if vs.isEmpty || imported.isEmpty || !vs.forall(lowersImport) => Left(vs)
      case _                                                                      => Right(imported)
  end valuesOrImport

  /** The class a `new C(...)` expression constructs - lowered to a block around the `new` call. */
  private def constructedClass(e: Expression): Option[String] =
      "^new\\s+([A-Za-z_$][\\w$]*)\\s*\\(".r.findFirstMatchIn(e.code.trim).map(_.group(1))

  /** State hooks that hand back `[value, setter]`: React's and Preact's `useState`, Solid's
    * `createSignal`.
    */
  private[js] val StateHooks = Set("useState", "createSignal")

  /** The state setters a function destructures and the calls it and its closures make, shared by
    * every state hook of the function.
    */
  private final class StateScope(component: Method):
    /** The variable each `_tmp[1]` is assigned to. */
    val setters: Map[String, String] =
        component.ast.isCall.nameExact(Operators.assignment).l.flatMap { s =>
            (s.argumentOption(1), s.argumentOption(2)) match
              case (Some(id: Identifier), Some(ia: Call)) if ia.name == Operators.indexAccess =>
                  Some(ia.code -> id.name)
              case _ => None
        }.reverse.toMap

    val calls: Map[String, List[Call]] =
      val all = (component :: nestedMethods(component)).flatMap(_.ast.isCall.l)
      JsStats.computed("stateScope")
      JsStats.visited("stateScope", all.size)
      all.groupBy(_.name)

  /** The calls of the setter a state hook handed back (`_tmp = useState(x); setHtml = _tmp[1]`), in
    * the function that made it and the closures nested in it.
    */
  private[js] def setterCalls(ctx: JsContext, hook: Call): List[Call] =
      hook.astParent match
        case a: Call if a.name == Operators.assignment =>
            a.argumentOption(1).collect { case t: Identifier => t.name }.toList.flatMap { tmp =>
              val scope = ctx
                  .memo("memberTaint.stateScopes")(mutable.HashMap.empty[Long, StateScope])
                  .getOrElseUpdate(hook.method.id(), StateScope(hook.method))
              scope.setters.get(s"$tmp[1]").toList.flatMap(scope.calls.getOrElse(_, Nil))
            }
        case _ => Nil

  /** Vue's ref constructors. */
  private val RefConstructors = Set("ref", "shallowRef")

  /** What is written to the ref a constructor call made (`x = ref(...)`), in the function that made
    * it and the closures nested in it: to its `value`, or - for a Svelte `$state` - to the variable
    * itself (`x = v`).
    */
  private def refWrites(ctor: Call): List[Expression] =
      ctor.astParent match
        case a: Call if a.name == Operators.assignment =>
            val rune = ctor.name == "$state"
            a.argumentOption(1).collect { case id: Identifier => id.name }.toList.flatMap { name =>
                (ctor.method :: nestedMethods(ctor.method)).flatMap(
                  _.ast.isCall.nameExact(Operators.assignment).l
                ).filterNot(_.id() == a.id()).flatMap { w =>
                    (w.argumentOption(1), w.argumentOption(2)) match
                      case (Some(fa: Call), Some(v))
                          if !rune && fieldName(fa).contains("value") && fieldBase(fa).exists {
                              case b: Identifier => b.name == name
                              case _             => false
                          } =>
                          Some(v)
                      case (Some(id: Identifier), Some(v))
                          if rune && id.name == name && w.method.id() != ctor.method.id() &&
                              w.method.parameter.nameExact(name).isEmpty =>
                          Some(v)
                      case _ => None
                }
            }
        case _ => Nil

  /** The arguments reaching an unresolved parameter (`null` when resolution found callers, so this
    * never widens a resolved call): allocations of the constructor's class or of a subclass that
    * inherits the constructor, the `super(...)` calls of subclasses with a constructor of their
    * own, assignments to the property a setter method serves, and calls of the field an
    * arrow-function property is stored in - each inside the method's own class. Memoized per
    * parameter for the run: the bridge rounds ask again for the same parameters.
    */
  private def unresolvedCallerArgs(ctx: JsContext, p: MethodParameterIn): List[Expression] =
      ctx.memo("memberTaint.callerArgs")(mutable.HashMap.empty[Long, List[Expression]])
          .getOrElseUpdate(p.id(), computeCallerArgs(ctx, p))

  /** The class a `new` call names, as written: `Job`, `jobs.Job`. */
  private def constructorPath(c: Call): String =
      c.code.stripPrefix("new ").takeWhile(ch =>
          ch.isLetterOrDigit || ch == '_' || ch == '$' || ch == '.'
      )

  /** Indexes the caller search shares across parameters, built once per run. */
  private final class CallerIndexes(ctx: JsContext):
    val projectTypes: List[TypeDecl] = ctx.cpg.typeDecl.internal.l

    private val lineageIds = mutable.HashMap.empty[Long, Set[Long]]

    /** Whether `ancestor` is `td` or one of its project ancestors. */
    def inLineageOf(td: TypeDecl, ancestor: TypeDecl): Boolean =
        lineageIds.getOrElseUpdate(td.id(), lineage(td).map(_.id()).toSet).contains(ancestor.id())

    /** Each project class's direct project subclasses. */
    val subclasses: Map[Long, List[TypeDecl]] =
        projectTypes.flatMap(x => lineage(x).drop(1).headOption.map(_.id() -> x))
            .groupMap(_._1)(_._2)

    /** `new C(...)` calls (lowered to `<operator>.new`, named by their code). */
    private val newCalls: List[Call] = JsIndexes.callsNamed(ctx.cpg.graph, "<operator>.new")

    /** The `new` calls by the simple name they construct. */
    private val allocations: Map[String, List[Call]] =
        newCalls.groupBy { c =>
          val path = constructorPath(c)
          path.split('.').lastOption.getOrElse(path)
        }

    /** The `new` calls that construct a class under another name, by the class's own name: through
      * a variable holding it (`const J = Job`), or through a renamed import, which is kept to tell
      * which module's class it is.
      */
    private lazy val aliasedAllocations: Map[String, List[(Call, Option[JsImport])]] =
        newCalls.flatMap { c =>
          JsStats.visited("callerArgs.allocations")
          val name = constructorPath(c)
          if name.isEmpty || name.contains('.') then Nil
          else
            valuesOrImport(ctx, c.method, name) match
              case Left(values) =>
                  values.map(_.code).distinct.filter(_ != name).map(_ -> (c, None))
              case Right(imported) =>
                  imported.filter(i => i.kind == ImportKind.Named && i.imported != name).toList
                      .map(i => i.imported -> (c, Some(i)))
        }.groupMap(_._1)(_._2)

    /** Whether `new <path>(...)`, naming the class by its own name, constructs `cls`. An imported
      * qualifier (`new jobs.Job()`) decides by the module it names.
      */
    private def constructs(c: Call, cls: TypeDecl): Boolean =
      JsStats.visited("callerArgs.allocations")
      val path = constructorPath(c)
      val qualifier =
          if !path.contains('.') then None
          else valuesOrImport(ctx, c.method, path.takeWhile(_ != '.')).toOption.flatten
      qualifier.fold(seesClass(ctx, c.method.filename, cls))(importsModuleOf(_, cls))

    private def allocationsOf(cls: TypeDecl): List[Call] =
        allocations.getOrElse(cls.name, Nil).filter(constructs(_, cls))

    private def aliasedAllocationsOf(cls: TypeDecl): List[Call] =
        aliasedAllocations.getOrElse(cls.name, Nil).collect {
            case (c, None) if seesClass(ctx, c.method.filename, cls) => c
            case (c, Some(i)) if importsModuleOf(i, cls)             => c
        }

    /** `this.<field> = v` assignments by field, with the class they are made in. */
    val thisWrites: Map[String, List[(TypeDecl, Call)]] =
        JsIndexes.callsNamed(ctx.cpg.graph, Operators.assignment).flatMap { a =>
            a.argumentOption(1) match
              case Some(fa: Call)
                  if fa.name == Operators.fieldAccess && fa.code.startsWith("this.") =>
                  fieldName(fa).flatMap(f => enclosingTypeDecl(a.method).map(td => f -> (td, a)))
              case _ => None
        }.groupMap(_._1)(_._2)

    /** The fields an arrow function is stored in, by the id of its method. */
    val arrowFields: Map[Long, List[(TypeDecl, String)]] =
        ctx.memberWrites.flatMap { (td, field, value) =>
          JsStats.visited("callerArgs.arrowFields")
          value match
            case e: Expression => callbackMethod(e).map(_.id() -> (td, field))
            case _             => None
        }.groupMap(_._1)(_._2)

    private val superCalls = mutable.HashMap.empty[Long, Option[Call]]

    /** The `super(...)` call of a class's own constructor, if it declares one. */
    private def superCall(td: TypeDecl): Option[Call] =
        superCalls.getOrElseUpdate(
          td.id(),
          classMethods(td).filter(_.name == "<init>").flatMap(_.call.nameExact("super").l)
              .headOption
        )

    private val constructorCalls = mutable.HashMap.empty[Long, List[Call]]

    /** The calls whose arguments reach the constructor `ctor` of class `td`. */
    def callsReaching(ctor: Method, td: TypeDecl): List[Call] =
        constructorCalls.getOrElseUpdate(
          ctor.id(), {
              JsStats.computed("callerArgs.constructor")
              // the classes whose allocation runs this constructor with the caller's arguments:
              // the class and the subclasses that declare no constructor of their own; a subclass
              // that does hands this constructor what its `super(...)` call passes
              val forwarding = mutable.ListBuffer(td)
              val supers     = mutable.ListBuffer.empty[Call]
              // classes can be written to inherit from each other
              val visited  = mutable.HashSet(td.id())
              var frontier = List(td)
              while frontier.nonEmpty do
                frontier = frontier.flatMap(t => subclasses.getOrElse(t.id(), Nil))
                    .filter(sub => visited.add(sub.id()))
                    .flatMap { sub =>
                        superCall(sub) match
                          case Some(call) =>
                              supers += call; None
                          case None =>
                              forwarding += sub; Some(sub)
                    }
              val classes = forwarding.toList
              (classes.flatMap(allocationsOf) ++ classes.flatMap(aliasedAllocationsOf) ++ supers)
                  .distinctBy(_.id())
          }
        )
  end CallerIndexes

  private def computeCallerArgs(ctx: JsContext, p: MethodParameterIn): List[Expression] =
    val idx     = ctx.memo("memberTaint.callerIndexes")(CallerIndexes(ctx))
    val m       = p.method
    val ownerTd = enclosingTypeDecl(m)
    val byIndex = (c: Call) =>
        c.argument.collectFirst { case a if a.argumentIndex == p.index => a }
    if m.name == "<init>" then
      ownerTd.toList.flatMap(td => idx.callsReaching(m, td).flatMap(byIndex))
    else
      val setterArgs = ownerTd.toList.flatMap { td =>
          idx.thisWrites.getOrElse(m.name, Nil)
              .filter((x, _) => idx.inLineageOf(x, td))
              .flatMap((_, a) => a.argumentOption(2))
      }
      val arrowArgs = idx.arrowFields.getOrElse(m.id(), Nil).flatMap { (td, field) =>
          JsIndexes.callsNamed(ctx.cpg.graph, field)
              .filter(c => enclosingTypeDecl(c.method).exists(x => idx.inLineageOf(x, td)))
              .flatMap(byIndex)
      }
      (setterArgs ++ arrowArgs).distinctBy(_.id())
  end computeCallerArgs

  private def search(
    ctx: JsContext,
    value: AstNode
  ): (Option[String], Boolean, Option[StoredNode], List[StoredNode], List[StoredNode]) =
    var derived                = false
    var at: Option[StoredNode] = None
    // how each node was reached, and the call-site arguments a parameter was followed to: the
    // places the value crossed into a callee, for provenance
    val prev    = mutable.HashMap.empty[Long, AstNode]
    val crossed = mutable.HashSet.empty[Long]
    // callees the search went into from a call's result, by the call
    val entered = mutable.HashMap.empty[Long, Call]
    def tagOf(n: StoredNode): Option[String] =
        SourceTags.find(t => ctx.tagger.has(n.id(), t)).orElse(
          n.tag.name.find(SourceTags.contains)
        )
    def isImport(e: AstNode): Boolean = e match
      case c: Call => c.code.startsWith("require(")
      case _       => false
    val seen  = mutable.HashSet.empty[Long]
    val queue = mutable.Queue.empty[AstNode]
    queue.enqueue(value)
    var current: AstNode = value
    def push(n: AstNode): Unit =
      if !prev.contains(n.id()) && n.id() != value.id() then prev.update(n.id(), current)
      queue.enqueue(n)
    var found: Option[String] = None
    // after the first source, the search goes on a little to name the others an object carries
    val others = mutable.ListBuffer.empty[StoredNode]
    while queue.nonEmpty && seen.size < MaxVisits && others.size < MaxOtherSources &&
      (found.isEmpty || seen.size < MaxVisitsAfterFound)
    do
      val node = queue.dequeue()
      current = node
      if seen.add(node.id()) && !isImport(node) then
        val here = tagOf(node)
        if here.isDefined && found.isDefined then others += node
        else if here.isDefined then
          found = here
          at = Some(node)
          // a tag on a derivation call is the derivation's own doing (ReactiveBridge tags the
          // wrapper): the value behind this one is still a derivation's result
          node match
            case c: Call if ReactiveBridge.isDerivationCall(c) => derived = true
            case _                                             =>
        if here.isEmpty && !JsTags.neutralises(ctx.tagger, node) then
          node match
            // a definition reached through another read's definitions: what it was assigned
            case id: Identifier if isAssignmentTarget(id) =>
                id.astParent match
                  case a: Call => a.argumentOption(2).foreach(push(_))
                  case _       =>
            case id: Identifier =>
                id._reachingDefIn.foreach {
                    case p: MethodParameterIn => push(p)
                    case a: Call
                        if isAssignment(a.name) &&
                            a.argumentOption(1).exists(_.code == id.name) =>
                        a.argumentOption(2).foreach(push(_))
                    // `x` assigned as `x = v` is the definition node `x` itself in some lowerings
                    case d: Identifier if d.name == id.name =>
                        d.astParent match
                          case a: Call if isAssignment(a.name) =>
                              a.argumentOption(2).foreach(push(_))
                          // a same-named identifier whose reaching definitions are the def chain
                          case _ =>
                              d._reachingDefIn.collect { case n: AstNode => n }.foreach(
                                push(_)
                              )
                    case _ =>
                }
            case p: MethodParameterIn =>
                // a parameter of a resolved callee is as tainted as the argument a caller passes:
                // `store.setTerm(route.query.term)` makes setTerm's `value` carry what the caller
                // had. The CALL edges this run added are not in the graph yet - the tagger's own
                // record of them is.
                // Entered from one call's result, the parameter holds that call's argument only.
                val callers = entered.get(p.method.id()) match
                  case Some(from) => List(from)
                  case None =>
                      p.method._callIn.l.collect {
                          case c: io.shiftleft.codepropertygraph.generated.nodes.Call => c
                      } ++ ctx.tagger.callSitesOf(p.method)
                val directArgs = callers.flatMap { call =>
                    call.argument.collectFirst { case a if a.argumentIndex == p.index => a }
                }
                // No resolved caller: the ways a value still reaches this parameter - `new Job(cmd)`
                // for a constructor (and `new Sub(cmd)` for one inherited), `this.q = v` for a
                // setter, `this.remember(v)` for an arrow-function field. Each is scoped to the
                // method's own class, so a same-named call elsewhere cannot lend it a source.
                val args =
                    if directArgs.nonEmpty || entered.contains(p.method.id()) then directArgs
                    else unresolvedCallerArgs(ctx, p)
                args.foreach { arg =>
                  crossed += arg.id()
                  push(arg)
                }
            case c: Call if isAssignment(c.name) =>
                c.argumentOption(2).foreach(push(_))
            // `const [html, setHtml] = useState("")`: the state is what the setter is called with
            case c: Call if StateHooks.contains(c.name) && setterCalls(ctx, c).nonEmpty =>
                c.astChildren.foreach(push(_))
                setterCalls(ctx, c).flatMap(_.argument.filter(_.argumentIndex == 1).l).foreach {
                    v =>
                      crossed += v.id()
                      callbackMethod(v) match
                        // `setHtml((prev) => prev + chunk)`: what the updater returns
                        case Some(updater) =>
                            DataLinkBridge.returnedValues(updater).foreach(push(_))
                        case None => push(v)
                }
            // a derivation holds what its callback returns
            case c: Call if ReactiveBridge.isDerivationCall(c) =>
                ReactiveBridge.derivationCallback(c).foreach { cb =>
                  // only on the way to the first source: what `derived` reports
                  if found.isEmpty then derived = true
                  cb.ast.isReturn.astChildren.foreach {
                      case e: Expression if e.method.id() == cb.id() => push(e)
                      case _                                         =>
                  }
                }
            // `const draft = ref('')`, later `draft.value = event.data.html`: a ref holds what is
            // written to its `value` anywhere in the function that made it
            case c: Call if RefConstructors.contains(c.name) || c.name == "$state" =>
                c.astChildren.foreach(push(_))
                refWrites(c).foreach { v =>
                  crossed += v.id()
                  push(v)
                }
            // `obs.pipe(switchMap((sku) => this.api.forSku(sku)))`: what an operator emits is what
            // its callback returns
            case c: Call if JsValues.ValueOperators.contains(callName(c)) =>
                c.astChildren.foreach(push(_))
                c.argument.l.flatMap(callbacksIn(_)).foreach(cb =>
                    DataLinkBridge.returnedValues(cb).foreach(push(_))
                )
            case c: Call =>
                c.astChildren.foreach(push(_))
                // a call of a project function - one the frontend resolved, or a bridge did
                // (`this.reviewsApi.forSku(sku)` to the service method) - is what it returns
                if !c.name.startsWith("<operator>") then
                  (c._callOut.collect { case m: Method if !m.isExternal => m }.l ++
                      ctx.tagger.targetsOf(c)).distinctBy(_.id())
                      .filterNot(m => entered.contains(m.id()))
                      .foreach { m =>
                        entered.update(m.id(), c)
                        DataLinkBridge.returnedValues(m).foreach(push(_))
                      }
            case b: Block => b.astChildren.foreach(push(_))
            case _        =>
        end if
      end if
    end while
    val hops = at.toList.flatMap { a =>
        Iterator.iterate(prev.get(a.id()))(_.flatMap(n => prev.get(n.id()))).takeWhile(_.nonEmpty)
            .flatten.filter(n => crossed.contains(n.id())).toList
    }
    (found, derived && found.nonEmpty, at, hops, others.toList)
  end search
end MemberTaintBridge
