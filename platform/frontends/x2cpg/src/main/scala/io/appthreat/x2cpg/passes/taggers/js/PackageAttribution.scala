package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import JsShapes.*
import JsTags.*

/** Tags each sink the recognizers or the earlier tag passes found with the purl of the npm package
  * behind it, as the project's CycloneDX SBOM names that package. Reachables requires cdxgen's SBOM
  * in the project directory, and the SBOM owns package identity and versions; what this adds is the
  * code analysis that says which package a sink belongs to. A request sink - the part of a URL that
  * decides the target - carries the package of the request.
  *
  * The package is the one the callee is bound to: a named or default import (`import { redirect }
  * from 'next/navigation'`), a member of a module binding (`axios.get`, `DOMPurify.sanitize`), a
  * handle made from one (`pool = new pg.Pool()` -> `pool.query`), or - for Angular - the type a
  * member was injected as (`this.sanitizer` from `@angular/platform-browser`). Where none of those
  * names a package, the resolved callee name already carries one (`express:Response:send`). A
  * receiver whose type the project declares is no package's. A value a container hands back
  * (`useContext(Ctx)`, `inject(token)`) is not the container's package's either. A member read made
  * a sink (`resource.list`) is attributed through its base, by the same rules as a call receiver.
  * Node.js built-ins are no package, even where the SBOM has an npm namesake (`events`, `util`,
  * `buffer`): Node resolves those specifiers to the built-in. A sink attributed to one carries the
  * built-in's name (`node:fs`) and what it is about (`file-io`; `http`, `web`, `network` for
  * `http`; `database`, `sql` for `sqlite`) instead of a purl.
  *
  * Only sinks are attributed: a purl tag is itself a sink tag for reachables (`pkg.*`), so on a
  * source it would make the source a sink too.
  */
object PackageAttribution:

  private val SinkTags =
      Seq(OUTPUT, CODE_EXEC, HTTP_CLIENT, SSRF, "sql", "shell-exec", "file-io", "library-call")

  /** The Node.js built-ins, each with what a sink attributed to it is about. A built-in has no purl
    * \- it is in no SBOM - so these tags, with the module's own name (`node:fs`), are what says
    * which part of the platform a flow reaches. `framework` and `event` are deliberately absent:
    * they are reachables source tags, and a sink must not become a source.
    */
  private val NodeBuiltins: Map[String, Seq[String]] = Map(
    "fs"             -> Seq("file-io"),
    "path"           -> Seq("file-io"),
    "http"           -> Seq("http", "web", "network"),
    "https"          -> Seq("http", "web", "network", "ssl"),
    "http2"          -> Seq("http", "web", "network", "ssl"),
    "net"            -> Seq("network", "socket"),
    "dgram"          -> Seq("network", "socket"),
    "tls"            -> Seq("network", "ssl"),
    "dns"            -> Seq("network"),
    "url"            -> Seq("web", "parse"),
    "querystring"    -> Seq("web", "parse"),
    "child_process"  -> Seq("shell-exec"),
    "vm"             -> Seq("code-execution"),
    "worker_threads" -> Seq("concurrent"),
    "cluster"        -> Seq("concurrent"),
    "crypto"         -> Seq("crypto", "security"),
    "sqlite"         -> Seq("database", "sql"),
    "zlib"           -> Seq("stream"),
    "stream"         -> Seq("stream"),
    "readline"       -> Seq("stream"),
    "os"             -> Seq("system"),
    "process"        -> Seq("system"),
    "util"           -> Nil,
    "events"         -> Nil,
    "buffer"         -> Nil,
    "assert"         -> Nil,
    "timers"         -> Nil
  )

  /** `inherited` names the package of each call [[DependencyBoundary]] resolved through a class the
    * project derives from a package class, by call id: no binding or resolved name carries that
    * package, so it is the one thing this step cannot find itself.
    */
  def run(
    ctx: JsContext,
    typeOf: Expression => Option[JsTypeRef],
    inherited: Map[Long, String] = Map.empty
  ): Unit =
    // A sink call is attributed itself; a request sink is the part of the URL that decides the
    // target (`q` in `axios.get(q)`), attributed to the request it is passed to. A member read
    // made a sink is attributed through its base. A sink tagged by an earlier pass counts too:
    // EasyTagsPass's response and SDK sinks are in the graph, not in this run's memo.
    def taggedWith(names: Seq[String]): Set[Long] =
        ctx.tagger.taggedIds(names*).toSet ++
            ctx.cpg.tag.nameExact(names*)._taggedByIn.collect { case e: Expression => e.id() }
    val requestSinkIds = taggedWith(Seq(HTTP_CLIENT, SSRF))
    val sinkIds        = taggedWith(SinkTags)
    val attributed = sinkIds.iterator
        .flatMap(id => Option(ctx.cpg.graph.node(id)))
        .flatMap {
            case e: Expression if requestSinkIds.contains(e.id()) && requestOf(e).nonEmpty =>
                requestOf(e).map(request => packageOf(ctx, request, typeOf) -> e)
            case c: Call if c.name == Operators.fieldAccess =>
                fieldBase(c).map(base => packageOfBase(ctx, base, typeOf) -> c)
            case c: Call if !c.name.startsWith("<operator>") =>
                Some(packageOf(ctx, c, typeOf).orElse(inherited.get(c.id())) -> c)
            case _ => None
        }
    // The purl is the SBOM's: a package the SBOM has no component for (a path alias, a workspace
    // package) carries none, and one it has in several versions carries each, as cdxgen
    // attributes JavaScript usages to every component of the package.
    // A built-in is tagged with its name and what it is about instead.
    val bom = ctx.project.bomPurls
    attributed.foreach { (pkg, sink) =>
        pkg.foreach { p =>
            builtinOf(p) match
              case Some(module) =>
                  ctx.tagger.tag(Iterator(sink), (s"node:$module" +: NodeBuiltins(module))*)
              case None =>
                  bom.getOrElse(p, Nil).foreach(purl => ctx.tagger.tag(Iterator(sink), purl))
        }
    }
  end run

  private val UrlOperators = Set(
    Operators.addition,
    Operators.formatString,
    "<operator>.formattedValue",
    Operators.conditional,
    Operators.logicalOr
  )

  /** The call a URL part is an argument of, through the operators that build the URL. */
  private def requestOf(e: Expression): Option[Call] =
      e.astParent match
        case c: Call if UrlOperators.contains(c.name)                            => requestOf(c)
        case c: Call if !c.name.startsWith("<operator>") && e.argumentIndex >= 1 => Some(c)
        case _                                                                   => None

  /** The built-in a package name is (`fs`, `node:fs`), if it is one. */
  private def builtinOf(pkg: String): Option[String] =
      Some(pkg.stripPrefix("node:")).filter(NodeBuiltins.contains)

  /** The exports that hand back a value somebody else put in: a context or injection lookup, state
    * held for the component, data a route or a store gives out. A method called on such a value
    * belongs to whatever made the value, so the package of the export says nothing about it. What
    * the same packages make themselves (`useNavigate()`, `useRouter()`, `writable()`) is not here.
    */
  private val ContainerExports: Map[String, Set[String]] =
    val hooks = Set("useContext", "useRef", "useState", "useReducer", "useMemo")
    Map(
      "react"  -> (hooks ++ Set("use", "useDeferredValue", "useOptimistic", "useActionState")),
      "preact" -> hooks,
      "vue" -> Set(
        "inject",
        "ref",
        "shallowRef",
        "reactive",
        "shallowReactive",
        "readonly",
        "computed",
        "customRef",
        "toRef",
        "toRefs",
        "useTemplateRef"
      ),
      "svelte"           -> Set("getContext", "getAllContexts", "get"),
      "solid-js"         -> Set("useContext", "createMemo", "createStore", "createMutable"),
      "@angular/core"    -> Set("inject"),
      "react-redux"      -> Set("useSelector"),
      "react-router"     -> RouterData,
      "react-router-dom" -> RouterData
    )
  end ContainerExports

  private lazy val RouterData =
      Set("useLoaderData", "useRouteLoaderData", "useActionData", "useOutletContext")

  private def isContainerExport(module: String, exported: String): Boolean =
      ContainerExports.get(module).orElse(
        JsModules.packageOf(module).flatMap(ContainerExports.get)
      ).exists(_.contains(exported))

  /** Whether the value of `e` came out of a container: the export call behind it, through member
    * and element reads, assertions, temporaries and single assignments.
    */
  private def fromContainer(ctx: JsContext, file: String, e: Expression, depth: Int = 6): Boolean =
    def exportCalled(c: Call): Boolean =
        c.receiver.headOption.flatMap(memberPath) match
          case Some(List(local)) =>
              ctx.modules.resolve(file, local).exists(i =>
                  i.kind == ImportKind.Named && i.packageName.isDefined &&
                      isContainerExport(i.module, i.imported)
              )
          case Some(List(namespace, exported)) =>
              ctx.modules.resolve(file, namespace).exists(i =>
                  i.kind != ImportKind.Named && i.packageName.isDefined &&
                      isContainerExport(i.module, exported)
              )
          case _ => false
    depth > 0 && (JsValues.origin(e) match
      case c: Call if Reads.contains(c.name) =>
          c.argumentOption(1).exists(fromContainer(ctx, file, _, depth - 1))
      case c: Call if c.name == Operators.cast =>
          c.argument.l.lastOption.exists(fromContainer(ctx, file, _, depth - 1))
      case c: Call => exportCalled(c)
      case _       => false
    )
  end fromContainer

  private val Reads = Set(
    Operators.fieldAccess,
    Operators.indexAccess,
    "<operator>.notNullAssert",
    "<operator>.await"
  )

  private[js] def packageOf(
    ctx: JsContext,
    call: Call,
    typeOf: Expression => Option[JsTypeRef]
  ): Option[String] =
      rxjsNext(ctx, call, typeOf).orElse(boundPackageOf(ctx, call, typeOf))

  /** `next` is rxjs's where no binding says so: on the subscriber that `new Observable((o) => ...)`
    * hands its callback, and on a subject that an injected class of the project holds in a field
    * (`this.notes.chosen.next(id)`).
    */
  private def rxjsNext(
    ctx: JsContext,
    call: Call,
    typeOf: Expression => Option[JsTypeRef]
  ): Option[String] =
      if call.name != "next" then None
      else
        receiverOf(call).flatMap {
            case id: Identifier if id.name != "this" =>
                Option.when(isSubscriber(ctx, id))("rxjs")
            case fa: Call if fa.name == Operators.fieldAccess =>
                packageOfMember(ctx, fa, typeOf).filter(_ == "rxjs")
            case _ => None
        }

  /** Whether `id` is the parameter of a callback given to rxjs's `Observable`, read in the callback
    * or in a function nested in it.
    */
  private def isSubscriber(ctx: JsContext, id: Identifier): Boolean =
    val segments = id.method.fullName.split(':')
    (segments.length to 1 by -1).iterator
        .flatMap(n => JsIndexes.methodByFullName(id.graph, segments.take(n).mkString(":")))
        .find(m =>
            m.parameter.nameExact(id.name).nonEmpty ||
                JsIndexes.assignedValues(m, id.name).nonEmpty
        )
        .filter(m => firstParam(m).exists(_.name == id.name))
        .exists(m =>
            JsIndexes.methodRefsTo(m).exists(_.astParent match
              case c: Call => constructsObservable(ctx, c)
              case _       => false
            )
        )

  private val Constructed = """^new\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)""".r

  /** `new Observable(cb)` or `Observable.create(cb)`, with `Observable` imported from rxjs. */
  private def constructsObservable(ctx: JsContext, c: Call): Boolean =
    val path = Constructed.findFirstMatchIn(c.code).map(_.group(1).split('.').toList).orElse(
      Option.when(c.name == "create")(c).flatMap(receiverOf).flatMap(memberPath)
    )
    val file = c.method.filename
    path.exists {
        case List(local) =>
            ctx.modules.resolve(file, local).exists(i =>
                i.imported == "Observable" && i.packageName.contains("rxjs")
            )
        case List(namespace, "Observable") =>
            ctx.modules.resolve(file, namespace).exists(_.packageName.contains("rxjs"))
        case _ => false
    }

  /** The package of `x.field`, where `x` is of a class of the project: of the type the class
    * declares the field with, or of what it assigns to it.
    */
  private def packageOfMember(
    ctx: JsContext,
    access: Call,
    typeOf: Expression => Option[JsTypeRef]
  ): Option[String] =
      for
        base  <- fieldBase(access)
        field <- fieldName(access)
        owner <- typeOf(base).filter(_.isProject)
        td <- ctx.cpg.typeDecl.nameExact(owner.name).internal.l match
          case List(one) => Some(one)
          case _         => None
        pkg <- ctx.types.memberTypes(td).get(field).flatMap(_.pkg).orElse(
          ctx.memberWrites
              .collect { case (t, name, v: Expression) if t.id() == td.id() && name == field => v }
              .iterator
              .flatMap(handlePackage(ctx, td.filename, _))
              .nextOption()
        )
      yield pkg

  private def boundPackageOf(
    ctx: JsContext,
    call: Call,
    typeOf: Expression => Option[JsTypeRef]
  ): Option[String] =
    val file = call.method.filename
    def binding(local: String): Option[String] =
        ctx.modules.resolve(file, local).flatMap(_.packageName)
    val receiverType = receiverOf(call).flatMap(typeOf)
    // a type the project declares is never a package
    def ofReceiver: Option[String] = receiverOf(call).flatMap { r =>
        receiverType match
          case Some(t) if t.isProject => None
          case t                      => t.flatMap(_.pkg).orElse(handlePackage(ctx, file, r))
    }
    val callee = call.receiver.headOption.flatMap(memberPath)
    val fromReceiver = callee match
      // `redirect(url)`, `exec(cmd)`, `$(html)`
      case Some(List(local)) => binding(local)
      // `axios.get(url)`, `DOMPurify.sanitize(x)`, `this.sanitizer.bypassSecurityTrustHtml(x)`
      case Some(path) if path.size >= 2 =>
          binding(path.head).filterNot(_ => path.head == "this").orElse(ofReceiver)
      // a call receiver (`inject(Router).parseUrl(x)`): the package is the receiver type's
      case _ => ofReceiver
    // a receiver of a project type stays unattributed even when the resolved callee name carries
    // the package that produced it
    if receiverType.exists(_.isProject) && fromReceiver.isEmpty then None
    else fromReceiver.orElse(packageOfResolvedName(ctx, call))
  end boundPackageOf

  /** The package behind a member read made a sink (`resource.list`): its base, by the same rules as
    * a call receiver - the binding the base's root name is imported as, the type it is declared
    * with, or the import a handle was made from.
    */
  private def packageOfBase(
    ctx: JsContext,
    base: Expression,
    typeOf: Expression => Option[JsTypeRef]
  ): Option[String] =
    val file = base.method.filename
    val root = memberPath(base).flatMap(_.headOption).filterNot(_ == "this")
    root.flatMap(local => ctx.modules.resolve(file, local).flatMap(_.packageName))
        .orElse(typeOf(base) match
          case Some(t) if t.isProject => None
          case t                      => t.flatMap(_.pkg).orElse(handlePackage(ctx, file, base))
        )

  /** The package a resolved callee name already carries: `express:Response:send` is a call on
    * express's Response, `marked:parse` a call of marked's parse, `express` a call of the module
    * itself. The module part can itself contain `:` (`node:fs`) and `/` (`@angular/common/http`),
    * so the prefix is matched against the module specifiers this project imports - longest first -
    * rather than split at a separator. A built-in the file never imports still names no package. A
    * method named through a container's result (`react:useContext:<returnValue>:set`) names the
    * container, not the owner of the method.
    */
  private def packageOfResolvedName(ctx: JsContext, call: Call): Option[String] =
    val name = call.methodFullName
    if name.isEmpty || name.startsWith("<") || name.contains("::program") then None
    else
      ctx.modules.modulesLongestFirst
          .find(m => name == m || name.startsWith(m + ":"))
          .filterNot { m =>
            // the segments that name the owner: before the member, or before the returned value
            val path = name.drop(m.length + 1).split(':')
            val owner = path.indexOf("<returnValue>") match
              case -1 => path.dropRight(1)
              case i  => path.take(i)
            receiverOf(call).isDefined && owner.exists(isContainerExport(m, _))
          }
          .flatMap(JsModules.packageOf)

  /** The package a handle was made from: `new pg.Pool()`, `axios.create()`, `$('#x')`. A value out
    * of a container is no handle of the container's package.
    */
  private def handlePackage(ctx: JsContext, file: String, receiver: Expression): Option[String] =
    def rootBinding(e: Expression, depth: Int): Option[String] =
        if depth <= 0 then None
        else
          JsValues.origin(e) match
            case id: Identifier => ctx.modules.resolve(file, id.name).flatMap(_.packageName)
            case c: Call if c.name == Operators.fieldAccess =>
                fieldBase(c).flatMap(rootBinding(_, depth - 1))
            case c: Call =>
                c.receiver.headOption.flatMap(memberPath).flatMap(_.headOption)
                    .flatMap(local => ctx.modules.resolve(file, local).flatMap(_.packageName))
                    .orElse {
                        // `new pg.Pool()` is a block around the constructor call
                        val ctor = c.code.stripPrefix("new ").takeWhile(ch =>
                            ch.isLetterOrDigit || ch == '_' || ch == '$'
                        )
                        ctx.modules.resolve(file, ctor).flatMap(_.packageName)
                    }
            case b: Block =>
                val ctor = b.code.stripPrefix("new ").takeWhile(ch =>
                    ch.isLetterOrDigit || ch == '_' || ch == '$'
                )
                ctx.modules.resolve(file, ctor).flatMap(_.packageName)
            case _ => None
    if fromContainer(ctx, file, receiver) then None else rootBinding(receiver, 4)
  end handlePackage
end PackageAttribution
