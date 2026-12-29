package io.appthreat.x2cpg.passes.taggers.js

import io.appthreat.x2cpg.passes.taggers.TypeLineage

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import overflowdb.BatchedUpdate.DiffGraphBuilder

import scala.collection.mutable

/** Tag vocabulary of the JavaScript framework recognizers. The names are the pipeline-wide contract
  * read by atom's reachables (`DEFAULT_SOURCE_TAGS` / `DEFAULT_SINK_TAGS`); the category tags
  * (`xss`, `redirect`, ...) ride along on a sink so that a sanitiser declaring the same category
  * (`sanitizer-xss`) neutralises exactly the flows it protects.
  */
object JsTags:
  // Sources
  val INPUT: String   = "framework-input"
  val INGRESS: String = "service-ingress"
  // Entry points
  val ROUTE: String = "framework-route"

  /** A route's data function (`load`, a loader, a form action): an entrypoint whose return value
    * goes to the page that renders it, not out as the response - no sink.
    */
  val DATA: String = "framework-data"
  // Sinks
  val OUTPUT: String      = "framework-output"
  val CODE_EXEC: String   = "code-execution"
  val HTTP_CLIENT: String = "http-client"
  val SSRF: String        = "ssrf"
  // Sink categories
  val XSS: String      = "xss"
  val REDIRECT: String = "redirect"
  // Neutralisers
  val SANITIZER: String                      = "sanitizer"
  def sanitizerFor(category: String): String = s"sanitizer-$category"

  /** A call that returns a boolean or a number about its arguments (`allow.has(x)`,
    * `url.startsWith('/')`, `Number.isFinite(n)`): a value that comes OUT of it carries nothing to
    * inject. Unlike a sanitiser, its arguments go on unchanged, so only a flow through the call's
    * result is neutralised.
    */
  val PREDICATE: String = "predicate"

  /** True for a node this run or an earlier pass tagged as neutralising: a sanitising or predicate
    * call, or a read a guard has validated.
    */
  def neutralises(tagger: JsTagger, c: StoredNode): Boolean =
      tagger.has(c.id(), SANITIZER) || tagger.has(c.id(), PREDICATE) ||
          c.tag.name.exists(n => n == SANITIZER || n == PREDICATE)

  /** Raw HTML reaching the DOM. */
  val HtmlSink: Seq[String] = Seq(OUTPUT, XSS)

  /** A URL the browser navigates to (open redirect, and `javascript:` execution). */
  val NavigationSink: Seq[String] = Seq(OUTPUT, REDIRECT)

  /** A string the JavaScript engine evaluates. */
  val CodeSink: Seq[String] = Seq(CODE_EXEC)

  /** A request whose target the caller does not fix. */
  val RequestSink: Seq[String] = Seq(HTTP_CLIENT)
end JsTags

/** Emits tags, at most once per (node, tag) across every recognizer of one run.
  *
  * The recognizers reach the same node from several angles - a component's props are tagged as a
  * routed handler and as a component, a `fetch` both as a request and as remote data - and a
  * duplicate TAG node surfaces as a duplicate tag in downstream output. The memo is supplied by the
  * caller so that a pass running other taggers first (ChennaiTagsPass) shares it.
  */
final class JsTagger(
  dstGraph: DiffGraphBuilder,
  memo: mutable.HashSet[(Long, String)] = mutable.HashSet.empty
):
  def tag[T <: StoredNode](nodes: IterableOnce[T], names: String*): Unit =
      nodes.iterator.foreach { node =>
          names.foreach { name =>
              if memo.add((node.id(), name)) then
                Iterator(node).newTagNode(name).store()(using dstGraph)
          }
      }

  /** Resolves a call the frontend left unresolved to the method it calls, with the CALL edge and
    * full name the dataflow engine follows into the callee. Only for a call with no callee yet.
    */
  def resolveCall(call: Call, method: Method): Unit =
      if memo.add((call.id(), s"<call>${method.id()}")) then
        resolutions.update(method.id(), call :: resolutions.getOrElse(method.id(), Nil))
        targets.update(call.id(), method :: targets.getOrElse(call.id(), Nil))
        dstGraph.addEdge(call, method, io.shiftleft.codepropertygraph.generated.EdgeTypes.CALL)
        dstGraph.setNodeProperty(
          call,
          io.shiftleft.codepropertygraph.generated.PropertyNames.METHOD_FULL_NAME,
          method.fullName
        )

  /** Where the value behind a bridged node came from, by node id: `src/middleware.ts#14`. */
  private val origins = mutable.HashMap.empty[Long, Set[String]]

  /** Sources that only a form reading beyond the `subscribe` of its `valueChanges` finds, and what
    * a bridge carries them to. The call of a derivation is treated differently for them.
    */
  private val formValues = mutable.HashSet.empty[Long]

  def tagFormValue[T <: StoredNode](nodes: IterableOnce[T]): Unit =
      nodes.iterator.foreach { n =>
        tag(Iterator(n), JsTags.INPUT)
        formValues += n.id()
      }

  def isFormValue(node: StoredNode): Boolean = formValues.contains(node.id())

  /** Tags `nodes` as a source of kind `name` that a bridge carried there from `from` - the value
    * the bridge read (`context.locals.banner = <value>`, `this.id = <value>`) and the node the
    * source was found at behind it. A node that was itself bridged contributes where its own value
    * came from as well as where it is, so the places name the whole way the value went. Each node
    * also gets a `via:<file>#<line>` tag per place, so a reported flow that starts at a bridged
    * read says where its value came from.
    */
  def tagVia[T <: StoredNode](nodes: IterableOnce[T], name: String, from: StoredNode*): Unit =
    val where = from.flatMap(n =>
        origins.getOrElse(n.id(), Set.empty) ++ JsTagger.locationOf(n).toSet
    ).toSet
    nodes.iterator.foreach { n =>
      tag(Iterator(n), name)
      // the first place is where the source was found
      if from.headOption.exists(isFormValue) then formValues += n.id()
      origins.update(n.id(), origins.getOrElse(n.id(), Set.empty) ++ where)
      where.foreach(w => tag(Iterator(n), s"via:$w"))
    }

  /** Call sites resolved to a method this run. The CALL edge lands in the graph only when the pass
    * ends, so a same-run reader (a bridge deciding what a parameter carries) consults this.
    */
  val resolutions: mutable.HashMap[Long, List[Call]] = mutable.HashMap.empty

  def callSitesOf(method: Method): List[Call] = resolutions.getOrElse(method.id(), Nil)

  private val targets = mutable.HashMap.empty[Long, List[Method]]

  /** The methods this run resolved a call to. */
  def targetsOf(call: Call): List[Method] = targets.getOrElse(call.id(), Nil)

  /** Ids of the nodes this run tagged with any of `names`. */
  def taggedIds(names: String*): Iterator[Long] =
      memo.iterator.collect { case (id, n) if names.contains(n) => id }

  private[js] def graphBuilder: DiffGraphBuilder = dstGraph

  /** True when this run has tagged the node with `name`. */
  def has(nodeId: Long, name: String): Boolean = memo.contains((nodeId, name))

  def tagPair[T <: StoredNode](node: T, name: String, value: String): Unit =
      if memo.add((node.id(), s"$name=$value")) then
        Iterator(node).newTagNodePair(name, value).store()(using dstGraph)
end JsTagger

object JsTagger:
  /** `file#line` of a node, for provenance. */
  def locationOf(n: StoredNode): Option[String] =
      n match
        case p: MethodParameterIn => p.lineNumber.map(l => s"${p.method.filename}#$l")
        case c: CfgNode           => c.lineNumber.map(l => s"${c.method.filename}#$l")
        case m: Member            => m.lineNumber.map(l => s"${m.typeDecl.filename}#$l")
        case _                    => None

/** How an ESM specifier bound its local name. */
enum ImportKind:
  case Named, Default, Namespace, Require, SideEffect

/** One local binding created by an import in one file.
  *
  * @param module
  *   the module specifier as written (`@angular/core`, `./feedback.service`).
  * @param imported
  *   the exported name the binding refers to; for a default or namespace import, and for a
  *   `require`, the local name (that is how the frontend records them).
  */
final case class JsImport(
  file: String,
  local: String,
  module: String,
  imported: String,
  kind: ImportKind
):
  /** The npm package the specifier names (`@scope/pkg/sub` -> `@scope/pkg`), or None for a relative
    * or absolute path.
    */
  lazy val packageName: Option[String] =
    JsStats.computed("packageOf")
    JsModules.packageOf(module)

/** The imports of a graph, indexed by file and by package.
  *
  * The frontend lowers an ESM import to `"<module>:<name>"` with `importedAs` the local name - the
  * exported name for a named import, the local name for a default or namespace one - and a
  * `require(...)` to the bare specifier. Telling a named import from a default/namespace one needs
  * the declaration's code, which the IMPORT node keeps.
  */
final class JsModules(cpg: Cpg):

  /** An aliased specifier that names a project file (`@/lib/db`, `~/components/Card`) is recorded
    * as the relative specifier it stands for, so it is the project's module, not a package.
    */
  private lazy val aliases = JsPathAliases(cpg)

  /** A specifier as `file` writes it, with a path alias turned into the relative specifier it
    * stands for.
    */
  def specifierFor(file: String, written: String): String =
      if written.startsWith(".") then written
      else
        aliases.resolve(file, written).map(aliases.relativeSpecifier(file, _)).getOrElse(written)

  val imports: Seq[JsImport] =
      cpg.imports.l.flatMap { imp =>
        val entity = imp.importedEntity.getOrElse("")
        // a destructured `require` names the property it binds: `execSync: shell`, `exec = noop`
        val local = JsModules.boundName(imp.importedAs.getOrElse(""))
        val file  = Iterator(imp).call.file.name.headOption.getOrElse("")
        if entity.isEmpty then None
        else
          val (written, specifier) = JsModules.splitEntity(entity)
          // `const { exec } = require('child_process')` binds one export, like a named import
          val name =
              if specifier.isEmpty then JsModules.requiredName(imp.code, local) else specifier
          val module = specifierFor(file, written)
          val kind =
              // `import 'reflect-metadata'` binds nothing; `const axios = require('axios')` binds
              // the whole module, under the package's own name
              if specifier.isEmpty && name.nonEmpty then ImportKind.Named
              else if name.isEmpty then
                if local.isEmpty || imp.code.trim.startsWith("import") then ImportKind.SideEffect
                else ImportKind.Require
              else JsModules.kindOf(imp.code, local)
          Some(JsImport(file, if local.nonEmpty then local else name, module, name, kind))
      }.distinct

  private val byFile: Map[String, Seq[JsImport]] = imports.groupBy(_.file)

  /** Each file's imports by package name: a bundle has many imports of few packages. */
  private lazy val byFilePackage: Map[String, Map[String, Seq[JsImport]]] =
      byFile.view.mapValues(_.flatMap(i => i.packageName.map(_ -> i)).groupMap(_._1)(_._2)).toMap

  /** Each file's imports by local name; the first import of a name wins, as `find` would. */
  private lazy val byFileLocal: Map[String, Map[String, JsImport]] =
      byFile.view.mapValues(_.reverseIterator.map(i => i.local -> i).toMap).toMap

  /** What one file binds from one package: the locals bound to the whole module, and the locals
    * bound to each exported name. One answer for `moduleBindingsOf` and `localNamesOf`.
    */
  private final case class PackageBindings(
    module: Set[String],
    named: Map[String, Set[String]],
    namedLocals: Set[String]
  )

  private val NoBindings = PackageBindings(Set.empty, Map.empty, Set.empty)

  // per graph: a JsModules is built once per JsContext. Callers may run in parallel.
  private val bindingsMemo =
      new java.util.concurrent.ConcurrentHashMap[(String, String), PackageBindings]()

  private val filesMemo =
      new java.util.concurrent.ConcurrentHashMap[Seq[String], Set[String]]()

  private def bindingsOf(file: String, pkg: String): PackageBindings =
      bindingsMemo.computeIfAbsent(
        (file, pkg),
        _ =>
          JsStats.computed("importFilter")
          val byPackage = byFilePackage.getOrElse(file, Map.empty)
          JsStats.visited("importFilter", byPackage.size)
          val matching =
              byPackage.iterator.filter((p, _) => JsModules.packageMatches(p, pkg))
                  .flatMap(_._2).toSeq
          if matching.isEmpty then NoBindings
          else
            PackageBindings(
              matching.filter(i => i.kind != ImportKind.Named && i.kind != ImportKind.SideEffect)
                  .map(_.local).toSet,
              matching.filter(_.kind == ImportKind.Named).groupMap(_.imported)(_.local)
                  .view.mapValues(_.toSet).toMap,
              matching.filter(_.kind == ImportKind.Named).map(_.local).toSet
            )
      )

  /** Every module specifier imported anywhere in the graph, longest first. */
  lazy val modulesLongestFirst: Seq[String] = imports.map(_.module).distinct.sortBy(-_.length)

  /** Every npm package imported anywhere in the graph. */
  val packages: Set[String] = imports.flatMap(_.packageName).toSet

  /** True when any file imports one of the packages, or a subpath of one (`@angular` matches every
    * `@angular/...` package, `next` matches `next/navigation`).
    */
  def uses(pkgs: String*): Boolean =
      packages.exists(p => pkgs.exists(q => JsModules.packageMatches(p, q)))

  def importsOf(file: String): Seq[JsImport] =
    val imps = byFile.getOrElse(file, Nil)
    JsStats.visited("importsOf", imps.size)
    imps

  /** The binding a local name refers to in a file, if it came from an import. */
  def resolve(file: String, local: String): Option[JsImport] =
      byFileLocal.get(file).flatMap(_.get(local))

  /** Local names bound in a file to `exported` of a module matching `pkg`. Covers renamed imports
    * (`import { input as field }`).
    */
  def localNamesOf(file: String, pkg: String, exported: String): Set[String] =
      bindingsOf(file, pkg).named.getOrElse(exported, Set.empty)

  /** Local names bound in a file to any named export of a module matching `pkg`. */
  def namedLocalsOf(file: String, pkg: String): Set[String] =
      bindingsOf(file, pkg).namedLocals

  /** Local names bound in a file to the whole module - a default, namespace or `require` binding.
    */
  def moduleBindingsOf(file: String, pkg: String): Set[String] =
      bindingsOf(file, pkg).module

  /** `(file, local)` for each local bound to one of `exported` of a package matching one of `pkgs`,
    * under whatever name the file gave it: `import { exec as run }` and `const { exec: run } =
    * require(...)` bind `run`.
    */
  def namedBindings(pkgs: Seq[String], exported: Set[String]): Set[(String, String)] =
      imports
          .filter(i =>
              i.kind == ImportKind.Named && exported.contains(i.imported) &&
                  i.packageName.exists(p => pkgs.exists(JsModules.packageMatches(p, _)))
          )
          .map(i => (i.file, i.local))
          .toSet

  /** Direct calls `local(...)` of one of `exported` of a package matching one of `pkgs`, renamed or
    * not.
    */
  def namedImportCalls(pkgs: Seq[String], exported: Set[String]): Iterator[Call] =
    val bound = namedBindings(pkgs, exported)
    if bound.isEmpty then Iterator.empty
    else
      cpg.call.filter(c =>
          bound.contains((c.method.filename, c.name)) &&
              c.receiver.headOption.flatMap(JsShapes.memberPath).contains(List(c.name))
      )

  /** Files that import from a package matching one of `pkgs`. */
  def filesImporting(pkgs: String*): Set[String] =
      filesMemo.computeIfAbsent(
        pkgs,
        _ =>
          JsStats.computed("filesImporting")
          imports
              .filter(i => i.packageName.exists(p => pkgs.exists(JsModules.packageMatches(p, _))))
              .map(_.file)
              .toSet
      )

  private lazy val modulesByFile: Map[String, Set[String]] =
      byFile.view.mapValues(_.map(_.module).toSet).toMap

  /** True when `file` imports one of the module specifiers exactly as written. */
  def importsModule(file: String, modules: String*): Boolean =
      modulesByFile.get(file).exists(ms => modules.exists(ms.contains))

  /** True when `file` imports from a package matching one of `pkgs`. */
  def importsAny(file: String, pkgs: Seq[String]): Boolean = filesImporting(pkgs*).contains(file)

  /** `importsAny` as a recognizer's per-call gate. The calls that pass it are counted as
    * `gate.<kind>`, so tests can see that calls in other files do no further work.
    */
  private[js] def gate(file: String, pkgs: Seq[String], kind: String): Boolean =
    val passes = importsAny(file, pkgs)
    if passes then JsStats.visited(s"gate.$kind")
    passes
end JsModules

object JsModules:

  /** A specifier without the query or fragment a loader reads after the path: `./x.js?raw#a` is
    * `./x.js`. A leading `#` introduces a subpath of the package's own `imports` field and stays.
    */
  def specifierPath(specifier: String): String =
    val from = if specifier.startsWith("#") then 1 else 0
    val end  = specifier.indexWhere(c => c == '?' || c == '#', from)
    if end < 0 then specifier else specifier.take(end)

  /** A relative specifier made a project path: `../keys` from `/app/src/views/A.vue` is
    * `/app/src/keys`. Two importers of one module get one path, whatever query they add. A package
    * specifier is returned as written.
    */
  def resolveRelative(fromFile: String, module: String): String =
      if !module.startsWith(".") then module
      else
        val dir      = fromFile.substring(0, math.max(fromFile.lastIndexOf('/'), 0))
        val resolved = scala.collection.mutable.ArrayBuffer.empty[String]
        (dir.split("/").toSeq ++ specifierPath(module).split("/").toSeq).filter(_.nonEmpty).foreach {
            case "."  =>
            case ".." => if resolved.nonEmpty then resolved.dropRightInPlace(1)
            case part => resolved += part
        }
        resolved.mkString(if fromFile.startsWith("/") then "/" else "", "/", "")

  /** TypeScript writes the extension of the emitted file in a specifier (`./enc.js` for `enc.ts`),
    * as Node's ES modules require.
    */
  private val SourceExtensionsOf = List(
    ".js"  -> List(".ts", ".tsx", ".d.ts"),
    ".jsx" -> List(".tsx"),
    ".mjs" -> List(".mts", ".d.mts"),
    ".cjs" -> List(".cts", ".d.cts")
  )

  /** The extensions a specifier may leave out, sources before the files compiled from them. */
  private val OmittedExtensions = List(
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".vue",
    ".svelte",
    ".astro",
    ".gjs",
    ".gts",
    ".d.ts"
  )

  /** The project file a module path names (`src/lib/enc.js` -> `src/lib/enc.ts`): the file of the
    * written name, else the source a JavaScript extension stands for, else the path with an
    * extension, else the `index` file of the directory.
    */
  def moduleFile(path: String, isFile: String => Boolean): Option[String] =
    def fromSources = SourceExtensionsOf.iterator.filter((ext, _) => path.endsWith(ext))
        .flatMap((ext, sources) => sources.map(path.dropRight(ext.length) + _))
    def withExtension = OmittedExtensions.iterator.map(path + _)
    def index =
      val stem = if path.isEmpty then "index" else s"${path.stripSuffix("/")}/index"
      OmittedExtensions.iterator.map(stem + _)
    (Iterator(path) ++ fromSources ++ withExtension ++ index).find(isFile)

  /** `path` without a JavaScript extension, for matching it against file names by prefix. */
  def withoutScriptExtension(path: String): String =
      path.replaceFirst("\\.[cm]?jsx?$", "")

  /** `@angular/core:inject` -> (`@angular/core`, `inject`); `vue` -> (`vue`, ""). A Windows drive
    * letter or a URL scheme is not a separator, so only the LAST colon counts, and only when what
    * follows it is an identifier.
    */
  def splitEntity(entity: String): (String, String) =
    val idx = entity.lastIndexOf(':')
    if idx <= 0 then (entity, "")
    else
      val name = entity.substring(idx + 1)
      if name.nonEmpty && name.forall(c => c.isLetterOrDigit || c == '_' || c == '$') then
        (entity.substring(0, idx), name)
      else (entity, "")

  /** The modules `require("module").builtinModules` lists on Node 24 (internal `_`-prefixed ones
    * left out), by the name before any subpath. A specifier with one of these names is the built-in
    * even where an npm package shares it (`events`, `buffer`, `util`), because Node resolves it
    * before `node_modules`.
    */
  private val NodeBuiltinNames: Set[String] = Set(
    "assert",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "domain",
    "events",
    "fs",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "string_decoder",
    "sys",
    "timers",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib"
  )

  /** True for a Node built-in specifier or package name: `fs`, `fs/promises`, `node:test`. */
  private[appthreat] def isNodeBuiltin(specifier: String): Boolean =
      specifier.startsWith("node:") || NodeBuiltinNames.contains(specifier.takeWhile(_ != '/'))

  def packageOf(module: String): Option[String] =
      if module.isEmpty || module.contains("::program") || module.startsWith(".") ||
        module.startsWith("/") || module.startsWith("#") || module.startsWith("~") ||
        module.startsWith("$")
      then
        // `#imports`/`#app` (Nuxt), `~/x` and `$lib`/`$app` (SvelteKit) are aliases, not packages,
        // but `$app/*` and `#app` name framework modules the recognizers care about; they are
        // reported as their own pseudo-packages.
        if module.startsWith("$app/") || module == "#imports" || module.startsWith("#app") then
          Some(module.takeWhile(_ != '/'))
        else None
      else
        val parts = module.split('/')
        // `@/lib/db` and `@components/x` are path aliases (tsconfig `paths`), not scoped packages
        if module.startsWith("@") && parts.length >= 2 && parts(0).length > 1 then
          Some(s"${parts(0)}/${parts(1)}")
        else if module.startsWith("@") then None
        else Some(parts(0).stripPrefix("node:"))

  /** `@angular/core` matches `@angular`; `react-router-dom` matches `react-router-dom` only; `next`
    * matches `next` (the package `next/navigation` resolves to).
    */
  def packageMatches(pkg: String, wanted: String): Boolean =
      pkg == wanted ||
          (pkg.length > wanted.length && pkg.charAt(wanted.length) == '/' && pkg.startsWith(wanted))

  private val BraceContent = "\\{([^}]*)\\}".r

  private val RequireDestructuring = "^\\s*\\{([^{}]*)\\}\\s*=\\s*require\\(".r

  /** The export a destructured `require` binds to `local`: `{ exec } = require(...)` gives `exec`,
    * `{ get: fetchIt } = require(...)` gives `get` for `fetchIt`. Empty for any other binding.
    */
  def requiredName(code: String, local: String): String =
      RequireDestructuring
          .findFirstMatchIn(code)
          .flatMap(m =>
              m.group(1).split(',').map(_.trim).collectFirst {
                  case spec if boundName(spec) == local =>
                      spec.takeWhile(c => c != ':' && c != '=').trim
              }
          )
          .getOrElse("")

  /** The local a destructuring property binds: `execSync: shell` -> `shell`, `exec = noop` ->
    * `exec`, `exec` -> `exec`.
    */
  def boundName(spec: String): String =
      spec.substring(spec.lastIndexOf(':') + 1).takeWhile(_ != '=').trim

  def kindOf(code: String, local: String): ImportKind =
    val named = BraceContent
        .findFirstMatchIn(code)
        .exists(m =>
            m.group(1).split(',').map(_.trim).exists { spec =>
              val parts = spec.split("\\s+as\\s+").map(_.trim.stripPrefix("type "))
              parts.lastOption.contains(local)
            }
        )
    if named then ImportKind.Named
    else if code.contains("* as") then ImportKind.Namespace
    else ImportKind.Default
end JsModules

/** What the project's manifests declare: the dependencies of every `package.json` outside
  * `node_modules`. Frameworks that auto-import their APIs (Nuxt, Nitro, SvelteKit's `$app`) leave
  * no import to gate on, so the manifest is the evidence that the framework is there.
  */
final class JsProject(cpg: Cpg):
  private val DependencyKeys =
      Seq("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")

  val dependencies: Map[String, String] =
      cpg.configFile.l
          .filter(f =>
              (f.name == "package.json" || f.name.endsWith("/package.json") ||
                  f.name.endsWith("\\package.json")) && !f.name.contains("node_modules")
          )
          .flatMap(f => io.circe.parser.parse(f.content).toOption)
          .flatMap { json =>
              DependencyKeys.flatMap(k =>
                  json.hcursor.downField(k).as[Map[String, io.circe.Json]].toOption.toList
                      .flatMap(_.toList.map((name, v) => name -> v.asString.getOrElse("")))
              )
          }
          .toMap

  /** The npm components of the project's CycloneDX SBOM by package name, each with the purls the
    * SBOM gives it (one per version). Reachables requires cdxgen's SBOM, in the project directory
    * or given to atom (`--bom-file`, `--bom-dir`); it is read the way
    * [[io.appthreat.x2cpg.passes.taggers.CdxPass]] finds it, and the purls are kept exactly as
    * written so that cdxgen matches them to its components. Without an SBOM this is empty and no
    * sink carries a purl.
    */
  lazy val bomPurls: Map[String, Seq[String]] =
    def purlsOf(components: Vector[io.circe.Json]): Vector[String] =
        components.flatMap { c =>
            c.hcursor.downField("purl").as[String].toOption.toVector ++
                purlsOf(c.hcursor.downField("components").as[Vector[io.circe.Json]].getOrElse(
                  Vector.empty
                ))
        }
    io.appthreat.x2cpg.passes.taggers.BomFiles.contents(cpg)
        .flatMap(io.circe.parser.parse(_).toOption)
        .flatMap(json =>
            purlsOf(json.hcursor.downField("components").as[Vector[io.circe.Json]].getOrElse(
              Vector.empty
            ))
        )
        .distinct
        .flatMap(purl => JsProject.npmPackageOf(purl).map(_ -> purl))
        .groupMap(_._1)(_._2)

  /** The major version a dependency's range pins (`^19.1.0` -> 19, `~18.3` -> 18), when it does. */
  def majorVersionOf(name: String): Option[Int] =
      dependencies.get(name).flatMap(range =>
          "(\\d+)".r.findFirstMatchIn(range.dropWhile(c => !c.isDigit)).map(_.group(1).toInt)
      )

  def dependsOn(names: String*): Boolean =
      names.exists(n => dependencies.keys.exists(d => d == n || d.startsWith(s"$n/")))

  def hasFile(regex: String): Boolean = cpg.file.name(regex).nonEmpty
end JsProject

object JsProject:

  /** The npm package a purl names: `pkg:npm/%40angular/core@20.3.0` -> `@angular/core`,
    * `pkg:npm/express@4.22.3?x=y` -> `express`. Any other purl type names none.
    */
  def npmPackageOf(purl: String): Option[String] =
      Option.when(purl.startsWith("pkg:npm/")) {
          val path = java.net.URLDecoder.decode(
            purl.stripPrefix("pkg:npm/").takeWhile(c => c != '?' && c != '#'),
            "UTF-8"
          )
          val at = path.indexOf('@', 1)
          if at > 0 then path.substring(0, at) else path
      }.filter(_.nonEmpty)

/** Structural helpers over the shapes jssrc2cpg lowers JavaScript to. */
object JsShapes:

  /** The method name of a call. An optional call (`a?.b.c(x)`) is lowered to a call whose NAME is
    * the whole callee text, so the name is its last segment.
    */
  def callName(call: Call): String =
      if call.name.startsWith("<") || !call.name.contains('.') then call.name
      else call.name.substring(call.name.lastIndexOf('.') + 1)

  /** `a.b` -> `b`; None for anything that is not a field access. */
  def fieldName(call: Call): Option[String] =
      if call.name != Operators.fieldAccess then None
      else
        call.argumentOption(2).map {
            case f: FieldIdentifier => f.canonicalName
            case other              => other.code
        }

  /** The receiver (`a` in `a.b`) of a field access. */
  def fieldBase(call: Call): Option[Expression] =
      if call.name != Operators.fieldAccess then None else call.argumentOption(1)

  /** Looks through the temporaries the frontend introduces for chained receivers: `a.b().c` lowers
    * to `(_tmp_0 = a.b()).c`, so the receiver of `.c` is the assignment, or the bare `_tmp_0` read
    * in a later statement. A variable of the project can have the name of a temporary and be
    * assigned from itself, so a definition is looked through once.
    */
  def unwrap(expr: Expression): Expression = unwrap(expr, Nil)

  /** `followed` holds the ids of the definitions already looked through. */
  private def unwrap(expr: Expression, followed: List[Long]): Expression =
      expr match
        case c: Call if c.name == Operators.assignment && c.argumentOption(1).exists(isTemp) =>
            c.argumentOption(2).map(unwrap(_, followed)).getOrElse(expr)
        case id: Identifier if isTemp(id) =>
            tempDefinition(id).filterNot(d => followed.contains(d.id()))
                .map(d => unwrap(d, d.id() :: followed)).getOrElse(expr)
        case _ => expr

  private def isTemp(e: Expression): Boolean =
      e match
        case id: Identifier => id.name.startsWith("_tmp_")
        case _              => false

  /** The value most recently assigned to a temporary in the same method. */
  private def tempDefinition(id: Identifier): Option[Expression] =
      JsIndexes.assignedValues(id.method, id.name)
          .filter(v => v.lineNumber.zip(id.lineNumber).forall((x, y) => x.intValue <= y.intValue))
          .lastOption

  /** A member read and the reads that continue it (`a.b` -> `a.b.c`, `a.b.c['d']`), up to the first
    * one that is called rather than read. The dataflow engine does not carry a value from a field
    * read into a read of one of its fields, so a source tag on `route.snapshot.queryParams` alone
    * never reaches `route.snapshot.queryParams.q`; tagging the whole chain does.
    */
  def readChain(read: Call): List[Call] =
      read :: (read.astParent match
        case p: Call
            if (p.name == Operators.fieldAccess || p.name == Operators.indexAccess) &&
                p.argumentOption(1).exists(_.id() == read.id()) && p._receiverIn.isEmpty =>
            readChain(p)
        case _ => Nil
      )

  /** [[readChain]] of every read. */
  def readChains(reads: IterableOnce[Call]): Iterator[Call] = reads.iterator.flatMap(readChain)

  /** The dotted path of a pure member chain (`window.location.hash` -> Seq(window, location,
    * hash)), looking through temporaries. None when any link is a call or a computed index.
    */
  def memberPath(expr: Expression): Option[List[String]] = memberPath(expr, Nil)

  /** Looks through temporaries as [[unwrap]] does, remembering the definitions across the links of
    * the chain: `_tmp_0 = _tmp_0.next` leads back to itself through a field.
    */
  private def memberPath(expr: Expression, followed: List[Long]): Option[List[String]] =
      expr match
        case c: Call if c.name == Operators.assignment && c.argumentOption(1).exists(isTemp) =>
            c.argumentOption(2).flatMap(memberPath(_, followed))
        case id: Identifier if isTemp(id) =>
            tempDefinition(id).filterNot(d => followed.contains(d.id())) match
              case Some(d) => memberPath(d, d.id() :: followed)
              case None    => Some(List(id.name))
        case id: Identifier => Some(List(id.name))
        case c: Call if c.name == Operators.fieldAccess =>
            for
              base  <- fieldBase(c)
              path  <- memberPath(base, followed)
              field <- fieldName(c)
            yield path :+ field
        case _ => None

  /** The method a callback argument refers to: an inline function (METHOD_REF) or a named function
    * passed by reference.
    */
  def callbackMethod(arg: Expression): Option[Method] =
      arg match
        case ref: MethodRef => ref.out(EdgeTypes.REF).collectFirst { case m: Method => m }
        case id: Identifier =>
            // A function declaration is referenced directly; `const onMessage = (e) => ...` through
            // the local it is assigned to.
            id.out(EdgeTypes.REF).collectFirst { case m: Method => m }.orElse(
              JsValues.origin(id) match
                case ref: MethodRef if ref.id() != id.id() => callbackMethod(ref)
                case _                                     => None
            ).orElse(
              // `function onMessage(e) {...}` declared at module level and passed from inside a
              // function: the declaration's binding is in another method, so look it up by name.
              id.method.file.method.nameExact(id.name).headOption
            ).orElse(
              // an imported function (`loader: previewLoader` in a router config): the one
              // project function of that name, if it is unambiguous
              JsIndexes.internalMethodsByName(id.graph, id.name) match
                case only :: Nil => Some(only)
                case _           => None
            )
        // `this.handleMessage`: a method of the class, or a class property holding an arrow
        // function (`handleMessage = (event) => {...}`, lowered to `this.handleMessage = ...` in
        // the constructor)
        case fa: Call
            if fa.name == Operators.fieldAccess && fieldBase(fa).exists(_.code == "this") =>
            fieldName(fa).flatMap { name =>
                enclosingTypeDecl(fa.method).flatMap { td =>
                    classMethods(td).find(_.fullName == s"${td.fullName}:$name").orElse(
                      classMethods(td).iterator.flatMap(
                        _.ast.isCall.nameExact(Operators.assignment)
                      )
                          .filter(_.argumentOption(1).exists(_.code == s"this.$name"))
                          .flatMap(_.argumentOption(2)).collectFirst { case ref: MethodRef => ref }
                          .flatMap(callbackMethod)
                    )
                }
            }
        case _ => None

  /** Callbacks in an argument: the function itself, or each function-valued property of an object
    * literal (`{ next: (v) => ..., error: ... }`, lowered to `_tmp.next = <ref>` assignments in a
    * block) whose key is in `keys` (every key when empty).
    */
  def callbacksIn(arg: Expression, keys: Set[String] = Set.empty): List[Method] =
      arg match
        case b: Block =>
            b.astChildren.isCall.nameExact(Operators.assignment).l.flatMap { a =>
              val key = a.argumentOption(1).collect { case c: Call => fieldName(c) }.flatten
              if keys.isEmpty || key.exists(keys.contains) then
                a.argumentOption(2).flatMap(callbackMethod)
              else None
            }
        case other => callbackMethod(other).toList

  /** The first non-`this` parameter of a method - the value a callback receives. */
  def firstParam(m: Method): Option[MethodParameterIn] =
      m.parameter.filterNot(_.name == "this").sortBy(_.index).headOption

  /** Every parameter but `this`. */
  def params(m: Method): List[MethodParameterIn] =
      m.parameter.filterNot(_.name == "this").sortBy(_.index).l

  /** True for a string literal argument. */
  def isStringLiteral(e: Expression): Boolean =
      e match
        case l: Literal => l.code.headOption.exists(c => c == '"' || c == '\'' || c == '`')
        case _          => false

  def literalValue(e: Expression): Option[String] =
      e match
        case l: Literal if isStringLiteral(l) && l.code.length >= 2 =>
            Some(l.code.substring(1, l.code.length - 1))
        case _ => None

  /** An expression of constants only (`-1`, `'a' + 'b'`): `navigate(-1)` goes back in history. */
  def isConstantExpr(e: Expression): Boolean =
      e match
        case _: Literal => true
        case c: Call
            if c.name.startsWith("<operator>.") && c.name != Operators.fieldAccess &&
                c.name != Operators.indexAccess =>
            c.argument.nonEmpty && c.argument.forall(isConstantExpr)
        case _ => false

  /** The left-most operand of a string concatenation or template literal, for deciding whether a
    * URL's origin is fixed by the code.
    */
  def leftmostOperand(e: Expression): Expression =
      e match
        case c: Call
            if c.name == Operators.addition || c.name == Operators.formatString ||
                c.name == "<operator>.formattedValue" =>
            c.argumentOption(1).map(leftmostOperand).getOrElse(e)
        case _ => e

  /** True when a URL expression fixes its own origin: a constant, or a concatenation/template that
    * starts with a same-origin path (`/api/...`) or an absolute URL with a path (`https://host/`).
    * Such a request can carry attacker data but cannot be pointed somewhere else, so it is not a
    * request-forgery sink.
    */
  def hasFixedOrigin(url: Expression): Boolean =
      url match
        case l: Literal                   => true
        case c: Call if isConstantExpr(c) => true
        // `new URL('/account', request.url)`: a constant path on the base's - the app's own - origin
        case e if e.code.startsWith("new URL(") =>
            e.ast.isCall.nameExact("<operator>.new").headOption
                .orElse(Option(e).collect { case c: Call => c })
                .flatMap(_.argument.filter(_.argumentIndex == 1).headOption)
                .flatMap(literalValue).exists(fixesOrigin)
        case _ =>
            literalValue(leftmostOperand(url)).exists(fixesOrigin)

  /** The parts of a string built by concatenation or a template literal, left to right. */
  def urlParts(e: Expression): List[Expression] =
      e match
        case c: Call if c.name == Operators.addition =>
            c.argument.sortBy(_.argumentIndex).l.flatMap(urlParts)
        case c: Call if c.name == Operators.formatString =>
            // a template literal starts and ends with a quasi, empty when a value is at either end
            c.argument.filter(_.argumentIndex >= 1).sortBy(_.argumentIndex).l.flatMap(urlParts)
                .filterNot(p => literalValue(p).contains(""))
        case c: Call if c.name == "<operator>.formattedValue" =>
            c.argument.sortBy(_.argumentIndex).l.flatMap(urlParts)
        case other => List(other)

  /** A literal URL prefix that keeps the request or link on a fixed origin: an absolute path, a URL
    * with its host, a relative path (`./a`, `../a`, `assets/a` - a segment before any `:`), or a
    * query or fragment of the current page (`?/deleteComment&id=`, `#top`).
    */
  private def fixesOrigin(prefix: String): Boolean =
      (prefix.startsWith("/") && !prefix.startsWith("//")) ||
          prefix.matches("(?i)^[a-z][a-z0-9+.-]*://[^/?#]+[/?#].*") ||
          prefix.startsWith("./") || prefix.startsWith("../") ||
          prefix.startsWith("?") || prefix.startsWith("#") ||
          prefix.matches("^[\\w.~-]+/.*")

  /** The nodes to tag as request sinks for a request to `url`: the parts of the URL that decide
    * where the request goes, never the request call itself - what reaches its body, its options or
    * its receiver is no forgery.
    *
    *   - A constant URL, or a value placed only in the query or fragment of a URL whose origin the
    *     code fixes (`/search?q=${q}`), is no sink.
    *   - A variable that decides the origin - the whole URL, a prefix (`${base}/items`), or the
    *     host after a bare scheme (`wss://${host}/live`) - is a sink. A prefix that is
    *     configuration - a field (`this.apiUrl`), a member of a config object (`environment.host`)
    *     or a SCREAMING_CASE constant - is not.
    *   - A variable in the PATH of a URL (`/api/items/${id}`, `${this.apiUrl}/items/${id}`) is a
    *     sink for client-side path traversal: `../` in it reaches another endpoint of the same
    *     origin with the page's credentials.
    *   - A whole URL that is configuration - a service's own field (`this.http.put(this.host,
    *     body)`), a SCREAMING_CASE constant, a member of `environment`/`config`/`process.env` - is
    *     no sink.
    */
  def requestSinksFor(call: Call, url: Expression): List[CfgNode] =
    def isConstant(e: Expression) = e.isInstanceOf[Literal]
    // the variable parts before the query or the fragment starts
    def variablesInPath(parts: List[Expression], from: Int): List[CfgNode] =
      var text = ""
      parts.drop(from).flatMap {
          case part if isConstant(part) =>
              text += literalValue(part).getOrElse(part.code)
              Nil
          case part: CfgNode if !text.contains('?') && !text.contains('#') => List(part)
          case _                                                           => Nil
      }
    url match
      case _: Literal => Nil
      case c: Call if c.name == Operators.addition || c.name == Operators.formatString =>
          val parts    = urlParts(c)
          val firstVar = parts.indexWhere(p => !isConstant(p))
          if firstVar < 0 then Nil
          else if firstVar == 0 then
            val base = parts.head match
              case c: Call if c.name == Operators.fieldAccess => Nil
              case id: Identifier if isConfiguredUrl(id)      => Nil
              case base: CfgNode                              => List(base)
              case null                                       => Nil
            base ++ variablesInPath(parts, 1)
          else
            val prefix = parts.take(firstVar).flatMap(literalValue).mkString
            if fixesOrigin(prefix) && (prefix.contains('?') || prefix.contains('#')) then Nil
            else variablesInPath(parts, firstVar)
      case e if isConfiguredUrl(e) => Nil
      case e: CfgNode              => List(e)
      case null                    => List(call)
    end match
  end requestSinksFor

  private val ConfigRoots = Set("environment", "env", "config", "process", "import.meta")

  private def isConfiguredUrl(url: Expression): Boolean =
      url match
        case id: Identifier =>
            id.name.length > 1 && id.name.forall(ch => ch.isUpper || ch.isDigit || ch == '_')
        case c: Call if c.name == Operators.fieldAccess =>
            memberPath(c).exists {
                case List("this", _) => true
                case root :: _       => ConfigRoots.contains(root)
                case _               => false
            } || c.code.startsWith("import.meta.env.")
        case _ => false

  /** A tagged template call (`` sql`... ${x}` ``), lowered to a call of the tag with the template
    * as `<operator>.formatString(...)`: the tag function receives the values separately - a SQL tag
    * binds them as parameters.
    */
  def isTaggedTemplateCall(c: Call): Boolean =
      c.name != Operators.formatString &&
          (c.code.matches("(?s)^[\\w$.]+`.*") ||
              c.code.matches("(?s)^[\\w$.]+\\(<operator>\\.formatString\\(.*"))

  /** What a file exports as default: `export default function Card() {}` and `export default Card`
    * lower to `exports["default"] = Card`, an arrow function to a reference to it.
    */
  def defaultExportValue(ctx: JsContext, file: String): Option[Expression] =
      JsIndexes.methodsInFile(ctx.cpg.graph, file, ":program").iterator
          .flatMap(_.ast.isCall.nameExact(Operators.assignment))
          .find(_.argumentOption(1).exists(_.code.matches("""exports\[["']default["']\]""")))
          .flatMap(_.argumentOption(2))

  /** Functions exported under one of `names` - `export function getServerSideProps() {}`, and
    * `export const getServerSideProps = (async (context) => {...}) satisfies GetServerSideProps`,
    * whose function is anonymous - as (export name, function).
    */
  def exportedFunctions(ctx: JsContext, names: Set[String]): List[(String, Method)] =
      ctx.cpg.call.nameExact(Operators.assignment).l.flatMap { a =>
          (a.argumentOption(1), a.argumentOption(2)) match
            case (Some(fa: Call), Some(v)) if fa.code.startsWith("exports.") =>
                fieldName(fa).filter(names.contains).flatMap { name =>
                  val value = JsValues.origin(v)
                  callbackMethod(v).orElse(callbackMethod(value)).orElse(value match
                    // a cast or `satisfies` around the function
                    case c: Call if c.name.startsWith("<operator>.") =>
                        c.argument.isMethodRef.headOption.flatMap(callbackMethod)
                    case _ => None
                  ).map(name -> _)
                }
            case _ => None
      }.distinctBy(_._2.id())

  /** The value a project module exports under the name an identifier was imported as: `export const
    * tooltipHtml = { mounted() {...} }` for `import { tooltipHtml } from
    * './directives/tooltipHtml'` (a relative or `@/` specifier).
    */
  def importedValue(ctx: JsContext, id: Identifier): Option[Expression] =
    val file = id.method.filename
    ctx.modules.resolve(file, id.name).flatMap { imp =>
      val base =
          if imp.module.startsWith(".") then
            Some(JsModules.withoutScriptExtension(JsModules.resolveRelative(file, imp.module)))
          else if imp.module.startsWith("@/") || imp.module.startsWith("~/") then
            Some("src/" + imp.module.drop(2))
          else None
      base.flatMap { b =>
        val exported = if imp.kind == ImportKind.Default then "default" else imp.imported
        ctx.cpg.file.filter(f => f.name == b || f.name.startsWith(b + "."))
            .method.nameExact(":program").l.iterator
            .flatMap(_.ast.isCall.nameExact(Operators.assignment))
            .find(_.argumentOption(1).exists(t =>
                t.code == s"exports.$exported" || t.code.matches(
                  s"""exports\\[["']$exported["']\\]"""
                )
            ))
            .flatMap(_.argumentOption(2))
            .map(JsValues.origin(_))
      }
    }
  end importedValue

  def hasDefaultExport(ctx: JsContext, file: String): Boolean =
      defaultExportValue(ctx, file).nonEmpty

  /** An assignment operator, plain or compound. The schema spells several compound ones
    * `<operators>.` (`assignmentOr`, which `||=` and `??=` lower to, `assignmentAnd`, the
    * shifts...), so a `<operator>.assignment` prefix misses them.
    */
  def isAssignment(name: String): Boolean = AssignmentName.matches(name)
  private val AssignmentName              = "<operators?>\\.assignment.*".r

  /** True for the target of an assignment (`x.y` in `x.y = v`), which is written, not read. */
  def isAssignmentTarget(e: Expression): Boolean =
      e.astParent match
        case a: Call if isAssignment(a.name) =>
            a.argumentOption(1).exists(_.id() == e.id())
        case _ => false

  /** Files whose code runs on the server of a meta-framework: Nitro/Nuxt `server/`, Next.js route
    * handlers, API routes and middleware, SvelteKit `+server`/`*.server` modules and `$lib/server`,
    * Astro endpoints and middleware, Remix/React Router `.server` modules. A request such code
    * makes to a URL the caller chose is server-side request forgery.
    */
  private val ServerFile = (
    "(?:.*[/\\\\])?(" +
        "server[/\\\\](api|routes|middleware|plugins|tasks|utils)[/\\\\].*" +
        "|app[/\\\\](.*[/\\\\])?route\\.[cm]?[jt]sx?" +
        "|pages[/\\\\]api[/\\\\].*" +
        "|(src[/\\\\])?middleware\\.[cm]?[jt]s" +
        "|.*\\+(page|layout)\\.server\\.[cm]?[jt]s|.*\\+server\\.[cm]?[jt]s|hooks\\.server\\.[cm]?[jt]s" +
        "|lib[/\\\\]server[/\\\\].*" +
        // SolidStart API routes and TanStack Start server routes; their server modules
        "|src[/\\\\]routes[/\\\\]api[/\\\\].*|src[/\\\\]server[/\\\\].*" +
        "|.*\\.server\\.[cm]?[jt]sx?" +
        ")"
  ).r

  def isServerFile(filename: String): Boolean = ServerFile.matches(filename)

  /** Assignments (`=`, `+=`) whose target is a field access named one of `fields`. An object
    * literal's keys (`{ innerHTML: x }`, lowered to `_tmp_0.innerHTML = x`) are not writes to an
    * object anyone renders, and are left out.
    */
  def propertyWrites(cpg: Cpg, fields: Set[String]): Iterator[Call] =
      cpg.call
          .nameExact(Operators.assignment, Operators.assignmentPlus)
          .filter(_.argumentOption(1).exists {
              case c: Call =>
                  fieldName(c).exists(fields.contains) && !fieldBase(c).exists {
                      case id: Identifier => id.name.startsWith("_tmp_")
                      case _              => false
                  }
              case _ => false
          })

  /** An object literal argument (`{ path: '/x', query }`), lowered to a block of property writes -
    * as opposed to the block a `new C(...)` is lowered to.
    */
  def isObjectLiteral(e: Expression): Boolean =
      e match
        case b: Block => b.code.trim.startsWith("{")
        case _        => false

  /** An object literal's own properties - `{ a: v, b }` lowers to a block of writes `_tmp.a = v`,
    * `_tmp.b = b` ending in the temporary - or None where a spread or a computed key puts members
    * there that the code does not name.
    */
  def objectProperties(literal: Block): Option[Map[String, Expression]] =
    val writes = literal.astChildren.collect { case c: Call => c }.l.map { c =>
        (c.name, c.argumentOption(1), c.argumentOption(2)) match
          case (Operators.assignment, Some(fa: Call), Some(v))
              if fieldBase(fa).exists(_.code.startsWith("_tmp_")) =>
              fieldName(fa).map(_ -> v)
          case _ => None
    }
    Option.when(writes.forall(_.nonEmpty))(writes.flatten.toMap)

  /** The value written by an assignment. */
  def assignedValue(assignment: Call): Option[Expression] = assignment.argumentOption(2)

  /** The receiver of a method call (`a.b(...)` -> `a`), looking through temporaries. */
  def receiverOf(call: Call): Option[Expression] =
      call.receiver.headOption.collect { case c: Call => c }.flatMap(fieldBase).map(unwrap)

  /** The class a method - or an arrow function nested in one, whose `this` is the class's - belongs
    * to. The `this` parameter's type is consulted first: every function gets a TYPE_DECL of its
    * own, so the AST-defining declaration of a closure is the closure.
    */
  def enclosingTypeDecl(m: Method): Option[TypeDecl] =
      m.parameter.nameExact("this").typeFullName.headOption
          .flatMap(t => JsIndexes.typeDeclsByFullName(m.graph, t).headOption)
          .orElse(m.definingTypeDecl)

  /** The methods of a class, with the arrow functions nested in them (whose `this` is the class's).
    */
  def classMethods(td: TypeDecl): List[Method] =
      JsIndexes.methodsUnder(td.graph, td.fullName + ":")

  /** A class and its project ancestors, nearest first, resolved by heritage full name. */
  def lineage(td: TypeDecl): List[TypeDecl] =
      TypeLineage.of(td, (t, name) => JsIndexes.typeDeclsByFullName(t.graph, name).headOption)

  /** The methods of a class and its ancestors: a binding to an inherited method or getter-call
    * resolves exactly like one the class declares itself.
    */
  def allMethods(td: TypeDecl): List[Method] = lineage(td).flatMap(classMethods)

  /** The functions nested in a method (closures, handlers), by full-name prefix. */
  def nestedMethods(m: Method): List[Method] = JsIndexes.methodsUnder(m.graph, m.fullName + ":")

  /** The simple name of a type full name (`@angular/router:ActivatedRoute` -> `ActivatedRoute`,
    * `ActivatedRoute<T>` -> `ActivatedRoute`).
    */
  def simpleTypeName(fullName: String): String =
    val noGenerics = fullName.takeWhile(_ != '<').trim
    noGenerics.substring(math.max(noGenerics.lastIndexOf(':'), noGenerics.lastIndexOf('.')) + 1)

  /** The annotated type in a declaration's code (`private route: ActivatedRoute` ->
    * `ActivatedRoute`), for parameters and members whose type the frontend left unresolved.
    */
  def annotatedType(code: String): Option[String] =
    val idx = code.indexOf(':')
    if idx < 0 then None
    else
      val t = code.substring(idx + 1).trim.takeWhile(c => c.isLetterOrDigit || c == '_' || c == '$')
      Option.when(t.nonEmpty)(t)
end JsShapes

/** Per-graph and per-method lookups the recognizers make repeatedly, built once. A method's
  * full-name prefix query used to be a regex scan of every method of the graph, and a local's
  * assignments a walk of its method's whole AST - per query.
  */
object JsIndexes:
  private val methodIndexes =
      java.util.Collections.synchronizedMap(
        new java.util.WeakHashMap[overflowdb.Graph, java.util.TreeMap[String, List[Method]]]()
      )
  // A node's equals/hashCode cover its id only, never its graph, and every CPG numbers its nodes
  // from the same range - so an index keyed by a node alone collides across graphs, and a lookup
  // for this CPG's method would return another CPG's assignments (as wrong tags where the foreign
  // graph is still open, and MVStoreException where it is closed). Scope by graph first, as
  // methodIndexes is; within one graph ids are unique, so the inner by-node key is exact.
  private val assignmentIndexes =
      java.util.Collections.synchronizedMap(
        new java.util.WeakHashMap[
          overflowdb.Graph,
          java.util.concurrent.ConcurrentHashMap[Method, Map[String, List[Expression]]]
        ]()
      )

  private def methodIndex(graph: overflowdb.Graph): java.util.TreeMap[String, List[Method]] =
      methodIndexes.computeIfAbsent(
        graph,
        _ =>
          val tree = new java.util.TreeMap[String, List[Method]]()
          Cpg(using graph).method.foreach { m =>
              tree.merge(m.fullName, List(m), (a, b) => a ++ b)
          }
          tree
      )

  /** The methods with exactly this full name. */
  def methodsNamed(graph: overflowdb.Graph, fullName: String): List[Method] =
      methodIndex(graph).getOrDefault(fullName, Nil)

  /** Methods whose full name starts with `prefix`. */
  def methodsUnder(graph: overflowdb.Graph, prefix: String): List[Method] =
    val index = methodIndex(graph)
    import scala.jdk.CollectionConverters.*
    index.subMap(prefix, true, prefix + Char.MaxValue, true).values().asScala.flatten.toList

  /** The method with exactly this full name. */
  def methodByFullName(graph: overflowdb.Graph, fullName: String): Option[Method] =
      methodsNamed(graph, fullName).headOption

  /** What a method assigns to a plain variable, by name (`x = v` -> v). */
  def assignedValues(m: Method, name: String): List[Expression] =
    val byMethod = assignmentIndexes.computeIfAbsent(
      m.graph,
      _ => new java.util.concurrent.ConcurrentHashMap[Method, Map[String, List[Expression]]]()
    )
    byMethod
        .computeIfAbsent(
          m,
          method =>
              // the method's own assignments: a nested function's are its own (a callback that
              // destructures `([quantities, products])`) binds new names, not the outer ones)
              Iterator(method).assignment.filter(_.method.id() == method.id()).l.flatMap { a =>
                  (a.argumentOption(1), a.argumentOption(2)) match
                    case (Some(t: Identifier), Some(v)) => Some(t.name -> v)
                    case _                              => None
              }.groupMap(_._1)(_._2)
        )
        .getOrElse(name, Nil)

  /** The graph-wide name lookups, each built by one sweep of its node kind the first time it is
    * asked for. A starting traversal such as `cpg.call.nameExact(x)` scans every node of its kind,
    * so inside a loop over calls or methods it is quadratic - on a minified bundle, which holds
    * most of a project's nodes, it is what the run spends its time on. The taggers add tags and
    * edges only, never nodes of these kinds, so an index built once stays exact for the run.
    */
  private final class NameIndexes(graph: overflowdb.Graph):
    private def cpg = Cpg(using graph)

    lazy val calls: Map[String, List[Call]] =
      JsStats.built("calls")
      cpg.call.l.groupBy(_.name)

    lazy val methods: Map[String, List[Method]] =
      JsStats.built("methods")
      cpg.method.l.groupBy(_.name)

    lazy val internalMethods: Map[String, List[Method]] =
      JsStats.built("internalMethods")
      cpg.method.internal.l.groupBy(_.name)

    lazy val methodsInFile: Map[(String, String), List[Method]] =
      JsStats.built("methodsInFile")
      cpg.method.l.groupBy(m => (m.filename, m.name))

    lazy val methodsByFile: Map[String, List[Method]] =
      JsStats.built("methodsByFile")
      cpg.method.l.groupBy(_.filename)

    lazy val typeDecls: Map[String, List[TypeDecl]] =
      JsStats.built("typeDecls")
      cpg.typeDecl.l.groupBy(_.fullName)

    lazy val annotations: Map[String, List[Annotation]] =
      JsStats.built("annotations")
      cpg.annotation.l.groupBy(_.name)

    lazy val methodRefs: Map[String, List[MethodRef]] =
      JsStats.built("methodRefs")
      cpg.methodRef.l.groupBy(_.methodFullName)
  end NameIndexes

  private val nameIndexes =
      java.util.Collections.synchronizedMap(
        new java.util.WeakHashMap[overflowdb.Graph, NameIndexes]()
      )

  private def names(graph: overflowdb.Graph): NameIndexes =
      nameIndexes.computeIfAbsent(graph, g => NameIndexes(g))

  /** `cpg.call.nameExact(name)`, in graph order. */
  def callsNamed(graph: overflowdb.Graph, name: String): List[Call] =
    JsStats.looked("calls")
    names(graph).calls.getOrElse(name, Nil)

  /** `cpg.method.nameExact(name)`, in graph order. */
  def methodsByName(graph: overflowdb.Graph, name: String): List[Method] =
    JsStats.looked("methods")
    names(graph).methods.getOrElse(name, Nil)

  /** `cpg.method.internal.nameExact(name)`, in graph order. */
  def internalMethodsByName(graph: overflowdb.Graph, name: String): List[Method] =
    JsStats.looked("internalMethods")
    names(graph).internalMethods.getOrElse(name, Nil)

  /** `cpg.method.filenameExact(file).nameExact(name)`, in graph order. */
  def methodsInFile(graph: overflowdb.Graph, file: String, name: String): List[Method] =
    JsStats.looked("methodsInFile")
    names(graph).methodsInFile.getOrElse((file, name), Nil)

  /** `cpg.method.filenameExact(file)`, in graph order. */
  def methodsByFile(graph: overflowdb.Graph, file: String): List[Method] =
    JsStats.looked("methodsByFile")
    names(graph).methodsByFile.getOrElse(file, Nil)

  /** `cpg.typeDecl.fullNameExact(fullName)`, in graph order. */
  def typeDeclsByFullName(graph: overflowdb.Graph, fullName: String): List[TypeDecl] =
    JsStats.looked("typeDecls")
    names(graph).typeDecls.getOrElse(fullName, Nil)

  /** `cpg.annotation.nameExact(name)`, in graph order. */
  def annotationsNamed(graph: overflowdb.Graph, name: String): List[Annotation] =
    JsStats.looked("annotations")
    names(graph).annotations.getOrElse(name, Nil)

  /** The method references that name a function: where a callback is passed. */
  def methodRefsTo(m: Method): List[MethodRef] =
    JsStats.looked("methodRefs")
    names(m.graph).methodRefs.getOrElse(m.fullName, Nil)

  /** Forget everything built for a graph (between runs over a mutated graph). */
  def clear(graph: overflowdb.Graph): Unit =
    methodIndexes.remove(graph)
    assignmentIndexes.remove(graph)
    nameIndexes.remove(graph)
    JsPathAliases.clearConfigs(graph)
end JsIndexes

/** Counts of the work the taggers do, for tests that assert complexity rather than time: how often
  * each index was built and asked, and how many candidates the searches behind it examined.
  */
object JsStats:
  // per thread: suites that run taggers side by side must not see each other's work
  private val counters = new ThreadLocal[mutable.HashMap[String, Long]]:
    override def initialValue(): mutable.HashMap[String, Long] = mutable.HashMap.empty

  private def add(key: String, n: Long): Unit =
    val m = counters.get()
    m.update(key, m.getOrElse(key, 0L) + n)

  private[js] def built(kind: String): Unit  = add(s"build.$kind", 1)
  private[js] def looked(kind: String): Unit = add(s"lookup.$kind", 1)

  /** `n` more candidates examined by the search `kind`. */
  private[js] def visited(kind: String, n: Long = 1): Unit = add(s"visit.$kind", n)

  /** `kind` computed once more (a memo miss). */
  private[js] def computed(kind: String): Unit = add(s"compute.$kind", 1)

  def get(key: String): Long = counters.get().getOrElse(key, 0L)

  def reset(): Unit = counters.get().clear()
end JsStats

/** Where values come from and where asynchronous values go. */
object JsValues:

  /** The expression a value was produced by: through the frontend's temporaries, and through a
    * local that the method assigns exactly once (`const obs = this.http.get(...)`). A local
    * assigned more than once is left alone - which assignment reaches a use is the dataflow
    * engine's job.
    */
  def origin(expr: Expression, depth: Int = 4): Expression =
    val e = JsShapes.unwrap(expr)
    if depth <= 0 then e
    else
      e match
        case id: Identifier if id.name != "this" =>
            JsIndexes.assignedValues(id.method, id.name) match
              case single :: Nil => origin(single, depth - 1)
              case Nil           =>
                  // a variable of an enclosing function, captured: `const navigate =
                  // useNavigate()` at the top of a component, called in a handler
                  enclosingAssignment(id.method, id.name).map(origin(_, depth - 1)).getOrElse(e)
              case _ => e
        case _ => e

  /** The single value an enclosing function (by full-name prefix, innermost first) assigns to
    * `name`, for a closure that reads it without assigning it.
    */
  private def enclosingAssignment(m: Method, name: String): Option[Expression] =
    if m.parameter.nameExact(name).nonEmpty then return None
    val segments = m.fullName.split(':')
    (segments.length - 1 to 1 by -1).iterator
        .map(n => segments.take(n).mkString(":"))
        .flatMap(prefix => JsIndexes.methodByFullName(m.graph, prefix))
        .map(outer =>
            if outer.parameter.nameExact(name).nonEmpty then Some(Nil)
            else
              JsIndexes.assignedValues(outer, name) match
                case Nil => None
                case vs  => Some(vs)
        )
        .collectFirst { case Some(vs) => vs }
        .flatMap {
            case single :: Nil => Some(single)
            case _             => None
        }

  /** rxjs operators whose callback receives each emitted value. */
  val ValueOperators: Set[String] = Set(
    "map",
    "switchMap",
    "mergeMap",
    "concatMap",
    "exhaustMap",
    "flatMap",
    "switchMapTo",
    "mergeMapTo",
    "concatMapTo",
    "mapTo",
    "tap",
    "filter",
    "takeWhile",
    "skipWhile",
    "first",
    "last",
    "find"
  )

  /** rxjs combinators whose output carries every input's values. */
  val Combinators: Set[String] =
      Set("forkJoin", "combineLatest", "zip", "merge", "concat", "race", "from", "defer")

  /** Value operators that replace each emitted value with what their callback builds, instead of
    * passing the input value through (`tap`, `filter`, ...). After one of these, downstream
    * callbacks receive the callback's return - derived from its input only when the return actually
    * reads its parameter.
    */
  val ReplacingOperators: Set[String] =
      Set(
        "map",
        "switchMap",
        "mergeMap",
        "concatMap",
        "exhaustMap",
        "flatMap",
        "mapTo",
        "switchMapTo",
        "mergeMapTo",
        "concatMapTo"
      )

  /** Operators that take the replacing value or observable itself, not a callback: whatever they
    * emit is derived from nothing upstream.
    */
  private val ConstantOperators: Set[String] =
      Set("mapTo", "switchMapTo", "mergeMapTo", "concatMapTo")

  /** Operators whose callback returns the observable or promise that replaces each value. */
  private val SwitchingOperators: Set[String] =
      Set("switchMap", "mergeMap", "concatMap", "exhaustMap", "flatMap")

  /** Whether an expression reads the first parameter of `cb`, directly or through locals of `cb`
    * assigned from it, to a fixpoint: `const a = x; const b = a.trim(); return b;` still reads `x`.
    */
  private def readsParam(e: Expression, cb: Method, param: String): Boolean =
    var known  = Set(param)
    var rounds = 0
    var found  = false
    while !found && rounds < 16 do
      rounds += 1
      if e.ast.isIdentifier.name.exists(known.contains) then found = true
      else
        val grown = cb.ast.isCall.nameExact(Operators.assignment).l.flatMap { a =>
            (a.argumentOption(1), a.argumentOption(2)) match
              case (Some(id: Identifier), Some(rhs))
                  if !known.contains(id.name) &&
                      rhs.ast.isIdentifier.name.exists(known.contains) =>
                  List(id.name)
              case _ => Nil
        }
        if grown.isEmpty then rounds = 16 else known ++= grown
    found

  /** Whether a callback's returns are built from the value it was handed: `map((x) => x.trim())`
    * derived, `map(() => '<p>loaded</p>')` and `switchMap(() => of('x'))` not. A callback that
    * takes no parameter yields what it captures: a variable or field of the enclosing scope, unless
    * the code only ever assigns that a literal.
    */
  def callbackReturnsDerived(cb: Method): Boolean =
      JsShapes.firstParam(cb) match
        case None =>
            DataLinkBridge.returnedValues(cb).exists {
                case id: Identifier if id.name == "undefined" => false
                case id: Identifier =>
                    origin(id) match
                      case _: Literal                    => false
                      case fa: Call if isFieldAccess(fa) => !isConstantField(fa, cb)
                      case _                             => true
                case fa: Call if isFieldAccess(fa) => !isConstantField(fa, cb)
                case _                             => false
            }
        case Some(param) =>
            DataLinkBridge.returnedValues(cb).exists(r => readsParam(r, cb, param.name))

  private def isFieldAccess(c: Call): Boolean = c.name == Operators.fieldAccess

  /** `this.banner` where the class only ever assigns `banner` a literal. */
  private def isConstantField(fa: Call, from: Method): Boolean =
      fa.code.startsWith("this.") && JsShapes.fieldName(fa).exists { field =>
          JsShapes.enclosingTypeDecl(from).exists { td =>
            val values = JsShapes.classMethods(td).flatMap(m =>
                Iterator(m).assignment.filter(_.method.id() == m.id()).l.flatMap { a =>
                    a.argumentOption(1) match
                      case Some(t: Call) if isFieldAccess(t) && t.code == "this." + field =>
                          a.argumentOption(2).toList
                      case _ => Nil
                }
            )
            values.nonEmpty && values.forall(_.isInstanceOf[Literal])
          }
      }

  /** Whether any callback handed to operator call `op` returns a value derived from its input. */
  def returnsDerived(op: Call): Boolean =
      if ConstantOperators.contains(op.name) then false
      else
        val callbacks =
            op.argument.filter(_.argumentIndex >= 1).l.flatMap(JsShapes.callbacksIn(_))
        callbacks.isEmpty || callbacks.exists(callbackReturnsDerived)

  /** The value operators of a `pipe` call in argument order. */
  def pipeOperators(pipe: Call): List[Call] =
      pipe.argument.filter(_.argumentIndex >= 1).isCall
          .filter(op => ValueOperators.contains(op.name)).l.sortBy(_.argumentIndex)

  /** Whether a value still derived from the producer reaches the end of an operator sequence:
    * walked in order, a replacing operator breaks the chain when its callback returns a constant
    * (`map(() => 'x')`, `switchMap(() => of('x'))`), and nothing downstream of it is the producer's
    * data any more.
    */
  def derivedAfter(operators: List[Call]): Boolean =
    var derived = true
    operators.foreach { op =>
        if derived && ReplacingOperators.contains(op.name) && !returnsDerived(op) then
          derived = false
    }
    derived

  /** The callback parameters that receive the values a producer delivers, where the producer is a
    * Promise (`p.then(cb)`) or an Observable (`o.subscribe(cb)`, `o.subscribe({ next: cb })`,
    * `o.pipe(map(cb), ...)`), following the chain (`then` returns a promise of the callback's
    * result, `pipe` an observable) and rxjs combinators (`forkJoin([a, b]).subscribe(cb)`).
    *
    * A promise awaited instead (`const r = await fetch(u)`) needs no help: the dataflow engine
    * carries the awaited value from the producer call itself.
    */
  def consumersOf(producer: Expression, depth: Int = 6): List[MethodParameterIn] =
      consumersOf(producer, depth, mutable.HashMap.empty)

  /** `explored` holds the greatest depth each producer was expanded with. Chains can lead back into
    * each other (`a = merge(b, c)` with `b = merge(a)`), and expanding a producer again with no
    * more depth than before only finds what is already collected.
    */
  private def consumersOf(
    producer: Expression,
    depth: Int,
    explored: mutable.HashMap[Long, Int]
  ): List[MethodParameterIn] =
    if depth <= 0 || explored.get(producer.id()).exists(_ >= depth) then return Nil
    explored.update(producer.id(), depth)
    JsStats.visited("consumers")
    val method                               = producer.method
    val producerId                           = producer.id()
    def fromProducer(e: Expression): Boolean = origin(e).id() == producerId
    val calls                                = method.call.l
    val chained = calls
        .filter(c =>
            (c.name == "then" || c.name == "subscribe" || c.name == "pipe") &&
                JsShapes.receiverOf(c).exists(fromProducer)
        )
        .flatMap { c =>
            c.name match
              case "then" =>
                  val callbacks = c.argument.filter(_.argumentIndex == 1).l
                      .flatMap(a => JsShapes.callbacksIn(a))
                  // the next link receives what this callback returns: derived only when it
                  // builds on the value it was handed (`then(() => 'x')` breaks the chain)
                  val derivedNext =
                      callbacks.isEmpty || callbacks.exists(callbackReturnsDerived)
                  callbacks.flatMap(JsShapes.firstParam) ++
                      (if derivedNext then consumersOf(c, depth - 1, explored) else Nil)
              case "subscribe" =>
                  c.argument.filter(_.argumentIndex == 1).l
                      .flatMap(a => JsShapes.callbacksIn(a, Set("next")))
                      .flatMap(JsShapes.firstParam)
              case _ =>
                  val params  = scala.collection.mutable.ListBuffer.empty[MethodParameterIn]
                  var derived = true
                  pipeOperators(c).foreach { opRN =>
                    if derived then
                      params ++= opRN.argument.filter(_.argumentIndex >= 1).l
                          .flatMap(a => JsShapes.callbacksIn(a))
                          .flatMap(JsShapes.firstParam)
                    if ReplacingOperators.contains(opRN.name) && !returnsDerived(opRN) then
                      derived = false
                  }
                  params.toList ++ (if derived then consumersOf(c, depth - 1, explored) else Nil)
        }
    // `forkJoin([a, b])`, `combineLatest({ a, b })`: the array/object literal is lowered into a
    // block of pushes or property writes, so the producer is found among the argument's reads.
    val combined = calls
        .filter(c => Combinators.contains(c.name))
        .filter(_.argument.filter(_.argumentIndex >= 1).ast.isIdentifier.exists(fromProducer))
        .flatMap(consumersOf(_, depth - 1, explored))
    (chained ++ combined ++ switchedInto(producer, depth, explored)).distinctBy(_.id())
  end consumersOf

  /** The consumers a producer reaches by replacing the values of another chain: returned from a
    * `switchMap(() => ...)` or `then(() => ...)` callback (also as `toPromise()` or
    * `firstValueFrom(...)` of it), or handed to `switchMapTo(...)`. What follows that operator in
    * its chain receives this producer's values.
    */
  private def switchedInto(
    producer: Expression,
    depth: Int,
    explored: mutable.HashMap[Long, Int]
  ): List[MethodParameterIn] =
    val producerId = producer.id()
    def isProducer(e: Expression): Boolean =
        origin(e).id() == producerId || (e match
          case c: Call if c.name == "toPromise" =>
              JsShapes.receiverOf(c).exists(r => origin(r).id() == producerId)
          case c: Call if c.name == "firstValueFrom" || c.name == "lastValueFrom" =>
              c.argument.filter(_.argumentIndex == 1).exists(a => origin(a).id() == producerId)
          case _ => false
        )
    // the operator call whose replacing value this producer is
    val operator: Option[Call] =
        producer.astParent match
          case op: Call if ConstantOperators.contains(op.name) && op.name != "mapTo" => Some(op)
          case _ =>
              val cb = producer.method
              Option.when(DataLinkBridge.returnedValues(cb).exists(isProducer))(cb)
                  .flatMap(cb => JsIndexes.methodRefsTo(cb).headOption)
                  .flatMap(_.astParent match
                    case op: Call if SwitchingOperators.contains(op.name) || op.name == "then" =>
                        Some(op)
                    case _ => None
                  )
    operator.toList.flatMap { op =>
        if op.name == "then" then consumersOf(op, depth - 1, explored)
        else
          op.astParent match
            case pipe: Call if pipe.name == "pipe" =>
                val after   = pipeOperators(pipe).dropWhile(_.id() != op.id()).drop(1)
                val params  = scala.collection.mutable.ListBuffer.empty[MethodParameterIn]
                var derived = true
                after.foreach { next =>
                  if derived then
                    params ++= next.argument.filter(_.argumentIndex >= 1).l
                        .flatMap(a => JsShapes.callbacksIn(a))
                        .flatMap(JsShapes.firstParam)
                  if ReplacingOperators.contains(next.name) && !returnsDerived(next) then
                    derived = false
                }
                params.toList ++ (if derived then consumersOf(pipe, depth - 1, explored) else Nil)
            case _ => Nil
    }
  end switchedInto

  /** In `producer.pipe(map(f), switchMap(g))`, the callback after a `map` receives what `f`
    * returns: each such parameter, with the values the map's callback returns. Only when the map
    * actually returns something built from its own input, and what reached the map was still the
    * producer's data: after `map(() => 'x')` the next callback receives a constant, not the
    * producer's values, however derived its own return looks.
    */
  def mappedInto(producer: Expression): List[(MethodParameterIn, List[Expression])] =
    val producerId = producer.id()
    producer.method.call.nameExact("pipe").l
        .filter(c => JsShapes.receiverOf(c).exists(r => origin(r).id() == producerId))
        .flatMap { pipe =>
          val operators = pipeOperators(pipe)
          val out = scala.collection.mutable.ListBuffer.empty[
            (MethodParameterIn, List[Expression])
          ]
          var derived = true
          operators.zip(operators.drop(1)).foreach { (before, after) =>
            if before.name == "map" && derived && returnsDerived(before) then
              val returned = before.argument.l.flatMap(JsShapes.callbacksIn(_))
                  .flatMap(cb =>
                      cb.ast.isReturn.astChildren.collect { case e: Expression => e }.l
                  )
              out ++= after.argument.l.flatMap(JsShapes.callbacksIn(_))
                  .flatMap(JsShapes.firstParam).map(_ -> returned)
            if ReplacingOperators.contains(before.name) && !returnsDerived(before) then
              derived = false
          }
          out.toList
        }
  end mappedInto
end JsValues
