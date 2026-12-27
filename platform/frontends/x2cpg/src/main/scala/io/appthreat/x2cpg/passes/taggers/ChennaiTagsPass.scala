package io.appthreat.x2cpg.passes.taggers

import io.circe.*
import io.circe.parser.*
import io.appthreat.x2cpg.passes.taggers.{JavaFrameworks, TypeLineage}
import io.appthreat.x2cpg.passes.taggers.js.{JsModules, JsRecognizers, JsTagger}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.Languages
import io.shiftleft.codepropertygraph.generated.ModifierTypes
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.{
    Annotation,
    Call,
    File,
    Identifier,
    Literal,
    Local,
    Method,
    MethodRef,
    TypeDecl
}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

import _root_.java.util.regex.Pattern
import scala.util.{Try, Using}

/** Creates tags on any node based on framework patterns and configuration.
  *
  * @param atom
  *   the graph to tag.
  * @param externalConfig
  *   optional configuration content (the same JSON as the embedded `chennai.json`). When provided,
  *   it is used in addition to any embedded config, which lets a caller pass a configuration from
  *   outside the graph - for example an atom command-line flag - without first embedding it.
  */
class ChennaiTagsPass(atom: Cpg, externalConfig: Option[String] = None) extends CpgPass(atom):

  private val FRAMEWORK_ROUTE = "framework-route"
  // The route a handler actually serves, as a key/value tag on the handler method. Named to match
  // what the Python recognizers already emit (`PythonRecognizerUtil.ROUTE_PATH_TAG`), so a consumer
  // reads one tag for every language.
  private val ROUTE_PATH       = "route-path"
  private val HTTP_METHOD      = "http-method"
  private val FRAMEWORK_INPUT  = "framework-input"
  private val FRAMEWORK_OUTPUT = "framework-output"
  // A call to a declared sanitiser or validator. Flows that pass through such a call are considered
  // neutralised for the categories the sanitiser covers.
  private val SANITIZER            = "sanitizer"
  private val SANITIZER_TAG_PREFIX = "sanitizer-"
  private val EscapedFileSeparator = Pattern.quote(java.io.File.separator)
  private val RE_CHARS             = "[](){}*+&|?.,\\$"

  // Language-specific route patterns
  private val PYTHON_ROUTES_CALL_REGEXES = Array(
    s"django\\.(conf\\.)?urls\\.(path|re_path|url).*".r,
    ".*(route|web\\.|add_resource).*".r
  )

  private val PYTHON_ROUTES_DECORATORS_REGEXES = Array(
    ".*(route|endpoint|_request|require_http_methods|require_GET|require_POST|require_safe|_required|api\\.doc|api\\.response|api\\.errorhandler)\\(.*",
    ".*def\\s(get|post|put)\\(.*"
  )

  // The receiver is `$app` or `$router` when php2atom cannot type it, and its class (`Slim\App`,
  // `Illuminate\Routing\Router`) when it can, so its name is matched in either case.
  private val PHP_ROUTES_METHODS_REGEXES = Array(
    "(?i).*(router|routes|r|app|map)->(addRoute|add|before|mount|get|post|put|delete|head|option).*",
    ".*(Router)::(scope|connect|get|post|put|delete|head|option).*"
  )

  private val JS_ROUTES_CALL_REGEX =
      ".*(?i)(app|router|route|server)\\.(get|post|put|delete|patch|head|options|all|use|registerRoute).*"
  // Precompiled once: `tagJsRoutes` tests this against every call node in the graph, twice each
  // (methodFullName + code). `String.matches` recompiles the pattern on every call, which dominated
  // the juice-shop tagging phase (jstack: ChennaiTagsPass -> String.matches -> Pattern.compile).
  private val JsRoutesCallPattern = Pattern.compile(JS_ROUTES_CALL_REGEX)

  private val CHENNAI_CONFIG_FILE = "chennai.json"

  /** Languages whose routes are tagged by `tagJavaRoutes`.
    *
    * NB: shorter than the JVM lists in `CdxPass` and `DefaultSemantics`, which also carry
    * ANDROID/APK/DEX. The three are deliberately not shared - widening this one would start tagging
    * routes in Android graphs, which is a tagging change rather than a refactor.
    */
  private val JVM_ROUTE_LANGUAGES: Set[String] =
      Set(Languages.JAVA, Languages.JAVASRC, "JAR", "JIMPLE")

  // ---------------------------------------------------------------------
  // Angular / React / Vue recognizers
  // ---------------------------------------------------------------------

  // Route tables in Vue (`createRouter({ routes })`), Angular
  // (`RouterModule.forRoot(routes)`, `provideRouter(routes)`) and React Router
  // (`createBrowserRouter([{ path, element }])`) all lower to the same shape:
  // an array of anonymous objects whose properties are assigned one by one -
  //   _tmp_1.path = "/about/:id"
  //   _tmp_1.component = About
  // A temp carrying `.path` plus one of these siblings is a route record. The whole recogniser
  // only runs when a router package is imported, which is what keeps unrelated `{ path, ... }`
  // objects out; the sibling keys are then split by how route-specific they are.
  //
  // Strong keys name a thing to render or somewhere to go, and occur on little else: a record
  // carrying one is a route whatever its path looks like (React Router and Vue child routes use
  // bare relative segments - `{ path: 'users', component: Users }`).
  private val ROUTE_RECORD_STRONG_KEYS =
      Set(
        "component",
        "components",
        "element",
        "redirect",
        "pathMatch",
        // Angular lazy routes (`loadChildren`, and `loadComponent` for standalone components)
        // and React Router's `lazy` - the handler arrives through a dynamic import, so there is
        // no identifier to resolve, but the record is unambiguously a route.
        "loadChildren",
        "loadComponent",
        "lazy"
      )

  // Weak keys are real route-record keys too - `{ path: '/admin', children: [...] }` is the
  // standard Vue Router and Angular nesting idiom, and `loader`/`action` are React Router data
  // routes - but they also occur on file trees, webpack configs and menu structures. A record
  // carrying only a weak key therefore additionally has to have a route-shaped path.
  private val ROUTE_RECORD_WEAK_KEYS = Set("children", "loader", "action")

  private val ROUTE_RECORD_SIBLING_KEYS = ROUTE_RECORD_STRONG_KEYS ++ ROUTE_RECORD_WEAK_KEYS

  private val ROUTER_PACKAGES = Seq("vue-router", "@angular", "react-router", "nuxt")

  private val NODE_SERVER_PACKAGES = Seq(
    "express",
    "koa",
    "@koa",
    "fastify",
    "@hapi",
    "hapi",
    "restify",
    "polka",
    "connect",
    "micro",
    "@nestjs",
    "hono",
    "@feathersjs",
    "sails",
    "loopback",
    "@loopback"
  )

  private val REQUEST_CLIENT_PACKAGES =
      Seq("axios", "ky", "ofetch", "redaxios", "wretch", "superagent")

  private val FRONTEND_PACKAGES = Seq(
    "react",
    "react-dom",
    "vue",
    "@angular",
    "svelte",
    "@sveltejs",
    "solid-js",
    "preact",
    "lit",
    "@builder.io/qwik",
    "@qwik.dev",
    "@ember",
    "jquery",
    "next",
    "nuxt",
    "astro"
  )

  /** True when any import comes from one of the given npm packages. ESM imports lower to
    * `<package>:<name>` and `require(...)` to the bare specifier, so the package is the text before
    * the first colon.
    */
  private def usesPackages(packagePrefixes: String*): Boolean =
      atom.imports.importedEntity.exists { e =>
        val pkg = e.takeWhile(_ != ':')
        packagePrefixes.exists(p => pkg == p || pkg.startsWith(s"$p/") || pkg.startsWith(s"$p-"))
      }

  /** Emitted-tag memo. Several recognisers in this pass reach the same boundary from different
    * angles - the controller-file heuristic and the Next.js file conventions both tag a handler's
    * parameters, and a React component's props are tagged both as a routed handler and as a
    * component - and duplicate TAG nodes with the same name surface in downstream output. Tags
    * emitted by other passes (EasyTagsPass) are not covered; this only deduplicates within this
    * pass.
    *
    * Cleared at the top of `run`: the memo is instance state, so without the reset a second
    * `createAndApply()` on the same instance would silently emit nothing at all.
    */
  private val emittedTags = scala.collection.mutable.HashSet.empty[(Long, String)]

  private def storeTag[T <: io.shiftleft.codepropertygraph.generated.nodes.StoredNode](
    nodes: Iterator[T],
    tag: String,
    dstGraph: DiffGraphBuilder
  ): Unit =
      nodes
          .filter(n => emittedTags.add((n.id, tag)))
          .newTagNode(tag)
          .store()(using dstGraph)

  /** A key/value tag on one node, deduplicated through this pass's memo like [[storeTag]]. */
  private def storeTagPair[T <: io.shiftleft.codepropertygraph.generated.nodes.StoredNode](
    node: T,
    tag: String,
    value: String,
    dstGraph: DiffGraphBuilder
  ): Unit =
      if emittedTags.add((node.id, s"$tag=$value")) then
        Iterator(node).newTagNodePair(tag, value).store()(using dstGraph)

  private def language: String = atom.metaData.language.headOption.getOrElse("")

  /** The graph's import entities, materialised once. The Java recognisers consult imports ~10 times
    * per graph; each `cpg.imports.importedEntity.l` is a full traversal, so the set is computed
    * once here and every gate reads it.
    */
  private lazy val importEntities: Seq[String] = atom.imports.importedEntity.to(Seq)

  /** True when the graph imports anything under one of the given roots - equality, a prefix
    * (`root.`), or an interior segment (`.root.`). The trailing-segment arm (`endsWith(".root")`)
    * is deliberately absent: a root like `redis` would otherwise match any package merely ending in
    * `.redis`.
    */
  private def usesImports(roots: String*): Boolean =
      importEntities.exists { entity =>
          roots.exists(root =>
              entity == root || entity.startsWith(s"$root.") || entity.contains(s".$root.")
          )
      }

  override def run(dstGraph: DiffGraphBuilder): Unit =
    emittedTags.clear()
    tagFrameworkRoutes(dstGraph)
    processChennaiConfig(dstGraph)

  private def tagFrameworkRoutes(dstGraph: DiffGraphBuilder): Unit =
      language match
        case lang if lang == Languages.PYTHON || lang == Languages.PYTHONSRC =>
            tagPythonRoutes(dstGraph)
        case lang if lang == Languages.NEWC || lang == Languages.C =>
            tagCRoutes(dstGraph)
        case lang if lang == Languages.PHP =>
            tagPhpRoutes(dstGraph)
        case lang if lang == Languages.RUBYSRC =>
            tagRubyRoutes(dstGraph)
        case lang if lang == Languages.JSSRC || lang == Languages.JAVASCRIPT =>
            tagJsRoutes(dstGraph)
        case lang if JVM_ROUTE_LANGUAGES.contains(lang) =>
            tagJavaRoutes(dstGraph)
        case _ => // No specific routing for this language
  private def tagJsRoutes(dstGraph: DiffGraphBuilder): Unit =
    val routeCalls = atom.call.filter { c =>
        JsRoutesCallPattern.matcher(c.methodFullName).matches() ||
        JsRoutesCallPattern.matcher(c.code).matches()
    }
    routeCalls.foreach { call =>
      call.argument
          .isLiteral
          .headOption
          .newTagNode(FRAMEWORK_ROUTE).store()(using dstGraph)
      // The handler is found by walking its REF edge. A generic REF walk, not
      // MethodRef.referencedMethod: that accessor throws when the linker could not resolve a
      // reference (unresolved source-form refs carry no REF edge), and an unresolvable handler
      // must be skipped, not fatal to the pass.
      call.argument
          .lastOption
          .flatMap(arg => arg.start.out(EdgeTypes.REF).collectFirst { case m: Method => m })
          .foreach { handlerMethod =>
            val params = handlerMethod.parameter.l.sortBy(_.order)
            if params.nonEmpty then
              Iterator(params.head).newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
            if params.size >= 2 then
              Iterator(params(1)).newTagNode(FRAMEWORK_OUTPUT).store()(using dstGraph)
          }
    }
    // Every parameter of a function in a file whose path mentions a route, controller or api is
    // web-facing: the Node server convention (`routes/users.js`, `controllers/`). In a frontend
    // project the same words name API CLIENTS (`lib/api-client.ts`, `album-api.ts`) and router
    // directories, whose parameters are the app's own values; there the framework recognizers
    // find the real entry points, so the heuristic runs only alongside a Node server framework or
    // where no frontend framework is in sight. Alongside one (a mock server in a frontend repo), a
    // file that makes requests or imports a frontend framework is still a client, not a
    // controller - unless it imports the server framework itself.
    val nodeServer = usesPackages(NODE_SERVER_PACKAGES*)
    val frontend   = usesPackages(FRONTEND_PACKAGES*)
    if nodeServer || !frontend then
      lazy val modules = JsModules(atom)
      def isClientFile(file: File): Boolean =
        val imported = modules.importsOf(file.name).flatMap(_.packageName)
        def importsAny(pkgs: Seq[String]) =
            imported.exists(p => pkgs.exists(JsModules.packageMatches(p, _)))
        !importsAny(NODE_SERVER_PACKAGES) && (
          importsAny(FRONTEND_PACKAGES ++ REQUEST_CLIENT_PACKAGES) ||
              file.method.ast.isCall.nameExact("fetch", "$fetch").nonEmpty
        )
      val controllerMethods = atom.file.name(".*(route|controller|api).*(js|ts|jsx|tsx)")
          .filterNot(f => frontend && isClientFile(f))
          .method
          .internal
          .filterNot(_.name.contains("<"))
      // Through storeTag: the framework recognizers reach some of the same parameters, and
      // duplicate TAG nodes would surface in downstream output.
      storeTag(
        controllerMethods.parameter.filterNot(_.name == "this"),
        FRAMEWORK_INPUT,
        dstGraph
      )
    end if
    tagRouteTableRecords(dstGraph)
    // Framework sources, sinks and sanitisers (browser platform, Angular, ...), sharing this pass's
    // tag memo so a node reached here and above is tagged once.
    JsRecognizers.run(atom, JsTagger(dstGraph, emittedTags))
  end tagJsRoutes

  /** Tag a handler method (a component or function a route renders) and its first parameter as the
    * web-facing boundary: the method becomes a route entrypoint and its first parameter - the
    * component props - web-facing input.
    */
  private def tagHandlerMethod(handler: Method, dstGraph: DiffGraphBuilder): Unit =
    storeTag(Iterator(handler), FRAMEWORK_ROUTE, dstGraph)
    handler.parameter
        .filterNot(_.name == "this")
        .headOption
        .foreach(p => storeTag(Iterator(p), FRAMEWORK_INPUT, dstGraph))

  // Only full names are indexed, so a lookup by name visits every method of the graph. The
  // lookups made once per route or hook registration share one index, in graph order per name.
  private lazy val methodsByName: Map[String, List[Method]] = atom.method.l.groupBy(_.name)

  private def internalMethodNamed(name: String): Option[Method] =
      methodsByName.getOrElse(name, Nil).find(!_.isExternal)

  /** Resolve a route-record's `component`/`element` value to the handler method it names.
    *
    * Function components reference the method directly. Failing that, the method is looked up by
    * name in the identifier's own FILE first - component names like `Home`, `Layout`, `Index`
    * collide freely across a monorepo, and the same-file match is the one that is almost always
    * meant - before falling back to any internal method with that name.
    */
  private def resolveComponentMethod(identifier: Identifier): Option[Method] =
      identifier.refsTo.collectFirst { case m: Method => m }.orElse {
          identifier.file.method.internal.nameExact(identifier.name).headOption
              .orElse(internalMethodNamed(identifier.name))
      }

  /** The tag name of a JSX element's code (`<Profile />` -> `Profile`), when it names a component.
    *
    * A `element={<Profile />}` value lowers to TEMPLATE_DOM nodes only - the JSXIdentifier tag
    * carries no identifier node and no reference edge - so the component can only be resolved from
    * the element's own code. Lowercase tags are host elements (`div`), not components.
    */
  private def jsxComponentName(domCode: String): Option[String] =
    val name = domCode.drop(1).takeWhile(c => c != ' ' && c != '>' && c != '/')
    Option.when(name.nonEmpty && name.charAt(0).isUpper)(name)

  /** The literal's value with its surrounding quotes removed. */
  private def literalValue(code: String): String =
      if code.length >= 2 && (code.head == '"' || code.head == '\'') && code.last == code.head then
        code.substring(1, code.length - 1)
      else code

  /** A relative filesystem path (`./src`, `../lib`) - never a route, whatever it sits next to. */
  private def isFilesystemPath(code: String): Boolean =
    val value = literalValue(code)
    value.startsWith("./") || value.startsWith("../")

  /** A route-shaped path: absolute (`/admin`), parameterised (`/users/:id`, `[slug]`) or a
    * wildcard. Required of a record that carries only a weak sibling key, where the path is the
    * only thing telling a nested route apart from a file tree or a menu structure.
    */
  private def looksLikeRoutePath(code: String): Boolean =
    val value = literalValue(code)
    !isFilesystemPath(code) &&
    (value.startsWith("/") || value.contains(":") || value.contains("*") || value.contains("["))

  /** Route-table records shared by Vue, Angular and React Router.
    *
    * `{ path: '/about/:id', component: About }` lowers to `_tmp_1.path = "/about/:id"` and
    * `_tmp_1.component = About` assignments. A temp with a `.path` assignment plus a route-record
    * sibling key is a route record; the path literal is tagged `framework-route`, and the component
    * the record renders is resolved to its method and tagged as a handler.
    *
    * Keyed on the containing method plus the base identifier's name: the synthesized `_tmp_N` names
    * are unique within a method but not across files, and they carry no REF edges to a local that
    * could be keyed on instead.
    *
    * Precision comes from three independent controls, because a bad route is not merely a noisy tag
    *   - it surfaces in user-visible slice output as an application route:
    *     - a router-package import is required at all (a `{ path, children }` file tree or a `{
    *       path, loader }` webpack config in a router-less project is never looked at);
    *     - a strong sibling key (something to render or somewhere to go) admits any path, while a
    *       weak-only record (`children`/`loader`/`action`, which also describe trees and menus)
    *       must additionally have a route-shaped path;
    *     - a relative filesystem path value (`./`, `../`) is never a route.
    *
    * The conservative edge of the middle control: an Angular parent route written with a bare
    * relative path and no component - `{ path: 'admin', children: [...] }` - is not recognised,
    * while `{ path: '/admin', children: [...] }` is. Its children, which carry components, are
    * recognised either way.
    */
  private def tagRouteTableRecords(dstGraph: DiffGraphBuilder): Unit =
    if !usesPackages(ROUTER_PACKAGES*) then return

    // (method, baseName) -> key -> assignment call, for every `_tmp.key = value` property
    // assignment whose key is `path` or a route-record sibling key. Keying on the extracted key
    // (rather than a `.path` code substring) keeps the SIBLING assignments in the collection -
    // a `component` assignment's code contains no ".path" - and drops every unrelated property
    // assignment before the grouping.
    val interestingKeys = "path" +: ROUTE_RECORD_SIBLING_KEYS.toSeq
    val propAssignments = atom.call
        .nameExact(Operators.assignment)
        .flatMap { call =>
            call.argument
                .isCall
                .nameExact(Operators.fieldAccess)
                .headOption
                .flatMap { fieldAccess =>
                  val key = fieldAccess.code.substring(fieldAccess.code.lastIndexOf('.') + 1)
                  fieldAccess.argument.isIdentifier.headOption.map { base =>
                      ((call.method, base.name), key, call)
                  }
                }
        }
        .filter((_, key, _) => interestingKeys.contains(key))
        .l

    val byTemp = propAssignments.groupBy(_._1)
    byTemp.foreach { case (_, assignments) =>
        val keys      = assignments.map(_._2).toSet
        val hasStrong = keys.exists(ROUTE_RECORD_STRONG_KEYS)
        val hasWeak   = keys.exists(ROUTE_RECORD_WEAK_KEYS)
        if keys.contains("path") && (hasStrong || hasWeak) then
          assignments.foreach {
              case (_, "path", call) =>
                  call.argument.isLiteral.headOption
                      .filter(lit =>
                          if hasStrong then !isFilesystemPath(lit.code)
                          else looksLikeRoutePath(lit.code)
                      )
                      .foreach(lit => storeTag(Iterator(lit), FRAMEWORK_ROUTE, dstGraph))
              case (_, key, call) if key == "component" || key == "element" =>
                  call.argument.isIdentifier.headOption match
                    case Some(ident) =>
                        resolveComponentMethod(ident).foreach(tagHandlerMethod(_, dstGraph))
                    case None =>
                        // `element: <App />` keeps no identifier; the component is the JSX
                        // tag named in the assigned code.
                        call.argument.l.headOption
                            .map(_.code)
                            .flatMap(jsxComponentName)
                            .orElse(jsxComponentName(call.code))
                            .flatMap(internalMethodNamed)
                            .foreach(tagHandlerMethod(_, dstGraph))
              case _ => // not a handler-carrying key
          }
        end if
    }
  end tagRouteTableRecords

  // =============================================================================================
  // Java (javasrc2cpg and the JVM byte-code frontends). The shapes and collision gates are
  // documented in [[JavaFrameworks]]; each recognizer below names the family it covers.
  // =============================================================================================

  private val JAVA_GRPC_TAG = "grpc-service"

  /** Tag a routed Java method and its parameters: the method is the entrypoint (framework-route),
    * its non-`this` parameters are web-facing input, and in a response-writing context (a
    * \@RestController handler, a servlet) the method's return is the output boundary.
    */
  private def tagJavaHandlerMethod(
    handler: Method,
    dstGraph: DiffGraphBuilder,
    responseWriting: Boolean = false
  ): Unit =
    storeTag(Iterator(handler), FRAMEWORK_ROUTE, dstGraph)
    storeTag(
      handler.parameter.filterNot(_.name == "this"),
      FRAMEWORK_INPUT,
      dstGraph
    )
    if responseWriting then
      storeTag(Iterator(handler.methodReturn), FRAMEWORK_OUTPUT, dstGraph)

  /** The route literals of a mapping annotation (`@GetMapping("/users")`), from its `value` and
    * `path` members only - a NormalAnnotationExpr may also carry `produces`/`consumes`/ `headers`,
    * whose string values are media types, not routes.
    *
    * A route value is either absolute (`"/users"`, including the root `"/"`) or a relative segment
    * (`"users"`, normal when a class-level `@RequestMapping` supplies the prefix) - so a leading
    * slash is NOT required. The class-level prefix is not composed onto the method-level literal;
    * consumers that need full paths join them (the class-level mapping is taggable the same way).
    *
    * javasrc2cpg lowers each string element to an ANNOTATION_LITERAL (untaggable - no TAGGED_BY
    * support) plus a real LITERAL duplicate; the tag goes to the LITERAL. An array member
    * (`@RequestMapping({"/a", "/b"})`) contributes one literal per element.
    *
    * `.ast` is deliberate despite the general rule against subtree walks: the walk starts at the
    * matched `value`/`path` member assignment, whose subtree is that member's own literals - a
    * handful of nodes bounded by the annotation, not a method body, and the only alternative is
    * hand-rolling the astChildren recursion this one hop replaces.
    */
  private def javaRouteLiterals(method: Method, annotationNames: Seq[String]): Iterator[Literal] =
      method.annotation
          .name(annotationNames.mkString("|"))
          .parameterAssign
          .where(_.parameter.code("^(value|path)$"))
          .ast
          .isLiteral
          .filter(l => looksLikeRouteValue(l.code))

  /** Literals of named members of the named annotations on `method`, without the route-shaped
    * whitelist of [[javaRouteLiterals]]: a `regex` member holds a regular expression, whose
    * metacharacters that whitelist rejects. `.ast` is deliberate for the same reason as there - the
    * walk is bounded by the annotation's own member assignment.
    */
  private def annotationMemberLiterals(
    method: Method,
    annotationNames: Seq[String],
    memberNames: Seq[String]
  ): List[Literal] =
      method.annotation
          .name(annotationNames.mkString("|"))
          .parameterAssign
          .where(_.parameter.code(s"^(${memberNames.mkString("|")})$$"))
          .ast
          .isLiteral
          .l

  /** The path Quarkus serves for a `@Route` method that declares neither `path` nor `regex`: the
    * method name de-camel-cased and the segments joined with hyphens (`greetingsQueryParam` ->
    * `greetings-query-param`), per `Route`'s documentation.
    */
  private def decamelised(name: String): String =
      name.replaceAll("([a-z0-9])([A-Z])", "$1-$2").toLowerCase

  private val lineageCache = scala.collection.mutable.HashMap.empty[String, List[TypeDecl]]

  /** A type and its ancestors in the project, nearest first. Memoized per pass instance: handler
    * resolution asks for the lineage of every bean class.
    */
  private def typeLineage(td: TypeDecl): List[TypeDecl] =
      lineageCache.getOrElseUpdate(
        td.fullName,
        TypeLineage.of(td, (_, name) => atom.typeDecl.fullNameExact(name).headOption)
      )

  /** Route literals declared by the annotations on a handler's own TYPE - the class-level
    * `@RequestMapping("/api")` or JAX-RS `@Path("/api")` that every method route hangs off.
    *
    * `.ast` is deliberate, as in [[javaRouteLiterals]]: the walk starts at the matched member
    * assignment, whose subtree is that member's own literals - bounded by the annotation, not a
    * method body.
    */
  private def classRouteLiterals(method: Method, annotationNames: Seq[String]): Iterator[Literal] =
      method.typeDecl.toList.iterator.flatMap(td => ownClassRouteLiterals(td, annotationNames))

  private def ownClassRouteLiterals(td: TypeDecl, annotationNames: Seq[String]): List[Literal] =
      td.annotation
          .name(annotationNames.mkString("|"))
          .parameterAssign
          .where(_.parameter.code("^(value|path)$"))
          .ast
          .isLiteral
          .filter(l => looksLikeRouteValue(l.code))
          .l

  /** The type-level prefix Spring applies to a handler served by `bean`: the mapping on the nearest
    * type in its lineage that declares one. Spring looks the type-level mapping up through the
    * superclasses and stops at the first, so prefixes never compose.
    */
  private def springClassRouteLiterals(
    bean: TypeDecl,
    annotationNames: Seq[String]
  ): List[Literal] =
      typeLineage(bean).iterator
          .filter(_.annotation.name(annotationNames.mkString("|")).nonEmpty)
          .map(t => ownClassRouteLiterals(t, annotationNames))
          .nextOption()
          .getOrElse(Nil)

  /** Records the route a handler actually serves, as a `route-path` tag on the METHOD.
    *
    * The literals alone do not say this. A class-level `@RequestMapping("/api")` and a method-level
    * `@GetMapping("/users")` are two separate strings in the graph, and the route that exists at
    * runtime - `/api/users` - is written nowhere. A consumer reading the tagged literals has to
    * rediscover the pairing and the joining rules to report which endpoint a finding is on.
    *
    * Both halves may be declared several times (`@RequestMapping({"/api", "/v2"})`), in which case
    * every combination is a real route and each is recorded. A handler with no class-level prefix
    * keeps its own paths, and a class-level prefix with no method-level path (`@RequestMapping` on
    * the class, `@GetMapping` with no value) is itself the route.
    *
    * Both literal sets are supplied by the caller - the same sets it tags FRAMEWORK_ROUTE on - so
    * the annotation queries run once per handler instead of once per consumer.
    */
  private def tagComposedRoutes(
    handler: Method,
    classLiterals: List[Literal],
    methodLiterals: List[Literal],
    dstGraph: DiffGraphBuilder
  ): Unit =
    val prefixes = classLiterals.map(l => unquote(l.code)).distinct
    val paths    = methodLiterals.map(l => unquote(l.code)).distinct
    val composed = (prefixes, paths) match
      case (Nil, Nil) => Nil
      case (Nil, ps)  => ps
      case (pre, Nil) => pre
      case (pre, ps)  => for p <- pre; s <- ps yield joinRoute(p, s)
    composed.distinct.foreach(route =>
        Iterator(handler).newTagNodePair(ROUTE_PATH, route).store()(using dstGraph)
    )

  /** The HTTP verb a Spring mapping annotation names, where it names one. `@RequestMapping` does
    * not - its verb is a `method = RequestMethod.X` member, or absent, meaning every verb - so it
    * contributes no `http-method` tag rather than a guess.
    */
  private def springHttpMethod(annotationName: String): Option[String] =
      Option(annotationName)
          .filter(_.endsWith("Mapping"))
          .map(_.stripSuffix("Mapping").toUpperCase)
          .filter(verb => verb.nonEmpty && verb != "REQUEST")

  /** `/api` + `users` and `/api/` + `/users` both make `/api/users`. */
  private def joinRoute(prefix: String, path: String): String =
    val head = prefix.stripSuffix("/")
    val tail = path.stripPrefix("/")
    if tail.isEmpty then (if head.isEmpty then "/" else head)
    else s"$head/$tail"

  private def unquote(code: String): String =
      if code.length >= 2 && code.head == '"' && code.last == '"' then
        code.substring(1, code.length - 1)
      else code

  /** A quoted annotation value that names a route: the root route, an absolute path, or a relative
    * segment (letters, digits, `-`, `_`, `.`, `*`, and `{param}`/`[param]` markers).
    *
    * The character whitelist only rejects strings that cannot be paths at all (spaces, quotes, `@`,
    * `=`); it does NOT separate a route from a media type - `application/json` passes it. Media
    * types are excluded upstream instead, by reading only the `value` and `path` members.
    */
  private def looksLikeRouteValue(code: String): Boolean =
      if code.length < 2 || code.head != '"' || code.last != '"' then false
      else
        val value = code.substring(1, code.length - 1)
        value.nonEmpty &&
        value.forall(c =>
            c.isLetterOrDigit || c == '/' || c == '-' || c == '_' || c == '.' || c == '*' ||
                c == '{' || c == '}' || c == '[' || c == ']' || c == ':' || c == '+'
        )

  /** Java framework boundaries.
    *
    * HTTP is covered three ways because Java web code comes in three shapes:
    *   - annotation-mapped controllers (Spring MVC/WebFlux, JAX-RS/Jakarta, Micronaut): the mapping
    *     annotation names the route, the annotated method is the handler;
    *   - servlet overrides: the entrypoint is the method NAME (doGet/...), disambiguated by the
    *     servlet parameter types;
    *   - router DSLs (Vert.x, Javalin, Spark): `router.get("/path").handler(this::handle)` - the
    *     route is a string literal on a receiver-named call, the handler a method reference or
    *     lambda argument.
    *
    * The remaining families tag their respective boundaries: gRPC service methods (bidirectional
    * StreamObserver), database statement calls, AI/LLM model invocations, MCP tool methods,
    * cloud/serverless handlers, native (JNI/FFM) interop, and message listeners.
    */
  private def tagJavaRoutes(dstGraph: DiffGraphBuilder): Unit =
    val http = JavaFrameworks.Http

    // ---- Spring MVC/WebFlux --------------------------------------------------------------
    // @GetMapping("/users/{id}") String getUser(@RequestParam String id): the mapping
    // annotation makes the method a route; @RequestParam/@RequestBody/... parameters are
    // web-facing; a @RestController's handler returns the response body.
    val springHandlers = atom.method
        .where(_.annotation.name(http.springMappingAnnotations.mkString("|")))
        .l
    // Handlers across inheritance. Spring serves a mapped method on every bean class that
    // inherits it: through an unannotated override (the tag lands on the override) or by
    // inheritance alone (the tag lands on the declared method), under the bean's own type-level
    // prefix. An override that carries a mapping of its own replaces the base mapping. A role is
    // (node to tag, method whose annotation maps it, bean class that serves it).
    val handlerRoles: List[(Method, Method, TypeDecl)] =
      def isAbstract(td: TypeDecl): Boolean =
          td.astChildren.isModifier.modifierType(ModifierTypes.ABSTRACT).nonEmpty
      def isBean(td: TypeDecl): Boolean =
          !isAbstract(td) &&
              td.annotation.name(http.springControllerAnnotations.mkString("|")).nonEmpty
      // Declared parameters without the implicit `this`, generics erased to the raw type.
      def parameterTypes(m: Method): List[String] =
          m.parameter.l.filterNot(_.name == "this").sortBy(_.index)
              .map(_.typeFullName.takeWhile(_ != '<').trim)
      // `candidate` overrides `base`: same name and arity, and each parameter type equal, or the
      // base's a type variable (erased to Object, or kept as a bare capital).
      def overrides(candidate: Method, base: Method): Boolean =
          candidate.name == base.name && {
              val mine   = parameterTypes(candidate)
              val theirs = parameterTypes(base)
              mine.size == theirs.size && mine.zip(theirs).forall { (m, t) =>
                  m == t || t == "java.lang.Object" || t.matches("[A-Z][A-Za-z0-9]?")
              }
          }
      def isMapped(m: Method): Boolean =
          m.annotation.name(http.springMappingAnnotations.mkString("|")).nonEmpty
      val projectTypes = atom.typeDecl.isExternal(false).l
      val descendantsOf: Map[String, List[TypeDecl]] =
          projectTypes.flatMap(t => typeLineage(t).tail.map(a => a.fullName -> t))
              .groupMap(_._1)(_._2)
      springHandlers.flatMap { annotated =>
          annotated.typeDecl.toList.flatMap { owner =>
            val beans = descendantsOf.getOrElse(owner.fullName, Nil).filter(isBean)
            // The declaring class serves the handler itself when it is a bean, and also when
            // nothing in the project extends it as one: a controller whose stereotype comes
            // from elsewhere (a meta-annotation, XML configuration) keeps its routes.
            val contexts =
                (if isBean(owner) || (beans.isEmpty && !isAbstract(owner)) then List(owner)
                 else Nil) ++ beans
            contexts.distinctBy(_.id()).flatMap { context =>
              // the implementation and the mapping Spring uses for this bean: the nearest
              // method in the lineage that overrides the annotated one, and the nearest of
              // those that carries a mapping
              val chain = typeLineage(context).takeWhile(_.fullName != owner.fullName)
                  .flatMap(_.method.isExternal(false).filter(overrides(_, annotated)).headOption)
              val implementation = chain.headOption.getOrElse(annotated)
              val mapping        = chain.find(isMapped).getOrElse(annotated)
              Option.when(mapping.id() == annotated.id())((implementation, annotated, context))
            }
          }
      }.distinctBy(r => (r._1.id(), r._3.id()))
    end handlerRoles
    handlerRoles.foreach { (handler, source, context) =>
      // One traversal per literal set per handler: the tags below and tagComposedRoutes are the
      // same queries, and running them per consumer doubled the annotation traversals.
      val methodLiterals = javaRouteLiterals(source, http.springMappingAnnotations).l
      val classLiterals  = springClassRouteLiterals(context, http.springMappingAnnotations)
      methodLiterals.foreach(lit => storeTag(Iterator(lit), FRAMEWORK_ROUTE, dstGraph))
      // A class-level @RequestMapping is a route of its own (the prefix every method route
      // hangs off); tag it wherever the handler's type declares one.
      classLiterals.foreach(lit => storeTag(Iterator(lit), FRAMEWORK_ROUTE, dstGraph))
      tagComposedRoutes(handler, classLiterals, methodLiterals, dstGraph)
    }
    // Verb and handler-entrypoint tags once per handler node, response-writing judged over every
    // bean the node serves: an inherited handler of a @RestController subclass writes the
    // response even when its declaring base carries no stereotype.
    handlerRoles.groupBy(_._1.id()).foreach { case (_, roles) =>
        val (handler, source, _) = roles.head
        source.annotation
            .name(http.springMappingAnnotations.mkString("|"))
            .name
            .flatMap(springHttpMethod)
            .foreach(verb =>
                Iterator(handler).newTagNodePair(HTTP_METHOD, verb).store()(using dstGraph)
            )
        val inRestController = roles.exists { case (_, _, context) =>
            typeLineage(context).exists { td =>
                td.annotation.name(http.springControllerAnnotations.mkString("|")).nonEmpty
            }
        }
        tagJavaHandlerMethod(handler, dstGraph, responseWriting = inRestController)
    }

    // Parameters carrying request-data annotations are web-facing even on methods that carry
    // no mapping annotation of their own (a helper invoked by a handler, or a Spring event
    // listener) - the annotation itself is the declaration.
    storeTag(
      atom.parameter.where(_.annotation.name(http.springParamAnnotations.mkString("|"))),
      FRAMEWORK_INPUT,
      dstGraph
    )

    // ---- JAX-RS / Jakarta REST (RESTEasy, Quarkus, Micronaut-compatible) -----------------
    val usesJaxRs = usesImports(http.jaxRsImportRoots*)
    if usesJaxRs then
      val resourceMethods = atom.method
          .where(_.annotation.name((http.jaxRsVerbAnnotations :+ http.jaxRsPathAnnotation)
              .mkString("|")))
          .l
      resourceMethods.foreach { handler =>
        // `.ast` here walks the @Path annotation's own subtree - annotation, its member
        // assignment, the literals - a handful of nodes, not a method body; same reasoning as
        // javaRouteLiterals.
        //
        // NB this filter is stricter than `javaRouteLiterals`, which the tagComposedRoutes call
        // below uses for the same annotations: it takes only absolute paths beyond the root, so a
        // relative `@Path("users")` composes into a route-path but gets no framework-route tag of
        // its own. The divergence predates the helpers and no rationale for it is recorded - JAX-RS
        // method paths are relative as often as Spring's. Reconciling them changes what gets
        // tagged (a change to existing results), so it is flagged here rather than
        // folded in; it needs its own test and justification.
        handler.annotation
            .name(http.jaxRsPathAnnotation)
            .ast
            .isLiteral
            .filter(l => l.code.startsWith("\"/") && l.code.length > 3)
            .foreach(lit => storeTag(Iterator(lit), FRAMEWORK_ROUTE, dstGraph))
        // JAX-RS composes the same way Spring does: `@Path` on the resource class is the prefix for
        // the `@Path` on each method.
        tagComposedRoutes(
          handler,
          classRouteLiterals(handler, Seq(http.jaxRsPathAnnotation)).l,
          javaRouteLiterals(handler, Seq(http.jaxRsPathAnnotation)).l,
          dstGraph
        )
        handler.annotation
            .name(http.jaxRsVerbAnnotations.mkString("|"))
            .name
            .foreach(verb =>
                Iterator(handler).newTagNodePair(HTTP_METHOD, verb.toUpperCase).store()(using
                dstGraph)
            )
        tagJavaHandlerMethod(handler, dstGraph, responseWriting = true)
      }
      storeTag(
        atom.parameter.where(_.annotation.name(http.jaxRsParamAnnotations.mkString("|"))),
        FRAMEWORK_INPUT,
        dstGraph
      )
    end if

    // RESTEasy Reactive's own request-data annotations (Quarkus REST). Siblings of the JAX-RS set
    // rather than part of it, because `org.jboss.resteasy.reactive` is imported on its own; today
    // such a parameter is only tagged because every parameter of a resource method is - the
    // explicit list pins the intent independently of the whole-method rule.
    if usesImports(http.resteasyReactiveImportRoot) then
      storeTag(
        atom.parameter.where(
          _.annotation.name(http.resteasyReactiveParamAnnotations.mkString("|"))
        ),
        FRAMEWORK_INPUT,
        dstGraph
      )

    // ---- Micronaut @Controller methods ---------------------------------------------------
    if usesImports(http.micronautImportRoots*) then
      atom.method
          .where(_.annotation.name("Get|Post|Put|Delete|Patch|Head|Options"))
          .l
          .foreach(handler =>
            javaRouteLiterals(
              handler,
              Seq("Get", "Post", "Put", "Delete", "Patch", "Head", "Options")
            )
                .foreach(lit => storeTag(Iterator(lit), FRAMEWORK_ROUTE, dstGraph))
            tagJavaHandlerMethod(handler, dstGraph, responseWriting = true)
          )

    // ---- Quarkus declarative reactive routes (@Route) -------------------------------------
    // `io.quarkus.vertx.web.Route` declares the handler method itself: the `path`/`regex` member is
    // the route (the regex wins when both are set), `@Param`/`@Header`/`@Body` parameters are
    // request data, and a non-void return IS the response body. `RouteBase(path = ...)` prefixes
    // every method route of the class, composed the way the JAX-RS class `@Path` is.
    if usesImports(http.quarkusRouteImportRoot) then
      atom.method
          .where(_.annotation.name(http.quarkusRouteAnnotations.mkString("|")))
          .l
          .foreach { handler =>
            val pathLiterals =
                annotationMemberLiterals(handler, http.quarkusRouteAnnotations, Seq("path"))
            val routeLiterals =
              // "If both path() and regex() are set the regular expression is used for matching"
              // (Route's javadoc), so the regex shadows the path rather than joining it.
              val regexLiterals =
                  annotationMemberLiterals(handler, http.quarkusRouteAnnotations, Seq("regex"))
              if regexLiterals.nonEmpty then regexLiterals else pathLiterals
            routeLiterals.foreach(lit => storeTag(Iterator(lit), FRAMEWORK_ROUTE, dstGraph))
            val baseLiterals =
                classRouteLiterals(handler, Seq(http.quarkusRouteBaseAnnotation)).l
            tagComposedRoutes(handler, baseLiterals, routeLiterals, dstGraph)
            // With neither member set, the served path is derived from the method name by
            // de-camel-casing it and joining the segments with hyphens (Route's javadoc); there is
            // no literal to tag, so the derived route is recorded as the handler's route-path.
            if routeLiterals.isEmpty && baseLiterals.isEmpty then
              Iterator(handler)
                  .newTagNodePair(ROUTE_PATH, s"/${decamelised(handler.name)}")
                  .store()(using dstGraph)
            storeTag(
              handler.parameter
                  .where(_.annotation.name(http.quarkusRouteParamAnnotations.mkString("|"))),
              FRAMEWORK_INPUT,
              dstGraph
            )
            tagJavaHandlerMethod(handler, dstGraph, responseWriting = true)
          }
      // A @RouteFilter method runs on every request: a route with no path of its own. Its
      // RoutingContext parameter is input through the type rule below.
      storeTag(
        atom.method.where(_.annotation.name(http.quarkusRouteFilterAnnotation)),
        FRAMEWORK_ROUTE,
        dstGraph
      )
    end if

    // ---- Servlets ------------------------------------------------------------------------
    // doGet/doPost/... overrides are recognised by shape: a servlet method has a request or
    // response parameter. That gate keeps a user `service()` method untagged.
    val servletLikeMethods = atom.method
        .name(http.servletMethods.mkString("|"))
        .where(_.parameter.typeFullName(".*(HttpServletRequest|ServletResponse|ServletRequest).*"))
        .l
    servletLikeMethods.foreach { handler =>
      storeTag(Iterator(handler), FRAMEWORK_ROUTE, dstGraph)
      storeTag(
        handler.parameter.filter(p =>
            p.typeFullName.contains("Request") && !p.typeFullName.contains("Response")
        ),
        FRAMEWORK_INPUT,
        dstGraph
      )
      storeTag(
        handler.parameter.filter(_.typeFullName.contains("Response")),
        FRAMEWORK_OUTPUT,
        dstGraph
      )
    }

    // ---- Router DSLs (Vert.x, Javalin, Spark) --------------------------------------------
    // The registration `router.get("/api/items")` carries the route literal; the handler is
    // attached by `.handler(this::handleItems)` / `.handler(ctx -> ...)` or passed as the
    // second registration argument.
    // javasrc2cpg renders an unresolved receiver call as `get("/api/items")` - no receiver
    // prefix - so the registration is matched on the call name plus a route-shaped literal
    // argument, and ONLY in a project that imports a router DSL. A parameter type merely
    // named `*Router*` is not a gate: any project with its own MessageRouter class would have
    // every `map.get("/x")` tagged as a route otherwise.
    val usesRouterDsl = usesImports(http.routerImportRoots*)
    val routerCalls =
        (if usesRouterDsl then
           atom.call
               .name("get|post|put|delete|patch|head|options|route|addRoute")
               .filterNot(_.name.startsWith("<operator"))
               .filter(_.argument.isLiteral.exists(l =>
                   l.code.startsWith("\"/") || l.code.startsWith("'/")
               ))
               .l
         else Nil)
    routerCalls.foreach { call =>
      call.argument.isLiteral
          .filter(l => l.code.startsWith("\"") || l.code.startsWith("'"))
          .headOption
          .foreach(lit => storeTag(Iterator(lit), FRAMEWORK_ROUTE, dstGraph))
      // The handler argument of `app.get("/x", handler)` forms.
      call.argument
          .flatMap {
              case r: MethodRef => resolveJavaMethodRef(r)
              case arg          => arg.start.out(EdgeTypes.REF).collectFirst { case m: Method => m }
          }
          .dedup
          .foreach(m => tagJavaHandlerMethod(m, dstGraph))
    }
    // Same gate as `routerCalls` above, and for the same reason: `handler` and `addHandler` are
    // ordinary names outside a router DSL (logging, exception dispatch, event buses), and every
    // method reference passed to one would otherwise become a route with tainted parameters.
    val handlerAttachments =
        if usesRouterDsl then atom.call.name(http.routerHandlerCallNames.mkString("|")).l else Nil
    handlerAttachments.foreach { call =>
        call.argument
            .flatMap {
                case r: MethodRef => resolveJavaMethodRef(r)
                case arg => arg.start.out(EdgeTypes.REF).collectFirst { case m: Method => m }
            }
            .dedup
            .foreach(m => tagJavaHandlerMethod(m, dstGraph))
    }
    // A RoutingContext parameter is the web-facing input of any handler it appears in; so are
    // Quarkus' RoutingExchange wrapper and a Vert.x HttpServerRequest (core or Mutiny flavour).
    storeTag(
      atom.parameter.typeFullName("(.*[.$])?(RoutingContext|RoutingExchange|HttpServerRequest)"),
      FRAMEWORK_INPUT,
      dstGraph
    )
    // Request-data accessors on the routing context: the returned value is request data.
    storeTag(
      atom.method.parameter
          .typeFullName(".*RoutingContext.*")
          .method
          .call
          .name(http.contextRequestCallNames.mkString("|")),
      FRAMEWORK_INPUT,
      dstGraph
    )
    // Vert.x 5's `rc.body()` returns a RequestBody whose `buffer()` is the raw request body, but
    // `buffer` is an everyday method name: only a receiver the graph resolved to RequestBody
    // qualifies, so a `ByteBuffer.buffer()` elsewhere in the same method stays untagged.
    storeTag(
      atom.call
          .name("buffer")
          .filterNot(_.name.startsWith("<operator"))
          .filter(c =>
              http.requestBodyBufferFullNamePrefixes.exists(p =>
                  c.methodFullName.startsWith(p)
              )
          ),
      FRAMEWORK_INPUT,
      dstGraph
    )

    // ---- gRPC services -------------------------------------------------------------------
    // A service method of the generated base class takes (request, StreamObserver response):
    // the request is input, the observer is the output channel, and onNext/onCompleted calls
    // write to it.
    // `StreamObserver` is gRPC-specific in practice, but the bare-name-under-an-import-gate
    // discipline applies here too - a project with its own StreamObserver gets no routes.
    val rpc = JavaFrameworks.Rpc
    val grpcMethods =
        if usesImports("io.grpc") then
          atom.method.where(_.parameter.typeFullName(".*StreamObserver.*")).l
        else Nil
    grpcMethods.foreach { m =>
      storeTag(Iterator(m), JAVA_GRPC_TAG, dstGraph)
      storeTag(Iterator(m), FRAMEWORK_ROUTE, dstGraph)
      m.parameter.foreach { p =>
          if p.typeFullName.contains("StreamObserver") then
            storeTag(Iterator(p), FRAMEWORK_OUTPUT, dstGraph)
          else storeTag(Iterator(p), FRAMEWORK_INPUT, dstGraph)
      }
    }
    storeTag(
      grpcMethods.iterator.call.name(rpc.observerOutputCalls.mkString("|")),
      FRAMEWORK_OUTPUT,
      dstGraph
    )

    // ---- Quarkus Mutiny gRPC services -----------------------------------------------------
    // `@GrpcService` marks a class implementing the generated Mutiny interface: a public service
    // method takes the request message and returns the reply (wrapped in Uni/Multi) - no
    // StreamObserver anywhere. The request parameter is the input boundary and the returned value
    // the output, the same roles the observer plays above.
    if usesImports(rpc.quarkusGrpcImportRoot) then
      val mutinyServiceMethods = atom.method
          .where(_.typeDecl.annotation.name(rpc.quarkusGrpcServiceAnnotation))
          .where(_.modifier.modifierType("PUBLIC"))
          .whereNot(_.modifier.modifierType("STATIC"))
          .nameNot("<init>|<clinit>")
          .l
          .filter(m => m.parameter.filterNot(_.name == "this").nonEmpty)
          // A `@GrpcService` class may still extend the generated `*ImplBase`; its methods return
          // void and answer through a StreamObserver, which the arm above already covers.
          .filterNot(m =>
              m.methodReturn.typeFullName == "void" ||
                  m.parameter.typeFullName(".*StreamObserver.*").nonEmpty
          )
      mutinyServiceMethods.foreach { m =>
        storeTag(Iterator(m), JAVA_GRPC_TAG, dstGraph)
        storeTag(Iterator(m), FRAMEWORK_ROUTE, dstGraph)
        storeTag(
          m.parameter.filterNot(_.name == "this"),
          FRAMEWORK_INPUT,
          dstGraph
        )
        storeTag(Iterator(m.methodReturn), FRAMEWORK_OUTPUT, dstGraph)
      }
    end if

    // ---- Databases ------------------------------------------------------------------------
    tagJavaDatabaseCalls(dstGraph)

    // ---- AI/LLM ---------------------------------------------------------------------------
    tagJavaAiCalls(dstGraph)

    // ---- MCP tools ------------------------------------------------------------------------
    tagJavaMcpTools(dstGraph)

    // ---- Cloud / serverless ---------------------------------------------------------------
    tagJavaCloudHandlers(dstGraph)

    // ---- Native interop --------------------------------------------------------------------
    tagJavaNativeCalls(dstGraph)

    // ---- Messaging listeners and SDK clients -----------------------------------------------
    tagJavaSdkBoundaries(dstGraph)

    // ---- Forwarded-header values (client IP, host, scheme) --------------------------------
    tagJavaForwardedHeaders(dstGraph)
  end tagJavaRoutes

  // =============================================================================================
  // Forwarded-header tagging (Java). The request values a client can choose through the Forwarded
  // and X-Forwarded-* headers behind a passing proxy, the configuration that turns on that
  // handling, and direct reads of the headers by name. Vocabulary and header matching are shared
  // with the other languages through [[ForwardedHeaders]].
  // =============================================================================================

  /** Servlet and Spring request types, by type-name suffix: the receivers whose accessors return
    * the request's client IP, host or scheme.
    */
  private val JAVA_REQUEST_TYPE_SUFFIXES =
      Seq("HttpServletRequest", "ServletRequest", "ServerHttpRequest")

  private def isRequestType(typeFullName: String): Boolean =
      JAVA_REQUEST_TYPE_SUFFIXES.exists(typeFullName.endsWith)

  /** The receiver type of a resolved call (`jakarta.servlet.http.HttpServletRequest.getRemoteAddr:
    * ...` -> `jakarta.servlet.http.HttpServletRequest`).
    */
  private def receiverTypeOfResolvedCall(call: Call): Option[String] =
    val decl = call.methodFullName.takeWhile(_ != ':')
    val idx  = decl.lastIndexOf('.')
    if idx > 0 then Some(decl.substring(0, idx)) else None

  /** Accessors that return request data, split by how they are admitted.
    *
    * `bareNames` are servlet-only vocabulary (`getRemoteAddr` appears on no everyday class), so
    * they match by call name alone the way `DefaultSemantics.flowsForLanguage` gates bare names on
    * the JVM languages; `ServletUriComponentsBuilder.fromCurrentRequest` resolves through the
    * Spring type when the import is known and falls back to its own distinctive name.
    *
    * `receiverGatedNames` (`getScheme`, `isSecure`, `getURI`, ...) also name methods of unrelated
    * types (`URI.getScheme`), so they additionally require the receiver to be a request: a resolved
    * methodFullName on a request type, or a receiver identifier whose recovered type - or whose
    * name, when it is the request parameter of the enclosing method - says so.
    */
  private val JAVA_PROXY_BARE_NAMES: Map[String, String] = Map(
    "getRemoteAddr"             -> ForwardedHeaders.CLIENT_IP,
    "getRemoteHost"             -> ForwardedHeaders.CLIENT_IP,
    "getRequestURL"             -> ForwardedHeaders.HOST,
    "fromCurrentRequest"        -> ForwardedHeaders.HOST,
    "fromCurrentRequestUri"     -> ForwardedHeaders.HOST,
    "fromCurrentContextPath"    -> ForwardedHeaders.HOST,
    "fromCurrentServletMapping" -> ForwardedHeaders.HOST
  )

  private val JAVA_PROXY_RECEIVER_GATED_NAMES: Map[String, String] = Map(
    "getServerName"    -> ForwardedHeaders.HOST,
    "getServerPort"    -> ForwardedHeaders.HOST,
    "getRemoteAddress" -> ForwardedHeaders.CLIENT_IP,
    "getURI"           -> ForwardedHeaders.HOST,
    "getScheme"        -> ForwardedHeaders.SCHEME,
    "isSecure"         -> ForwardedHeaders.SCHEME
  )

  private def tagJavaForwardedHeaders(dstGraph: DiffGraphBuilder): Unit =
    // (a) request accessors: the client IP, host and scheme as the framework resolves them.
    // The request-typed parameter names of each method, for the unresolved-receiver arm; one
    // traversal, consulted per call by id lookup.
    val requestParamNames: Map[Long, Set[String]] =
        atom.method.parameter
            .filter(p => p.typeFullName != null && isRequestType(p.typeFullName))
            .l
            .groupMap(_.method.id)(_.name)
            .view.mapValues(_.toSet).toMap

    val accessorNames =
        (JAVA_PROXY_BARE_NAMES.keySet ++ JAVA_PROXY_RECEIVER_GATED_NAMES.keySet).mkString("|")
    atom.call.name(accessorNames).foreach { call =>
      def receiverIsRequest: Boolean =
          receiverTypeOfResolvedCall(call).exists(isRequestType) || {
              val receiver = call.receiver.isIdentifier.l
              receiver.exists(r =>
                  r.typeFullName != null && isRequestType(r.typeFullName) ||
                      requestParamNames.getOrElse(call.method.id, Set.empty).contains(r.name)
              )
          }
      val kind: Option[String] =
          if JAVA_PROXY_BARE_NAMES.contains(call.name) then Some(JAVA_PROXY_BARE_NAMES(call.name))
          else if JAVA_PROXY_RECEIVER_GATED_NAMES.contains(call.name) && receiverIsRequest then
            Some(JAVA_PROXY_RECEIVER_GATED_NAMES(call.name))
          else None
      kind.foreach(k => storeTagPair(call, ForwardedHeaders.PROXY_DERIVED, k, dstGraph))
    }

    // (b) direct header reads: getHeader("X-Forwarded-For") and friends. Only a literal name is
    // evidence; getHeader(name) with a variable reads anything and gets nothing.
    atom.call
        .name("getHeader|getHeaders")
        .foreach { call =>
            call.argument
                .isLiteral
                .headOption
                .flatMap(lit => ForwardedHeaders.canonicalHeader(lit.code))
                .foreach(header =>
                    storeTagPair(
                      call,
                      ForwardedHeaders.FORWARDED_HEADER_READ,
                      header,
                      dstGraph
                    )
                )
        }

    // (c) configuration that turns on forwarded-header handling.
    // Spring's ForwardedHeaderFilter and Jetty's ForwardedRequestCustomizer: `new X()` lowers to
    // an `<init>` call (plus an alloc) whose code carries the type even where type inference
    // leaves the methodFullName at java.lang.Object. Both process the Forwarded and the
    // X-Forwarded-* family; Spring's since-6.1.29 constructor argument selects one family (true =
    // Forwarded, false = X-Forwarded-*), and the historic no-argument form checks both with
    // Forwarded first.
    val truthy: String => Boolean = code => code == "true" || code == "TRUE"
    val falsy: String => Boolean  = code => code == "false" || code == "FALSE"
    // A filter put in remove-only mode (`filter.setRemoveOnly(true)` in the same method) strips
    // the headers and ignores them, so its construction turns nothing on.
    def removeOnlyIn(m: Method): Boolean =
        m.call.nameExact("setRemoveOnly").argument.isLiteral.code.exists(truthy)
    atom.call
        .name("<init>")
        .where(_.code("(?s).*new\\s+([\\w.$]+\\.)*ForwardedHeaderFilter\\s*\\(.*"))
        .filterNot(call => removeOnlyIn(call.method))
        .foreach { call =>
          storeTagPair(call, ForwardedHeaders.TRUSTED_PROXY_CONFIG, "spring", dstGraph)
          val argCode = call.argument.isLiteral.code.headOption.map(l =>
              l.stripPrefix("\"").stripSuffix("\"")
          )
          val family = argCode match
            case Some(a) if truthy(a) => Some(ForwardedHeaders.FORWARDED)
            case Some(a) if falsy(a)  => Some(ForwardedHeaders.X_FORWARDED)
            case _                    => Some(ForwardedHeaders.ALL)
          family.foreach(f =>
              storeTagPair(call, ForwardedHeaders.TRUSTED_PROXY_HEADERS, f, dstGraph)
          )
        }
    atom.call
        .name("<init>")
        .where(_.code("(?s).*new\\s+([\\w.$]+\\.)*ForwardedRequestCustomizer\\s*\\(.*"))
        .foreach { call =>
          storeTagPair(call, ForwardedHeaders.TRUSTED_PROXY_CONFIG, "jetty", dstGraph)
          storeTagPair(call, ForwardedHeaders.TRUSTED_PROXY_HEADERS, ForwardedHeaders.ALL, dstGraph)
        }
    // Reactor Netty's HttpServer.forwarded(true): both families, Forwarded first. The literal
    // matters - forwarded(false) turns the handling off - and so does resolution: a call the
    // linker resolved to a project method of the same name is that method, not the builder.
    val internalFullNames = atom.method.internal.fullName.l.toSet
    atom.call.name("forwarded").foreach { call =>
      val isProjectMethod = internalFullNames.contains(call.methodFullName)
      call.argument.isLiteral.filter(l => truthy(l.code)).headOption.foreach { _ =>
          if !isProjectMethod then
            storeTagPair(call, ForwardedHeaders.TRUSTED_PROXY_CONFIG, "reactor-netty", dstGraph)
            storeTagPair(
              call,
              ForwardedHeaders.TRUSTED_PROXY_HEADERS,
              ForwardedHeaders.ALL,
              dstGraph
            )
      }
    }
  end tagJavaForwardedHeaders

  /** Resolve a lowered method reference (`this::handleItems`, `Handler::handle`) to the method it
    * names. javasrc2cpg lowers a resolvable reference to its qualified name and an unresolvable one
    * to the source text, so the target is matched by full name first and by the method's simple
    * name second - derived from the segment before the signature colon and after the last dot,
    * which handles both the `this::handle` source form and a resolved `com.foo.Bar.handle:void()`
    * that missed the exact lookup.
    *
    * The name fallback is FILE-SCOPED only: a project-wide same-name lookup would pick an arbitrary
    * method and fabricate an entrypoint out of a coincidence of names. It also resolves to nothing
    * when the file holds more than one method of that name - see inside.
    */
  private def resolveJavaMethodRef(ref: MethodRef): Option[Method] =
    val full = ref.methodFullName
    atom.method.fullNameExact(full).headOption.orElse {
        // The unresolved source form `this::handle` carries its own separator; a resolved
        // `com.foo.Bar.handle:void()` carries a signature colon. Both must yield the method's
        // simple name.
        val name = full.indexOf("::") match
          case i if i >= 0 =>
              full.substring(i + 2).takeWhile(c => c.isLetterOrDigit || c == '_' || c == '$')
          case _ =>
              full.takeWhile(_ != ':').split("[.]").lastOption.getOrElse("")
        // Overloads cannot be told apart from the reference alone. The parameter count the target
        // must have is fixed by the functional interface the reference is passed to, not by the
        // reference or its call site (the enclosing `handler(...)` call's own arguments say nothing
        // about the handler's shape), and that interface is a library type the analyzed sources do
        // not contain - so the arity a `parameter.size` filter would need is not recoverable here.
        // An arbitrary pick then tags a route with the wrong handler and its parameters as
        // framework-input - the false-route-with-tainted-inputs failure the router-DSL import gate
        // exists to prevent. Missing a possible route costs less than fabricating one.
        if name.isEmpty then None
        else
          ref.file.method.internal.nameExact(name).l match
            case Seq(single) => Some(single)
            case _           => None
    }
  end resolveJavaMethodRef

  /** JDBC / JPA / template / annotation-declared statements.
    *
    * The `sql` tag matches the family vocabulary EasyTagsPass already uses for `java.sql.*`, so the
    * SQL statements of a Spring or MyBatis project land in the same bucket as raw JDBC.
    */
  private def tagJavaDatabaseCalls(dstGraph: DiffGraphBuilder): Unit =
    val db = JavaFrameworks.Database

    // JDBC: by name, excluding operator calls; `executeQuery`/`prepareStatement` are
    // distinctive enough, and unresolved receivers keep the bare name.
    storeTag(
      atom.call.name(db.jdbcCallNames.mkString("|")).filterNot(_.name.startsWith("<operator")),
      "sql",
      dstGraph
    )

    // Spring JdbcTemplate family, import-gated AND receiver-gated: query*/update/execute are
    // everyday method names outside the template, so a resolved call must name a Template type.
    // Unresolved calls in such a project fall back to the JDBC names above.
    if usesImports("org.springframework.jdbc", "org.springframework.data")
    then
      storeTag(
        atom.call
            .name(
              "query|queryForObject|queryForList|queryForMap|update|batchUpdate|execute|executeSql"
            )
            .filterNot(_.name.startsWith("<operator"))
            .filter(_.methodFullName.contains("Template")),
        "sql",
        dstGraph
      )

    // JPA EntityManager / Hibernate Session query builders.
    storeTag(
      atom.call
          .name(db.jpaQueryCallNames.mkString("|"))
          .filterNot(_.name.startsWith("<operator")),
      "sql",
      dstGraph
    )

    // Entity operations (`persist`/`merge`/`remove`) are everyday collection and cache method
    // names; only in a project that imports a persistence API are they database writes.
    if usesImports(db.jpaImportRoots*) then
      storeTag(
        atom.call
            .name(db.jpaEntityCallNames.mkString("|"))
            .filterNot(_.name.startsWith("<operator")),
        "sql",
        dstGraph
      )

    // Jakarta Data and Quarkus Data repository writes. Neither API offers the EntityManager trio,
    // so these names hang off their own import roots. `delete`/`update`/`save`/`insert` are
    // everyday names, so the call must be declared by a data API type or by one of the project's
    // repositories: an interface annotated `@Repository` or extending a data API type.
    if usesImports(db.dataImportRoots*) then
      def isDataType(fullName: String): Boolean =
          db.dataImportRoots.exists(root => fullName.startsWith(s"$root."))
      val repositoryTypes = atom.typeDecl
          .filter(t =>
              t.annotation.name(db.dataRepositoryAnnotation).nonEmpty ||
                  t.inheritsFromTypeFullName.exists(isDataType)
          )
          .fullName
          .toSet
      def declaringType(methodFullName: String): String =
        val qualified = methodFullName.takeWhile(_ != ':')
        qualified.substring(0, qualified.lastIndexOf('.').max(0))
      storeTag(
        atom.call
            .name(db.dataWriteCallNames.mkString("|"))
            .filterNot(_.name.startsWith("<operator"))
            .filter { c =>
              val owner = declaringType(c.methodFullName)
              isDataType(owner) || repositoryTypes.contains(owner)
            },
        "sql",
        dstGraph
      )
    end if

    // @Query/@Select/... - the annotation's string member IS the statement.
    atom.method
        .where(_.annotation.name(db.queryAnnotations.mkString("|")))
        .l
        .foreach { m =>
            m.annotation
                .name(db.queryAnnotations.mkString("|"))
                .ast
                .isLiteral
                .filter(l => l.code.length > 2)
                .foreach(lit => storeTag(Iterator(lit), "sql", dstGraph))
        }

    // Document and key-value stores.
    if usesImports(db.documentStoreImportRoots*) then
      storeTag(
        atom.call.name("find|insert|save|delete|findById|findAll|upsert")
            .filterNot(_.name.startsWith("<operator"))
            .filter(c => c.methodFullName.contains("Template")),
        "sql",
        dstGraph
      )
  end tagJavaDatabaseCalls

  /** AI/LLM model invocations and prompt construction, on the Python tagger's vocabulary: `ai-llm`
    * is the family inventory, `ai-invoke` the model call (the flow sink), `ai-prompt` the prompt
    * builder. Bare call names, so the whole family is import-gated.
    */
  private def tagJavaAiCalls(dstGraph: DiffGraphBuilder): Unit =
    if !usesImports(JavaFrameworks.AiLlm.importRoots*) then return

    val invocations = atom.call
        .name(JavaFrameworks.AiLlm.invocationCallNames.mkString("|"))
        .filterNot(_.name.startsWith("<operator"))
        .l
    storeTag(invocations.iterator, "ai-llm", dstGraph)
    storeTag(invocations.iterator, "ai-invoke", dstGraph)

    val prompts = atom.call
        .name(JavaFrameworks.AiLlm.promptCallNames.mkString("|"))
        .filterNot(_.name.startsWith("<operator"))
        .l
    storeTag(prompts.iterator, "ai-llm", dstGraph)
    storeTag(prompts.iterator, "ai-prompt", dstGraph)

  /** MCP server tools: a `@Tool`-annotated method is remotely invocable by an MCP client - the tool
    * equivalent of a route - and its parameters are client-facing input. An exchange parameter
    * (McpServerFeatures) carries the live session. The MCP java-sdk, Spring AI and the Quarkus MCP
    * Server spell the tool annotation identically; the Quarkus server's `@Prompt` and
    * `@ResourceTemplate` methods are client-driven the same way.
    */
  private def tagJavaMcpTools(dstGraph: DiffGraphBuilder): Unit =
    if !usesImports(JavaFrameworks.Mcp.importRoots*) then return

    // LangChain4j's `dev.langchain4j.agent.tool.Tool` shares the simple name with MCP's `@Tool`
    // but is called by the model, not by a remote client. When a graph imports both frameworks,
    // the annotation full name (which carries the owning package) keeps them apart; with only one
    // framework imported the graph-wide gate above already does, by accident.
    def notLangChain4jTool(annotationFullName: String): Boolean =
        !JavaFrameworks.Mcp.excludedToolImportRoots.exists(root =>
            annotationFullName.startsWith(s"$root.")
        )

    // `Prompt` and `ResourceTemplate` are common names, so they count only when the annotation
    // resolves to the Quarkus MCP Server package.
    def isMcpAnnotation(annotation: Annotation): Boolean =
        if JavaFrameworks.Mcp.quarkusOnlyAnnotations.contains(annotation.name) then
          annotation.fullName.startsWith(s"${JavaFrameworks.Mcp.quarkusImportRoot}.")
        else notLangChain4jTool(annotation.fullName)

    val toolAnnotationsPattern = JavaFrameworks.Mcp.toolAnnotations.mkString("|")
    val toolMethods = atom.method
        .where(_.annotation.name(toolAnnotationsPattern))
        .l
        .filter(m => m.annotation.name(toolAnnotationsPattern).forall(isMcpAnnotation))
    toolMethods.foreach { m =>
      storeTag(Iterator(m), "mcp-tool", dstGraph)
      storeTag(Iterator(m), FRAMEWORK_ROUTE, dstGraph)
      storeTag(
        m.parameter.filterNot(_.name == "this"),
        FRAMEWORK_INPUT,
        dstGraph
      )
    }
    storeTag(
      atom.parameter.typeFullName(
        ".*(McpSyncServerExchange|McpAsyncServerExchange|McpServerExchange).*"
      ),
      FRAMEWORK_INPUT,
      dstGraph
    )
  end tagJavaMcpTools

  /** Cloud SDK calls and serverless function handlers. A `RequestHandler` implementation's
    * `handleRequest` is event-facing: its input parameter is the function's payload.
    */
  private def tagJavaCloudHandlers(dstGraph: DiffGraphBuilder): Unit =
    val cloud = JavaFrameworks.Cloud

    // Resolved calls carry the package in methodFullName; unresolved ones are covered by the
    // import gate plus the call name.
    val cloudPrefixes = cloud.importRoots.map(Pattern.quote).mkString("|")
    storeTag(
      atom.call.methodFullName(s"($cloudPrefixes)\\..*"),
      "cloud",
      dstGraph
    )
    if usesImports(cloud.importRoots*) then
      storeTag(
        atom.call
            .name(
              "putObject|getObject|deleteObject|listObjects|publish|subscribe|sendMessage|receiveMessage|invoke|startExecution"
            )
            .filterNot(_.name.startsWith("<operator")),
        "cloud",
        dstGraph
      )

    val handlerMethods = atom.method
        .name(cloud.handlerEntryMethods.mkString("|"))
        .filter(m =>
            m.typeDecl.inheritsFromTypeFullName.exists(i =>
                cloud.handlerInterfaceNames.exists(h => i.contains(h))
            )
        )
        .l
    handlerMethods.foreach { m =>
      storeTag(Iterator(m), "cloud", dstGraph)
      storeTag(Iterator(m), FRAMEWORK_ROUTE, dstGraph)
      storeTag(
        m.parameter.filterNot(p => p.name == "this" || p.name == "context"),
        FRAMEWORK_INPUT,
        dstGraph
      )
    }
  end tagJavaCloudHandlers

  /** Native interop: JNI library loads, `native` methods, and the FFM (java.lang.foreign)
    * downcall/upcall machinery. The downcall setup and the MethodHandle invocation are the boundary
    * where data crosses into native code.
    */
  private def tagJavaNativeCalls(dstGraph: DiffGraphBuilder): Unit =
    // `System.loadLibrary`/`System.load` resolve against the JDK, so the fullName arm below is
    // the precise one; the bare-name arm additionally covers solver-less builds
    // (`loadLibrary` is distinctive on its own - `load` was dropped for matching every loader).
    val nat = JavaFrameworks.Native

    // Each traversal below feeds two tags; materialize it once and hand an iterator to each
    // rather than running the query per tag.
    val libraryLoadCalls = atom.call.name(nat.libraryLoadCallNames.mkString("|")).l
    storeTag(libraryLoadCalls.iterator, "native", dstGraph)
    storeTag(libraryLoadCalls.iterator, "native-library", dstGraph)
    nat.libraryLoadFullNames.foreach { pattern =>
      val calls = atom.call.methodFullName(pattern).l
      storeTag(calls.iterator, "native", dstGraph)
      storeTag(calls.iterator, "native-library", dstGraph)
    }

    // `native` methods are declared with the NATIVE modifier.
    storeTag(
      atom.method.where(_.modifier.modifierType("NATIVE")),
      "native",
      dstGraph
    )

    storeTag(
      atom.call.methodFullName("java\\.lang\\.foreign\\..*"),
      "native",
      dstGraph
    )
    // The bare-name arm is import-gated: after dropping the unambiguous fullName prefix above,
    // an ungated name match would tag every `downcallHandle`-shaped helper in a plain project.
    if usesImports(nat.foreignPackageRoots*) then
      storeTag(
        atom.call
            .name(nat.foreignCallNames.mkString("|"))
            .filterNot(_.name.startsWith("<operator")),
        "native",
        dstGraph
      )
      // The invocation of a downcall handle is the actual native call.
      storeTag(
        atom.call.name(nat.methodHandleCallNames.mkString("|")),
        "native",
        dstGraph
      )
  end tagJavaNativeCalls

  /** Message listeners (queue-driven entrypoints) and outbound SDK clients. A listener method is
    * the messaging equivalent of a route: the framework invokes it with an incoming message, so the
    * method and its message parameter are framework-input.
    */
  private def tagJavaSdkBoundaries(dstGraph: DiffGraphBuilder): Unit =
    val sdk = JavaFrameworks.Sdk

    val listenerMethods = atom.method
        .where(_.annotation.name(sdk.listenerAnnotations.mkString("|")))
        .l
    // The listener METHOD is the entrypoint (framework-route, like every other handler
    // family); its parameters carry the incoming message (framework-input).
    listenerMethods.foreach { m =>
      storeTag(Iterator(m), FRAMEWORK_ROUTE, dstGraph)
      storeTag(
        m.parameter.filterNot(_.name == "this"),
        FRAMEWORK_INPUT,
        dstGraph
      )
    }

    // Outbound HTTP clients: resolved calls carry the package; otherwise the import gate plus
    // the characteristic call names.
    storeTag(
      atom.call.methodFullName(sdk.httpClientPackages.map(p =>
          Pattern.quote(p)
      ).mkString("", ".*|", ".*")),
      "http-client",
      dstGraph
    )
    if usesImports(sdk.httpClientPackages*) then
      storeTag(
        atom.call
            .name(sdk.httpClientCallNames.mkString("|"))
            .filterNot(_.name.startsWith("<operator")),
        "http-client",
        dstGraph
      )
  end tagJavaSdkBoundaries

  private def tagCRoutes(dstGraph: DiffGraphBuilder): Unit =
    val cRoutePatterns = Array(
      "Routes::(Post|Get|Delete|Head|Options|Put).*",
      "API_CALL",
      "API_CALL_ASYNC",
      "ENDPOINT",
      "ENDPOINT_ASYNC",
      "ENDPOINT_INTERCEPTOR",
      "ENDPOINT_INTERCEPTOR_ASYNC",
      "registerHandler",
      "PATH_ADD",
      "ADD_METHOD_TO",
      "ADD_METHOD_VIA_REGEX",
      "WS_PATH_ADD",
      "svr\\.(Post|Get|Delete|Head|Options|Put)"
    )

    cRoutePatterns.foreach { pattern =>
      atom.method.fullName(pattern).parameter.newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
      atom.call
          .where(_.methodFullName(pattern))
          .argument
          .isLiteral
          .newTagNode(FRAMEWORK_ROUTE)
          .store()(using dstGraph)
    }
  end tagCRoutes

  private def tagPythonRoutes(dstGraph: DiffGraphBuilder): Unit =
    // Tag route calls
    PYTHON_ROUTES_CALL_REGEXES.foreach { regex =>
        atom.call
            .where(_.methodFullName(regex.toString()))
            .argument
            .isLiteral
            .newTagNode(FRAMEWORK_ROUTE)
            .store()(using dstGraph)
    }

    // Tag decorated methods
    PYTHON_ROUTES_DECORATORS_REGEXES.foreach { pattern =>
      val decoratedMethods = atom.methodRef
          .where(_.inCall.code(pattern).argument)
          // MethodRef.refOut is the schema-typed accessor - Iterator[Method] already, and unlike
          // `referencedMethod` it yields nothing rather than throwing on an unlinked reference.
          .flatMap(_.refOut)

      // NB: the request-access expression itself is tagged framework-input by
      // EasyTagsPass (step 3b). This pass used to tag the LHS identifier of an
      // assignment whose RHS was a request access, which covered only
      // `v = request.args[...]` and missed `sink(request.args[...])` entirely.
      // Tagging both would report a single source twice, so only the expression
      // tagging remains.
      decoratedMethods.newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
      decoratedMethods.parameter.newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
    }

    // Django views
    atom.file.name(".*views.py.*")
        .method
        .parameter
        .name("request")
        .method
        .newTagNode(FRAMEWORK_INPUT)
        .store()(using dstGraph)

    // Controller methods
    val controllerMethods = atom.file.name(".*controllers.*.py.*")
        .method
        .name("get|post|put|delete|head|option")

    controllerMethods
        .parameter
        .filterNot(_.name == "self")
        .newTagNode(FRAMEWORK_INPUT)
        .store()(using dstGraph)

    controllerMethods
        .methodReturn
        .newTagNode(FRAMEWORK_OUTPUT)
        .store()(using dstGraph)
  end tagPythonRoutes

  // Attribute-route matcher for PHP 8+ controllers (Symfony/Laravel modern routing). The
  // php2atom AstCreator emits each `#[Attr(...)]` as a CPG annotation whose name is the attribute
  // name rendered by Domain.readName: a simple name (e.g. "Route") or a `\`-joined fully-qualified
  // name (e.g. "Symfony\Component\Routing\Annotation\Route"). This matcher is FQN-tolerant - it
  // matches on the LAST `\`-segment - and case-insensitive. It accepts the generic `Route`
  // attribute plus Symfony 6.x method-specific route attributes (Get/Post/Put/Delete/Patch/Head/
  // Options), the `Any`/`Route`-suffixed variants, and anything whose simple name ends in "Route"
  // (e.g. a custom `ApiRoute`). It deliberately does NOT match non-routing attributes such as
  // `Deprecated`, `Override`, or `Sensitive`, so annotated-but-unrouted methods are not tagged.
  private val PHP_ROUTE_ATTRIBUTE_REGEX =
      "(?i)^(.*\\\\)?(route|get|post|put|delete|patch|head|options|any|.*route)$"

  // WordPress hook registrations. `add_action`/`add_filter` register a callable (2nd argument) as
  // the handler for a named hook; that callable is the reported entrypoint.
  private val WORDPRESS_HOOK_REGEX = "(add_action|add_filter)"

  private def tagPhpRoutes(dstGraph: DiffGraphBuilder): Unit =
    PHP_ROUTES_METHODS_REGEXES.foreach { pattern =>
      atom.method.fullName(pattern)
          .parameter
          .filterNot(_.name == "this")
          .newTagNode(FRAMEWORK_INPUT)
          .store()(using dstGraph)
      atom.call
          .where(_.methodFullName(pattern))
          .argument
          .isLiteral
          .newTagNode(FRAMEWORK_ROUTE)
          .store()(using dstGraph)
    }

    // 1) Attribute routes: `#[Route(...)]`, `#[Get(...)]`, etc. on controller methods. The routed
    //    method surfaces as an entrypoint (framework-route) and its parameters as web-facing input
    //    (framework-input).
    val routedMethods =
        atom.method.where(_.annotation.name(PHP_ROUTE_ATTRIBUTE_REGEX)).l
    routedMethods.iterator.newTagNode(FRAMEWORK_ROUTE).store()(using dstGraph)
    routedMethods.iterator
        .parameter
        .filterNot(_.name == "this")
        .newTagNode(FRAMEWORK_INPUT)
        .store()(using dstGraph)

    // 2) WordPress hooks: `add_action('hook', callable)` / `add_filter('hook', callable)`. The
    //    registered callable (2nd argument) is the reported entrypoint. Where that callable is a
    //    string literal naming a function/method that exists in the graph, its parameters are also
    //    marked framework-input so the handler's inputs are treated as web-facing. (EasyTagsPass
    //    already tags add_action/add_filter method *parameters*; here we add the missing mapping of
    //    the registration/callable itself to a framework-route entrypoint.)
    val hookCalls = atom.call.name(WORDPRESS_HOOK_REGEX).l
    hookCalls.foreach { call =>
      val callableArgs = call.argument.argumentIndex(2).l
      callableArgs.iterator.newTagNode(FRAMEWORK_ROUTE).store()(using dstGraph)
      // Resolve string-literal callables (e.g. 'my_handler') to a method by name and tag its params.
      callableArgs.iterator.isLiteral.foreach { lit =>
        val handlerName = lit.code.trim.stripPrefix("'").stripSuffix("'").stripPrefix("\"")
            .stripSuffix("\"").trim
        if handlerName.nonEmpty then
          methodsByName.getOrElse(handlerName, Nil).iterator
              .parameter
              .filterNot(_.name == "this")
              .newTagNode(FRAMEWORK_INPUT)
              .store()(using dstGraph)
      }
    }
  end tagPhpRoutes

  private def tagRubyRoutes(dstGraph: DiffGraphBuilder): Unit =
    // Rails routes
    val railsRoutePrefix = ".*(get|post|put|delete|head|option|resources|namespace)\\s('|\").*"

    val railsRoutes = atom.method.where(
      _.filename("config/routes.rb").code(railsRoutePrefix)
    )

    railsRoutes.newTagNode(FRAMEWORK_ROUTE).store()(using dstGraph)
    railsRoutes.parameter.newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)

    // Rails controllers
    val railsControllers = atom.method.filename(".*controller.rb.*")
    railsControllers.parameter.newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
    railsControllers.methodReturn.newTagNode(FRAMEWORK_OUTPUT).store()(using dstGraph)

    // Sinatra routes
    val sinatraRoutePrefix =
        "(app\\.namespace|app\\.)?(get|post|delete|head|options|put)\\s('|\").*"

    val sinatraRoutes = atom.method.code(sinatraRoutePrefix)
    sinatraRoutes.newTagNode(FRAMEWORK_ROUTE).store()(using dstGraph)
    sinatraRoutes.parameter.newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
    sinatraRoutes.methodReturn.newTagNode(FRAMEWORK_OUTPUT).store()(using dstGraph)

    tagRubyForwardedHeaders(dstGraph)
  end tagRubyRoutes

  // Ruby's `request` is the framework's own request object - a Rails controller's `request`
  // method (lowered with its `self.request` receiver) or a Rack request local. rubysrc lowers a
  // paren-less `request.remote_ip` to a fieldAccess and `request.get_header(...)` to a call whose
  // receiver is that same `self.request`, so both shapes are matched on the receiver text.
  private val RUBY_PROXY_ACCESSORS: Map[String, String] = Map(
    "remote_ip"          -> ForwardedHeaders.CLIENT_IP,
    "ip"                 -> ForwardedHeaders.CLIENT_IP,
    "host"               -> ForwardedHeaders.HOST,
    "host_with_port"     -> ForwardedHeaders.HOST,
    "raw_host_with_port" -> ForwardedHeaders.HOST,
    "base_url"           -> ForwardedHeaders.HOST,
    "url"                -> ForwardedHeaders.HOST,
    "protocol"           -> ForwardedHeaders.SCHEME,
    "scheme"             -> ForwardedHeaders.SCHEME,
    "ssl?"               -> ForwardedHeaders.SCHEME
  )

  private def isRubyRequestReceiver(code: String): Boolean =
      code == "request" || code == "self.request"

  /** The accessed field and the receiver text of a `request.<field>` access. The receiver is
    * `request` (a Rails controller's request method, lowered as `self.request`) or a temporary the
    * frontend introduced for the parenthesised form (`(<tmp> = request).remote_ip()`), which is
    * resolved through its assignment.
    */
  private def rubyFieldAndReceiver(access: Call): Option[(String, String)] =
    val args = access.argument.l.sortBy(a =>
        if a.argumentIndex < 0 then Int.MaxValue else a.argumentIndex
    )
    for
      receiver <- args.headOption
      fieldArg <- args.lift(1)
    yield (
      fieldArg.code,
      receiver match
        // `(<tmp> = request).remote_ip()`: the frontend assigns the request to a temporary
        // first; the temporary's value is the request.
        case a: Call if a.code.contains("=") =>
            a.argument.l.lastOption.map(_.code).getOrElse(a.code)
        case other => other.code
    )

  private def tagRubyForwardedHeaders(dstGraph: DiffGraphBuilder): Unit =
    // (a) request accessors: `request.remote_ip`, `request.host`, ... in both lowered shapes -
    // a paren-less read lowers to a fieldAccess, a call with parentheses to a call whose receiver
    // is that fieldAccess. `Pattern.quote` because Ruby names can carry regex metacharacters
    // (`ssl?`).
    val accessorPattern = RUBY_PROXY_ACCESSORS.keys.map(Pattern.quote).mkString("|")
    atom.call
        .name(s"(<operator>\\.fieldAccess|$accessorPattern)")
        .foreach { call =>
          val access =
              if call.name == Operators.fieldAccess then Some(call)
              else
                call.receiver.collect { case c: Call if c.name == Operators.fieldAccess => c }.headOption
          access.foreach { fa =>
              rubyFieldAndReceiver(fa).foreach { (field, receiverCode) =>
                  if RUBY_PROXY_ACCESSORS.contains(field) && isRubyRequestReceiver(receiverCode)
                  then
                    storeTagPair(
                      call,
                      ForwardedHeaders.PROXY_DERIVED,
                      RUBY_PROXY_ACCESSORS(field),
                      dstGraph
                    )
              }
          }
        }

    // (b) direct header reads: `request.headers['X-Forwarded-For']` (ActionDispatch::Headers) and
    // `request.env['HTTP_X_FORWARDED_FOR']` (the Rack env), plus Rack's get_header.
    atom.call.name("<operator>.indexAccess").foreach { call =>
      val base = call.argument.argumentIndex(1).code.headOption.getOrElse("")
      val header = call.argument.isLiteral.headOption.flatMap(l =>
          ForwardedHeaders.canonicalHeader(l.code)
      )
      if header.isDefined && base.matches("(?i)(self\\.)?request\\.(headers|env)") then
        storeTagPair(call, ForwardedHeaders.FORWARDED_HEADER_READ, header.get, dstGraph)
    }
    atom.call.name("get_header").foreach { call =>
      // The receiver resolves to `request` the same way as the accessors above (the paren-less
      // form's receiver is the `self.request` fieldAccess, the parenthesised form's a temporary).
      val receiverCode = call.receiver
          .collect { case c: Call if c.name == Operators.fieldAccess => c }
          .headOption
          .flatMap(rubyFieldAndReceiver)
          .map(_._2)
          .getOrElse("")
      val header = call.argument.isLiteral.headOption.flatMap(l =>
          ForwardedHeaders.canonicalHeader(l.code)
      )
      if header.isDefined && isRubyRequestReceiver(receiverCode) then
        storeTagPair(call, ForwardedHeaders.FORWARDED_HEADER_READ, header.get, dstGraph)
    }

    // (c) Rails' trusted-proxies list: the ActionDispatch::RemoteIp middleware consults it when it
    // walks X-Forwarded-For. The assignment call carries the whole statement in its code.
    atom.call
        .name(Operators.assignment)
        .where(_.code(".*config\\.action_dispatch\\.trusted_proxies\\s*=.*"))
        .foreach { call =>
            storeTagPair(call, ForwardedHeaders.TRUSTED_PROXY_CONFIG, "rails", dstGraph)
        }
  end tagRubyForwardedHeaders

  private def processChennaiConfig(dstGraph: DiffGraphBuilder): Unit =
      configSources.foreach { configData =>
          parse(configData) match
            case Right(json) =>
                val cursor = json.hcursor
                cursor.downField("tags").focus.flatMap(_.asArray).getOrElse(Vector.empty)
                    .foreach(processTag(_, dstGraph))
                // A sanitiser/validator section, e.g.
                //   "sanitizers": [ { "name": "owasp-encode",
                //                     "methods": ["org\\.owasp\\.encoder\\.Encode\\..*"],
                //                     "categories": ["http"] } ]
                // `validators` is accepted as an alias and handled identically.
                (cursor.downField("sanitizers").focus.flatMap(_.asArray).getOrElse(Vector.empty) ++
                    cursor.downField("validators").focus.flatMap(_.asArray).getOrElse(Vector.empty))
                    .foreach(processSanitizer(_, dstGraph))

            case Left(error) =>
                System.err.println(s"Failed to parse Chennai config: $error")
      }

  /** Configuration content from the embedded `chennai.json` and from any externally supplied
    * config, in that order.
    */
  private def configSources: Seq[String] =
      atom.configFile(CHENNAI_CONFIG_FILE).content.toSeq ++ externalConfig.toSeq

  /** Tags every call to a declared sanitiser/validator method with the `sanitizer` tag, plus one
    * `sanitizer-<category>` tag per declared category. With no categories the sanitiser is treated
    * as covering every flow.
    */
  private def processSanitizer(sanitizerJson: Json, dstGraph: DiffGraphBuilder): Unit =
    val cursor = sanitizerJson.hcursor
    val methods =
        cursor.downField("methods").focus.flatMap(_.asArray).getOrElse(Vector.empty)
    val categories = cursor.downField("categories").focus.flatMap(_.asArray).getOrElse(Vector.empty)
        .flatMap(_.asString).filter(_.nonEmpty)

    methods.flatMap(_.asString).filter(_.nonEmpty).foreach { methodPattern =>
      val calls =
          if containsRegex(methodPattern) then atom.call.methodFullName(methodPattern)
          else atom.call.methodFullNameExact(methodPattern)
      val callList = calls.l
      callList.iterator.newTagNode(SANITIZER).store()(using dstGraph)
      categories.foreach { category =>
          callList.iterator.newTagNode(s"$SANITIZER_TAG_PREFIX$category").store()(using dstGraph)
      }
    }

  private def processTag(tagJson: Json, dstGraph: DiffGraphBuilder): Unit =
    val cursor  = tagJson.hcursor
    val tagName = cursor.downField("name").as[String].getOrElse("")

    if tagName.nonEmpty then
      processTagParameters(cursor, tagName, dstGraph)
      processTagMethods(cursor, tagName, dstGraph)
      processTagTypes(cursor, tagName, dstGraph)
      processTagFiles(cursor, tagName, dstGraph)

  private def processTagParameters(
    cursor: HCursor,
    tagName: String,
    dstGraph: DiffGraphBuilder
  ): Unit =
    val parameters = cursor
        .downField("parameters")
        .focus
        .flatMap(_.asArray)
        .getOrElse(Vector.empty)

    parameters.foreach { param =>
        param.asString.foreach { paramName =>
            if paramName.nonEmpty then
              atom.method.parameter.typeFullNameExact(paramName)
                  .newTagNode(tagName)
                  .store()(using dstGraph)

              if !containsRegex(paramName) then
                atom.method.parameter.typeFullName(s".*${Pattern.quote(paramName)}.*")
                    .newTagNode(tagName)
                    .store()(using dstGraph)
        }
    }
  end processTagParameters

  private def processTagMethods(
    cursor: HCursor,
    tagName: String,
    dstGraph: DiffGraphBuilder
  ): Unit =
    val methods = cursor
        .downField("methods")
        .focus
        .flatMap(_.asArray)
        .getOrElse(Vector.empty)

    methods.foreach { method =>
        method.asString.foreach { methodName =>
            if methodName.nonEmpty then
              atom.method.fullNameExact(methodName)
                  .newTagNode(tagName)
                  .store()(using dstGraph)

              if !containsRegex(methodName) then
                atom.method.fullName(s".*${Pattern.quote(methodName)}.*")
                    .newTagNode(tagName)
                    .store()(using dstGraph)
        }
    }
  end processTagMethods

  private def processTagTypes(cursor: HCursor, tagName: String, dstGraph: DiffGraphBuilder): Unit =
    val types = cursor
        .downField("types")
        .focus
        .flatMap(_.asArray)
        .getOrElse(Vector.empty)

    types.foreach { typ =>
        typ.asString.foreach { typeName =>
            if typeName.nonEmpty then
              atom.method.parameter.typeFullNameExact(typeName)
                  .newTagNode(tagName)
                  .store()(using dstGraph)

              if !containsRegex(typeName) then
                atom.method.parameter.typeFullName(s".*${Pattern.quote(typeName)}.*")
                    .newTagNode(tagName)
                    .store()(using dstGraph)

              atom.call.typeFullNameExact(typeName)
                  .newTagNode(tagName)
                  .store()(using dstGraph)

              if !typeName.contains("[") && !typeName.contains("*") then
                atom.call.typeFullName(s".*${Pattern.quote(typeName)}.*")
                    .newTagNode(tagName)
                    .store()(using dstGraph)
        }
    }
  end processTagTypes

  private def processTagFiles(cursor: HCursor, tagName: String, dstGraph: DiffGraphBuilder): Unit =
    val files = cursor
        .downField("files")
        .focus
        .flatMap(_.asArray)
        .getOrElse(Vector.empty)

    files.foreach { file =>
        file.asString.foreach { fileName =>
            if fileName.nonEmpty then
              atom.file.nameExact(fileName)
                  .newTagNode(tagName)
                  .store()(using dstGraph)

              if !containsRegex(fileName) then
                atom.file.name(s".*${Pattern.quote(fileName)}.*")
                    .newTagNode(tagName)
                    .store()(using dstGraph)
        }
    }
  end processTagFiles

  private def containsRegex(str: String): Boolean =
      str.exists(RE_CHARS.contains)
end ChennaiTagsPass
