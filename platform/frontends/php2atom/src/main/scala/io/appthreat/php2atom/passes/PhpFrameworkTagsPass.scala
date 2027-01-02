package io.appthreat.php2atom.passes

import io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics
import io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics.{
    CodeIgniter,
    Php,
    Sinks,
    Sources,
    WordPress
}
import io.appthreat.php2atom.astcreation.AstCreator
import io.appthreat.php2atom.parser.Domain.PhpOperators
import io.appthreat.x2cpg.passes.taggers.ForwardedHeaders
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.{
    AstNode,
    Block,
    Call,
    Expression,
    Identifier,
    JumpTarget,
    Literal,
    Method,
    MethodParameterIn,
    MethodRef,
    TypeRef
}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.PhpCallbacks

import java.util.regex.Pattern
import scala.collection.mutable

/** Tags PHP framework taint SOURCES and SINKS on the CPG from the vocabulary declared in
  * [[io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics]].
  *
  * This pass consumes the source/sink half of the framework taint model; the sanitizer half is
  * consumed by `DefaultSemantics.phpFlows` and route/entrypoint tagging by
  * `ChennaiTagsPass.tagPhpRoutes`. Without it nothing would mark the framework request accessors or
  * the raw query/output sinks on the graph.
  *
  * ==Tag names==
  * The existing tag vocabulary is reused rather than extended, so the tags are observable by
  * everything downstream without further changes:
  *   - `framework-input` for sources - part of atom's `DEFAULT_SOURCE_TAGS` and of the `appsec`
  *     reachability profile's source override.
  *   - `framework-output` for sinks - part of atom's `DEFAULT_SINK_TAGS`.
  *   - `sql` in addition to `framework-output` for database sinks (raw query builders, `$wpdb`
  *     access, Doctrine DQL) - also part of `DEFAULT_SINK_TAGS`, and the more specific category
  *     lets the JVM-style ingress queries and any `--sink-tag sql` run pick them up.
  *
  * ==False-positive scoping==
  * Bare call names such as `input`, `all`, `query`, `post`, `get`, `raw` and `statement` also name
  * everyday collection / ORM / HTTP-client methods, so matching them on the call name alone would
  * tag most of a codebase. Matching is therefore layered:
  *   1. qualified `methodFullName` matches (`Request::input`, `DB::raw`) are accepted outright, and
  *      also accepted when namespace qualified (`\App\Http\Request::input`); 2. bare call names are
  *      accepted only when the call's RECEIVER looks like the right kind of object - a request
  *      object for sources (`Sources.requestReceiverRegex`), a database handle or query builder for
  *      sinks (`Sinks.databaseReceiverRegex`); 3. names distinctive enough to stand alone (`echo`,
  *      `print`, `createQuery`, `createNativeQuery`) are accepted without a receiver check.
  *
  * php2atom names an instance call `$request->input(...)` with `methodFullName`
  * `<unresolvedNamespace>\$request->input` and gives it a receiver whose `code` is
  * `$request->input`, so the receiver heuristic sees the variable/class text in both the resolved
  * and unresolved case.
  *
  * Residual risk: the heuristic is textual. A request-shaped variable name that is not a request
  * (`$requestLog->all()`) is still tagged, and a request object held in a differently named
  * variable (`$r->input()`) is missed. That is the usual precision/recall trade for framework
  * tagging; the qualified-name matches carry no such risk.
  */
class PhpFrameworkTagsPass(atom: Cpg) extends CpgPass(atom):

  private val FRAMEWORK_INPUT  = "framework-input"
  private val FRAMEWORK_OUTPUT = "framework-output"
  private val FRAMEWORK_ROUTE  = "framework-route"
  private val SQL              = "sql"

  private val NotReadingOperators = Set(
    PhpOperators.unset,
    PhpOperators.issetFunc,
    PhpOperators.emptyFunc,
    PhpOperators.global
  )

  private val RequestReceiverPattern  = Pattern.compile(Sources.requestReceiverRegex)
  private val DatabaseReceiverPattern = Pattern.compile(Sinks.databaseReceiverRegex)
  private val InputReceiverPattern    = Pattern.compile(CodeIgniter.inputReceiverRegex)
  private val RouteRegistrarPatterns  = Sources.routeRegistrars.map(Pattern.compile)

  private def language: String = atom.metaData.language.headOption.getOrElse("")

  override def run(dstGraph: DiffGraphBuilder): Unit =
    if language != Languages.PHP then return

    val sources  = mutable.LinkedHashSet.empty[Call]
    val sinks    = mutable.LinkedHashSet.empty[Call]
    val sqlSinks = mutable.LinkedHashSet.empty[Call]

    atom.call.foreach { call =>
      if isSource(call) then sources += call
      if isSink(call) then
        sinks += call
        if isSqlSink(call) then sqlSinks += call
    }

    val writes = new SuperglobalWrites
    sources.iterator.newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
    (superglobalReads ++ serverCopyReads).filterNot(writes.overwritten)
        .newTagNode(FRAMEWORK_INPUT).store()(using dstGraph)
    sinks.iterator.newTagNode(FRAMEWORK_OUTPUT).store()(using dstGraph)
    sqlSinks.iterator.newTagNode(SQL).store()(using dstGraph)

    val handlers = routeHandlers
    handlers.iterator.newTagNode(FRAMEWORK_ROUTE).store()(using dstGraph)
    handlers.iterator.parameter.filter(isRouteInput).newTagNode(FRAMEWORK_INPUT).store()(using
    dstGraph)

    tagForwardedHeaders(dstGraph)
  end run

  // --------------------------------------------------------------------------------------------
  // Routes
  // --------------------------------------------------------------------------------------------

  /** The functions that routes name as their handlers: a closure, `[Users::class, 'show']` or
    * `'Users@show'`.
    */
  private def routeHandlers: List[Method] =
      atom.call.filter(call =>
          RouteRegistrarPatterns.exists(_.matcher(call.methodFullName).matches())
      ).flatMap(call =>
          call.argument.filter(_.argumentIndex > 1).flatMap(handlersIn)
      ).dedup.l

  private def handlersIn(handler: Expression): List[Method] =
      handler match
        case ref: MethodRef => atom.method.fullNameExact(ref.methodFullName).l
        case l: Literal =>
            unquote(l.code).split('@') match
              case Array(owner, name) => methodsOf(owner, name)
              case _                  => Nil
        case array: Block =>
            PhpCallbacks.elementsOf(array).map(_.map(_._3)) match
              case Some(List(owner: TypeRef, name: Literal)) =>
                  methodsOf(owner.typeFullName, unquote(name.code))
              case _ => Nil
        case _ => Nil

  private def methodsOf(owner: String, name: String): List[Method] =
    val simpleName = owner.substring(owner.lastIndexOf('\\') + 1)
    atom.method.nameExact(name).filter { m =>
      val declaredIn = m.fullName.stripSuffix(name).stripSuffix("->").stripSuffix("::")
      declaredIn == simpleName || declaredIn.endsWith(s"\\$simpleName")
    }.l

  private val RequestTypePattern = Pattern.compile("(?i).*request.*")

  /** Whether a route hands request data to the parameter. The services that a framework passes to
    * the parameters of other classes, and the response, hold none.
    */
  private def isRouteInput(param: MethodParameterIn): Boolean =
    val declared = param.typeFullName
    param.index > 0 && !ResponseParameters.contains(param.name.toLowerCase) &&
    (declared == "ANY" || ScalarTypes.contains(declared.toLowerCase) ||
        RequestTypePattern.matcher(declared).matches())

  private val ResponseParameters = Set("response", "res", "resp", "next", "handler")
  private val ScalarTypes = Set("string", "int", "float", "bool", "array", "mixed", "iterable")

  // --------------------------------------------------------------------------------------------
  // Sources
  // --------------------------------------------------------------------------------------------

  private def isSource(call: Call): Boolean =
      matchesFullName(call, Sources.fullNames) ||
          (Sources.receiverGatedCallNames.contains(call.name) &&
              matchesReceiver(call, RequestReceiverPattern)) ||
          (CodeIgniter.inputCallNames.contains(call.name) &&
              matchesReceiver(call, InputReceiverPattern)) ||
          isReadByFunction(call)

  /** Whether a function of PHP reads request data here: `filter_input(INPUT_GET, 'q')`, the body of
    * the request in `php://input`, or its headers.
    */
  private def isReadByFunction(call: Call): Boolean =
      call.methodFullName == call.name && {
          if Php.inputFilterNames.contains(call.name) then readsClientInput(call)
          else if Php.streamReaderNames.contains(call.name) then
            call.argumentOption(1).exists {
                case l: Literal => unquote(l.code).equalsIgnoreCase(Php.requestBodyStream)
                case _          => false
            }
          else if call.name == "getenv" then
            // the web server hands on the request headers as `HTTP_...`
            call.argumentOption(1).collect { case l: Literal => unquote(l.code) }
                .exists(isTaintedServerKey)
          else Php.requestHeaderNames.contains(call.name)
      }

  private def readsClientInput(call: Call): Boolean =
    def constant(index: Int): Option[String] = call.argumentOption(index).map(constantName)
    val isClientInput = constant(1).forall {
        case "INPUT_SERVER" => isTaintedServerKey(call)
        case "INPUT_ENV"    => false
        // a type that is computed can be any
        case kind => Php.clientInputTypes.contains(kind) || !kind.startsWith("INPUT_")
    }
    isClientInput &&
    !(call.name == "filter_input" && constant(3).exists(Php.numberFilters.contains))

  /** The name of a global constant as written, without the namespace. */
  private def constantName(e: Expression): String = e.code.substring(e.code.lastIndexOf('\\') + 1)

  // Reading a request superglobal. One rule covers them all: find each place the source names one,
  // as `$_X` or `$GLOBALS['_X']`, take the element it reads there or else the whole array, and keep
  // it when the value goes somewhere.

  /** The superglobal an expression is as a whole. */
  private def superglobalName(e: Expression): Option[String] =
      e match
        case i: Identifier => Option.when(Sources.superglobals.contains(i.name))(i.name)
        case c: Call if c.name == Operators.indexAccess =>
            c.argumentOption(1) match
              case Some(base: Identifier) if base.name == "GLOBALS" =>
                  literalKey(c).filter(Sources.superglobals.contains)
              case _ => None
        case _ => None

  private def superglobalReferences: Iterator[(String, Expression)] =
    val named      = atom.identifier.filter(i => Sources.superglobals.contains(i.name))
    val viaGlobals = atom.call.nameExact(Operators.indexAccess).filter(superglobalName(_).isDefined)
    (named ++ viaGlobals).flatMap(e => superglobalName(e).map(_ -> e))

  /** The index access that reads from `e`, when `e` is its base. */
  private def elementOf(e: Expression): Option[Call] =
      Option.when(e.argumentIndex == 1)(e)
          .flatMap(_.inCall.find(_.name == Operators.indexAccess))

  private def literalKey(call: Call): Option[String] =
      call.argument.argumentIndex(2).isLiteral.code.headOption.map(unquote)

  /** The index access that reads furthest into `e`: `$a['u']['name']` for `$a['u']`. */
  private def outermost(e: Call): Call = elementOf(e).fold(e)(outermost)

  /** The nodes that carry request input: `$_GET['q']` or `$_GET['q']['id']`, or `$_GET` itself
    * where the array is used as a whole, as in `f($_POST)`, `foreach ($_COOKIE as $v)` or a
    * reference to it.
    */
  private def superglobalReads: Iterator[Expression] =
      superglobalReferences.flatMap { (name, ref) =>
        val element = elementOf(ref)
        val read = name match
          // as a whole `$_SERVER` is not input; which key is read decides
          case "_SERVER" => element.filter(isTaintedServerKey).map(outermost)
          case "_FILES" =>
              element.fold(Some(ref))(entry =>
                  Option.unless(readsServerFileKey(entry))(outermost(entry))
              )
          case _ => Some(element.fold(ref)(outermost))
        read.filter(isRead)
      }

  /** `$_FILES['f']` read only for a key PHP sets itself. */
  private def readsServerFileKey(entry: Call): Boolean =
      elementOf(entry).flatMap(literalKey).exists(Sources.serverFileKeys.contains)

  /** Whether the value of an expression goes anywhere. It does not when the expression is the
    * target of a plain assignment or of `$a[] = v`, an argument of `unset`, `isset`, `empty` or
    * `global`, or of a function that only counts or tests the array.
    */
  private def isRead(e: Expression): Boolean =
      !e.inCall.exists { c =>
          (c.name == Operators.assignment && e.argumentIndex == 1) ||
          (c.name == "array_push" && e.argumentIndex == 1 && isSynthetic(c)) ||
          NotReadingOperators.contains(c.name) ||
          (Sources.arrayTestNames.contains(c.name) && c.methodFullName == c.name)
      }

  private def isSynthetic(call: Call): Boolean =
      call.tag.nameExact(AstCreator.SyntheticCallTag).hasNext

  /** The request input read from `$_SERVER` where [[superglobalReads]] does not see it: an
    * attacker-controlled key of a copy of the array, any value where the keys are gone (`foreach`,
    * `implode`), and the variables that `extract` makes of the keys.
    */
  private def serverCopyReads: Iterator[Expression] =
    val copies =
        new ServerArrayCopies(atom, e => superglobalName(e).contains("_SERVER") && !isTarget(e))
    copies.reads.iterator.flatMap { copy =>
        elementOf(copy) match
          case Some(access) if superglobalName(copy).contains("_SERVER") => None
          case Some(access)            => Option.when(isTaintedServerKey(access))(outermost(access))
          case None if losesKeys(copy) => Some(copy)
          case None                    => extractedFrom(copy)
    }.filter(isRead)

  private def isTarget(e: Expression): Boolean =
      e.argumentIndex == 1 && e.inCall.exists(_.name == Operators.assignment)

  /** Whether the array is iterated over, or handed to a function that joins its values. */
  private def losesKeys(copy: Expression): Boolean =
      copy.inCall.exists { c =>
          ServerArrayCopies.MixingValues.contains(c.name) ||
          c.name == Operators.assignment && copy.argumentIndex == 2 &&
          c.argumentOption(1).exists {
              case i: Identifier => i.name.startsWith("iter_")
              case _             => false
          }
      }

  /** The variables named like an attacker-controlled key in a function that calls `extract` on the
    * array and assigns them nothing itself.
    */
  private def extractedFrom(copy: Expression): List[Expression] =
      copy.inCall.filter(_.name == "extract").flatMap { call =>
        val names = Option(call.method).iterator.ast.isIdentifier.filter(i =>
            i.method == call.method && isTaintedServerKey(i.name)
        ).l
        val assigned = names.filter(isTarget).map(_.name).toSet
        names.filterNot(i => assigned.contains(i.name))
      }.l

  /** Reads of a superglobal, or of an element of it, that the script has written before them on
    * every path: `$_POST["id"] = (int) $_POST["id"]; f($_POST["id"]);`. Such a read holds what was
    * written and not what the request sent. Where the written value comes from the request, its
    * flow begins at the read in the assignment.
    *
    * There is no control flow graph yet. A write counts when it is a statement of a block that the
    * read is in, and comes before it, with no label between the two that a `switch` or a `goto`
    * could enter at.
    */
  private class SuperglobalWrites:

    private type Path = (String, List[Option[String]])

    /** The writes that are statements of a block, by block. */
    private val writes: Map[Long, List[(Path, Call)]] =
      val assigned = atom.call.nameExact(Operators.assignment).flatMap(c =>
          c.argumentOption(1).flatMap(pathOf).map(_ -> c)
      )
      val removed = atom.call.nameExact("unset").flatMap(c =>
          c.argument.flatMap(pathOf).map(_ -> c)
      )
      (assigned ++ removed).filter { case ((_, keys), _) => keys.forall(_.isDefined) }
          .filter((_, call) => call.astParent.isInstanceOf[Block])
          .toList.groupBy((_, call) => call.astParent.id())

    /** The superglobal and the keys that lead to an element of it, `None` for a computed key. */
    private def pathOf(e: Expression): Option[Path] =
        superglobalName(e).map(_ -> Nil).orElse(e match
          case c: Call if c.name == Operators.indexAccess =>
              c.argumentOption(1).flatMap(pathOf).map((name, keys) =>
                  (name, keys :+ literalKey(c))
              )
          case _ => None
        )

    def overwritten(e: Expression): Boolean =
        writes.nonEmpty && pathOf(e).exists { (name, keys) =>
            statementsAround(e).exists { (block, statement) =>
                writes.getOrElse(block.id(), Nil).exists { case ((variable, written), call) =>
                    variable == name && keys.startsWith(written) && call.order < statement.order &&
                    !block.astChildren.exists(c =>
                        c.isInstanceOf[JumpTarget] && c.order > call.order &&
                            c.order <= statement.order
                    )
                }
            }
        }

    /** The blocks of its function that `e` is in, each with the statement of it that holds `e`. */
    private def statementsAround(e: Expression): Iterator[(Block, AstNode)] =
        Iterator.iterate(Option[(AstNode, AstNode)]((e.astParent, e)))(_.flatMap { (parent, _) =>
            Option.unless(parent.isInstanceOf[Method])(parent)
                .flatMap(p => Option(p.astParent).map(_ -> p))
        }).takeWhile(_.isDefined).flatten.collect { case (block: Block, statement) =>
            (block, statement)
        }
  end SuperglobalWrites

  private def isTaintedServerKey(call: Call): Boolean =
      literalKey(call) match
        // A dynamically computed key can be anything - treat it as a source.
        case None      => true
        case Some(key) => isTaintedServerKey(key)

  private def isTaintedServerKey(key: String): Boolean =
      WordPress.taintedServerKeys.exists(_.equalsIgnoreCase(key)) ||
          WordPress.taintedServerKeyPrefixes.exists(p =>
              key.regionMatches(true, 0, p, 0, p.length)
          )

  // --------------------------------------------------------------------------------------------
  // Sinks
  // --------------------------------------------------------------------------------------------

  private def isSink(call: Call): Boolean =
      Sinks.unambiguousCallNames.contains(call.name) ||
          matchesFullName(call, Sinks.fullNames) ||
          (Sinks.receiverGatedCallNames.contains(call.name) &&
              matchesReceiver(call, DatabaseReceiverPattern))

  private def isSqlSink(call: Call): Boolean =
      matchesFullName(call, Sinks.sqlFullNames) || Sinks.sqlCallNames.contains(call.name)

  // --------------------------------------------------------------------------------------------
  // Matching helpers
  // --------------------------------------------------------------------------------------------

  /** Exact `methodFullName` match, tolerating a namespace prefix: php2atom names a static call
    * `Request::input` but a fully qualified `\App\Http\Request::input(...)` keeps its namespace.
    */
  private def matchesFullName(call: Call, fullNames: Set[String]): Boolean =
    val mfn = call.methodFullName
    fullNames.exists(fn => mfn == fn || mfn.endsWith(s"\\$fn"))

  /** The receiver text of the call: the receiver's code when there is one (`$request->input`,
    * `$wpdb->query`), otherwise the `methodFullName`, which carries the qualifier for static calls
    * (`Request::get`, `DB::raw`).
    */
  private def receiverText(call: Call): String =
    val receiverCode = call.receiver.code.headOption.getOrElse("")
    if receiverCode.nonEmpty then receiverCode else call.methodFullName

  private def matchesReceiver(call: Call, pattern: Pattern): Boolean =
      pattern.matcher(receiverText(call)).find()

  private def unquote(code: String): String =
    val trimmed = code.trim
    if trimmed.length >= 2 &&
      ((trimmed.startsWith("'") && trimmed.endsWith("'")) ||
          (trimmed.startsWith("\"") && trimmed.endsWith("\"")))
    then trimmed.substring(1, trimmed.length - 1)
    else trimmed

  // --------------------------------------------------------------------------------------------
  // Forwarded-header values (client IP, host, scheme), trusted-proxy configuration and direct
  // header reads. Vocabulary and header matching are shared with the other languages through
  // `io.appthreat.x2cpg.passes.taggers.ForwardedHeaders`.
  // --------------------------------------------------------------------------------------------

  import ForwardedHeaders.{
      FORWARDED_HEADER_READ as ForwardedHeaderRead,
      PROXY_DERIVED as ProxyDerived,
      TRUSTED_PROXY_CONFIG as TrustedProxyConfig,
      TRUSTED_PROXY_HEADERS as TrustedProxyHeaders
  }

  /** Accessors of the client IP, host and scheme as Symfony/Laravel resolve them. Laravel's Request
    * extends Symfony's, so `getClientIp`/`getHost`/`getScheme` cover both; `ip()`, `secure()` and
    * `url()` are Laravel's own. The receiver gate is the request-shaped receiver of the source
    * half: `$request` by naming convention (the `$request->ip()` of a controller), or the resolved
    * `Request` class from the `use` statement. `url()` with no receiver and no arguments is
    * Laravel's global helper.
    */
  private def proxyDerivedKind(call: Call): Boolean =
      // Laravel's global helper `url()`: receiver-less and argument-less, it returns the current
      // request's URL. With an argument it builds a URL for that path instead, from configuration.
      (call.name == "url" && call.receiver.code.isEmpty && call.argument.l.isEmpty) ||
          matchesReceiver(call, RequestReceiverPattern)

  private def tagForwardedHeaders(dstGraph: DiffGraphBuilder): Unit =
    // (a) request accessors, gated on the request receiver (or Laravel's receiver-less `url()`).
    val kinds: Map[String, String] =
        Seq("getClientIp", "getClientIps", "ip").map(_ -> ForwardedHeaders.CLIENT_IP).toMap ++
            Seq("getHost", "getSchemeAndHttpHost", "getUri", "url")
                .map(_ -> ForwardedHeaders.HOST) ++
            Seq("getScheme", "isSecure", "secure").map(_ -> ForwardedHeaders.SCHEME)
    atom.call
        .nameExact(kinds.keys.toSeq*)
        .filter(proxyDerivedKind)
        .foreach { call =>
            Iterator(call).newTagNodePair(ProxyDerived, kinds(call.name)).store()(using dstGraph)
        }

    // (b) direct header reads; only a literal name counts. Symfony's bags,
    // `$request->headers->get('X-Forwarded-For')` and the `server` bag with the CGI-spelled keys,
    // and Laravel's getters on the request itself, `$request->header('X-Forwarded-For')` and
    // `$request->server('HTTP_X_FORWARDED_FOR')`.
    def tagHeaderRead(call: Call): Unit =
        call.argument.isLiteral.headOption
            .flatMap(l => ForwardedHeaders.canonicalHeader(l.code))
            .foreach(header =>
                Iterator(call).newTagNodePair(ForwardedHeaderRead, header).store()(using dstGraph)
            )
    atom.call.nameExact("get").foreach { call =>
      val receiverCode = call.receiver.code.headOption.getOrElse("")
      if receiverCode.endsWith("->headers") || receiverCode.endsWith("->server") then
        tagHeaderRead(call)
    }
    atom.call
        .nameExact("header", "server")
        .filter(matchesReceiver(_, RequestReceiverPattern))
        .foreach(tagHeaderRead)
    // `$_SERVER['HTTP_X_FORWARDED_FOR']`: an index access on the superglobal with a literal key.
    atom.call.name(Operators.indexAccess).foreach { access =>
      val base = access.argument.argumentIndex(1).isIdentifier.name.headOption
      if base.contains("_SERVER") then
        access.argument.isLiteral.headOption
            .flatMap(l => ForwardedHeaders.canonicalHeader(l.code))
            .foreach(header =>
                Iterator(access).newTagNodePair(ForwardedHeaderRead, header).store()(using dstGraph)
            )
    }

    // (c) configuration. Symfony: Request::setTrustedProxies($proxies, $trustedHeaderSet). The
    // bit flags name the trusted family: HEADER_FORWARDED is RFC 7239, HEADER_X_FORWARDED_* the
    // X-Forwarded family, and both together all of them.
    atom.call.nameExact("setTrustedProxies").foreach { call =>
      Iterator(call).newTagNodePair(TrustedProxyConfig, "symfony").store()(using dstGraph)
      val flags = call.argument.code.mkString(" ")
      ForwardedHeaders.headerFamilyFromFlags(flags).foreach { family =>
          Iterator(call).newTagNodePair(TrustedProxyHeaders, family).store()(using dstGraph)
      }
    }
    // Laravel 11 and later: `$middleware->trustProxies(at: ..., headers: ...)` in
    // bootstrap/app.php replaces the middleware class below.
    atom.call.nameExact("trustProxies").foreach { call =>
      Iterator(call).newTagNodePair(TrustedProxyConfig, "laravel").store()(using dstGraph)
      ForwardedHeaders.headerFamilyFromFlags(call.argument.code.mkString(" ")).foreach { family =>
          Iterator(call).newTagNodePair(TrustedProxyHeaders, family).store()(using dstGraph)
      }
    }
    // Laravel 10 and earlier: the TrustProxies middleware's $proxies/$headers fields. The class-body property
    // initializers lower to `$this->proxies = ...` / `$this->headers = ...` assignment calls.
    atom.call.name(Operators.assignment).foreach { assign =>
      val target = assign.argument.argumentIndex(1).code.headOption.getOrElse("")
      val value  = assign.argument.argumentIndex(2).code.headOption.getOrElse("")
      // Some synthetic assignment nodes carry no method; those are never a class body.
      val inTrustProxies = Option(assign.method).exists(_.fullName.contains("TrustProxies"))
      if inTrustProxies && (target == "$this->proxies" || target == "$this->headers") then
        Iterator(assign).newTagNodePair(TrustedProxyConfig, "laravel").store()(using dstGraph)
        if target == "$this->headers" then
          ForwardedHeaders.headerFamilyFromFlags(value).foreach { family =>
              Iterator(assign).newTagNodePair(TrustedProxyHeaders, family).store()(using dstGraph)
          }
    }
  end tagForwardedHeaders
end PhpFrameworkTagsPass
