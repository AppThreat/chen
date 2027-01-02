package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.codepropertygraph.generated.nodes.{
    Block,
    Call,
    Expression,
    Identifier,
    Literal,
    Local,
    Method,
    StoredNode
}
import io.shiftleft.semanticcpg.utils.PhpCallbacks
import scala.util.matching.Regex

/** Creates tags on nodes based on common patterns and language-specific conventions */
class EasyTagsPass(atom: Cpg) extends CpgPass(atom):

  private val RE_CHARS = "[](){}*+&|?.,\\$"

  // Nodes already given a tag name by this pass, so a node matched by two rules of one crypto
  // tagger carries each tag name once.
  private val taggedOnce = scala.collection.mutable.HashSet.empty[(Long, String)]

  /** Tags a node unless it already carries a tag of that name, whether from an earlier pass or from
    * another rule of this one.
    */
  private def tagNode(node: StoredNode, tagName: String)(using dstGraph: DiffGraphBuilder): Unit =
      if !taggedOnce.contains((node.id(), tagName)) &&
        !Iterator.single(node).tag.nameExact(tagName).hasNext
      then
        taggedOnce.add((node.id(), tagName))
        Iterator.single(node).newTagNode(tagName).store()

  private def tagNodes(nodes: Iterator[? <: StoredNode], tagName: String)(using
    dstGraph: DiffGraphBuilder
  ): Unit = nodes.foreach(tagNode(_, tagName))

  /** A precompiled regex plus the literal substrings every match must contain (P.2 prefilter, the
    * template ChennaiTagsPass established for the juice-shop hot spot). The per-call loop below
    * tests ~20 of these against every CALL node - 1.3M on the django wheel - and the regex engine
    * is only entered when at least one literal of every group occurs in the string. A group is an
    * OR over its literals; multiple groups are ANDed. A prefilter that is subtly narrower than its
    * regex is a silent detection loss, so every wrapped pattern keeps its literals inside this file
    * next to the pattern and EasyTagsPassTests proves, for each regex's representative matches,
    * that the literals do not reject them.
    */
  private class PrefilteredRegex(pattern: String, requiredLiterals: Seq[String]*):
    private val re = pattern.r
    def matches(s: String): Boolean =
        requiredLiterals.forall(group => group.exists(s.contains)) && re.matches(s)

  // Node.js handler conventions (Express, Koa, Fastify-style `req`/`res`/`ctx`). Each pattern is
  // matched from the START of a node's code, so it describes the node itself: the read `req.query`
  // or the call `res.send(x)`. Unanchored (`.*req\.query.*`), they also matched every statement
  // assigning such a read and every enclosing call whose callback merely mentioned one - the
  // `app.get('/x', (req, res) => ...)` registration became both a source and a sink - and the
  // receiver names were not delimited, so `expires.setFullYear` was a response call and anything
  // spelled with `db` in it (`feedbackService`) a database sink.
  private val JsRequestRead = java.util.regex.Pattern.compile(
    "(?s)(req|ctx|context)\\.(originalUrl|path|protocol|route|secure|signedCookies|stale|subdomains|xhr|app|pipe|file|files|baseUrl|fresh|hostname|ip|url|ips|method|body|param|params|query|cookies|request)(?![\\w$]).*"
  )

  /** A response method called with something to send, also after `res.status(code)`. A
    * zero-argument `res.json()` is the Fetch API reading a response body, not a handler writing
    * one. `res.json(x)` writes the response body of an API handler - the data-egress view of
    * reachables wants it even though a browser does not render `application/json` as HTML; `jsonp`
    * runs the callback name it is given and stays.
    */
  private val JsResponseCall = java.util.regex.Pattern.compile(
    "(?s)(res|ctx|context)(\\.status\\([^)]*\\))?\\.(append|attachment|cookie|download|end|format|json|jsonp|links|location|redirect|render|send|sendFile|sendStatus|set|setHeader|writeHead|vary)\\s*\\((?!\\s*\\)).*"
  )

  /** Response methods that set a header: one given only literals (`res.setHeader("X-Content-Type-
    * Options", "nosniff")`) writes what the code says.
    */
  private val JsHeaderMethods = Set("append", "set", "setHeader", "vary", "writeHead")

  /** Koa's response body is a property write: `ctx.body = data`. */
  private val JsResponseWrite =
      java.util.regex.Pattern.compile("(?s)(ctx|context)\\.body\\s*=.*")

  /** A client/SDK action, as the callee of a call: `s3.upload`, `sqs.send`, `lambda.invoke`. The
    * receiver must be an instance (`client`, `this.queue`): `Object.create` and other capitalised
    * receivers are static helpers, `this.send` is the class's own method, and a lowering temporary
    * (`_tmp_3.create`) stands for some other expression.
    */
  private val JsSdkVerb = java.util.regex.Pattern.compile(
    "(?s)(?!this\\.[\\w$]+$)(?!_tmp_)(this\\.)?[a-z_$][\\w$]*(\\.[\\w$]+)*\\.(list|create|upload|delete|execute|command|invoke|submit|send)"
  )

  /** Receivers whose `send`/`delete`/`list` are no SDK action. The browser's own channels send what
    * the page chose to send - a request body, a socket frame - to where the page connected them
    * (`xhr.send(body)`); collections and a request's own containers delete an entry
    * (`map.delete(k)`, `cookies.delete('session')`, `url.searchParams.delete('q')`).
    */
  private val NonClientConstructors = Set(
    "XMLHttpRequest",
    "WebSocket",
    "BroadcastChannel",
    "Worker",
    "SharedWorker",
    "RTCDataChannel",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "URLSearchParams",
    "Headers",
    "FormData"
  )
  private val RequestContainers = Set("cookies", "headers", "searchParams", "formData", "params")

  private def isNotSdkClient(callee: Call): Boolean =
      js.JsShapes.fieldBase(callee).exists { base =>
          js.JsShapes.memberPath(base).flatMap(_.lastOption).exists(RequestContainers.contains) ||
          js.DomRecognizer.constructedBy(base, NonClientConstructors)
      }

  // NB: there is no filename-keyed PY_REQUEST_PATTERNS heuristic
  // (".*(views|engine|api|base|http).py:<module>.*"). The framework recognizers in
  // passes/taggers/python/ tag handler parameters and request accesses structurally
  // (decorators, inheritance, parameter names/types), which covers Django views and Flask apps
  // regardless of the file they live in. The request-ACCESS expression tagging below (step 3b)
  // is framework-agnostic and keyed on the expression.

  // NB: get_object_* helpers are ORM reads, not response outputs - they are handled as `db-read`,
  // not framework-output, so they are intentionally absent here.
  private val PY_RESPONSE_PATTERNS = Array(
    ".*\\.(views|engine|api|base|http)\\..*(HttpResponse|render|Response|jsonify|make_response|render_template|abort).*",
    ".*(HttpResponse|render|Response|jsonify|make_response|render_template|abort).*"
  )

  private def language: String = atom.metaData.language.headOption.getOrElse("")

  override def run(dstGraph: DiffGraphBuilder): Unit =
    tagCommonPatterns(dstGraph)
    tagByLanguage(dstGraph)
    tagTlsConfig(dstGraph)

  private def tagTlsConfig(dstGraph: DiffGraphBuilder): Unit =
      TlsConfigTags.find(atom, language).foreach { (node, value) =>
          if !taggedOnce.contains((node.id(), TlsConfigTags.TagName)) &&
            !Iterator.single(node).tag.nameExact(TlsConfigTags.TagName).hasNext
          then
            taggedOnce.add((node.id(), TlsConfigTags.TagName))
            Iterator.single(node).newTagNodePair(TlsConfigTags.TagName, value).store()(using
            dstGraph)
      }

  private def tagCommonPatterns(dstGraph: DiffGraphBuilder): Unit =
    // Validation patterns
    atom.method.internal.name(".*(valid|check).*").newTagNode("validation").store()(using dstGraph)
    atom.method.internal.name("is[A-Z].*").newTagNode("validation").store()(using dstGraph)
    atom.method.internal.name("is_[a-z].*").newTagNode("validation").store()(using dstGraph)
    atom.method.internal.name("has_[a-z].*").newTagNode("validation").store()(using dstGraph)

    // Sanitization patterns
    atom.method.internal.name(".*(encode|escape|sanit).*").newTagNode("sanitization").store()(
      using dstGraph
    )

    // Authentication/Authorization patterns
    atom.method.internal.name(".*(login|authenti).*").newTagNode("authentication").store()(using
    dstGraph)
    atom.method.internal.name(".*(has_perm|get_perms).*").newTagNode("authentication").store()(
      using dstGraph
    )
    atom.method.internal.name(".*(authori).*").newTagNode("authorization").store()(using dstGraph)

  private def tagByLanguage(dstGraph: DiffGraphBuilder): Unit =
      language match
        case lang if lang == Languages.RUBYSRC =>
            tagRubyPatterns(dstGraph)
        case lang if lang == Languages.JSSRC || lang == Languages.JAVASCRIPT =>
            tagJavaScriptPatterns(dstGraph)
        case lang if lang == Languages.PYTHON || lang == Languages.PYTHONSRC =>
            tagPythonPatterns(dstGraph)
        case lang if lang == Languages.NEWC || lang == Languages.C =>
            tagCPatterns(dstGraph)
        case lang if lang == Languages.PHP =>
            tagPhpPatterns(dstGraph)
        case lang
            if Seq(Languages.JAVA, Languages.JAVASRC, "JAR", "JIMPLE", "ANDROID", "APK", "DEX")
                .contains(lang) =>
            tagJavaPatterns(dstGraph)
        case _ =>

  /** Ruby sink families, on the vocabulary of the Python and Java arms - until these existed a Ruby
    * graph had no tagged sinks, and reachables found nothing in a Rails application. Kernel methods
    * resolve to `__core.Kernel.<name>`; other calls mostly stay unresolved, so a class receiver is
    * matched in the call's code, as written (`File.open(path)`) or lowered through a temporary
    * (`(<tmp-0> = User).where(...)`).
    */
  private def tagRubySinkFamilies(dstGraph: DiffGraphBuilder): Unit =
    def onReceivers(receivers: Seq[String], methods: Seq[String]): Iterator[Call] =
      val pattern =
          raw"""(?s)^(?:\(<tmp-\d+> = )?(?:::)?(?:${receivers.mkString("|")})\)?\.(?:${methods
                  .mkString("|")})\b.*"""
      atom.call.nameExact(methods*).code(pattern)
    // a call without arguments or parentheses (`klass.constantize`) is lowered as a field access
    def named(methods: String*): Iterator[Call] =
        atom.call.nameExact(methods*) ++ atom.call.nameExact(Operators.fieldAccess).filter(
          _.argument.argumentIndex(2).exists(f => methods.contains(f.code))
        )
    def kernel(methods: String*): Iterator[Call] =
        atom.call.methodFullName(s"__core\\.Kernel\\.(${methods.mkString("|")})")
    // the first argument is the query, the template or the target, not keywords (`where(id: x)`
    // binds its value as a parameter)
    def positionalFirst(calls: Iterator[Call]): Iterator[Call] =
        calls.filter(_.argument.argumentIndex(1).exists(_.argumentName.isEmpty))
    def nonLiteralFirst(calls: Iterator[Call]): Iterator[Call] =
        calls.filter(_.argument.argumentIndex(1).exists(a => !a.isInstanceOf[Literal]))
    def tag(calls: Iterator[Call], names: String*): Unit =
      val sinks = calls.l
      names.foreach(name => sinks.iterator.newTagNode(name).store()(using dstGraph))

    // Commands: Kernel's, backticks and %x(), and the process libraries
    tag(kernel("system", "exec", "spawn", "`"), "code-execution", "shell-exec")
    tag(atom.call.nameExact("<operator>.backticks"), "code-execution", "shell-exec")
    tag(
      onReceivers(Seq("IO"), Seq("popen")) ++ onReceivers(Seq("Process"), Seq("spawn", "exec")) ++
          onReceivers(Seq("PTY"), Seq("spawn")) ++
          onReceivers(
            Seq("Open3"),
            Seq(
              "capture2",
              "capture2e",
              "capture3",
              "popen2",
              "popen2e",
              "popen3",
              "pipeline_r",
              "pipeline_w",
              "pipeline_rw",
              "pipeline"
            )
          ),
      "code-execution",
      "shell-exec"
    )
    // Kernel#open runs a command for a path starting with `|`
    tag(kernel("open"), "file-io", "shell-exec")
    // Code: eval and the *_eval/*_exec family on any receiver
    tag(
      kernel("eval", "instance_eval", "class_eval", "module_eval") ++
          nonLiteralFirst(
            atom.call.nameExact(
              "instance_eval",
              "class_eval",
              "module_eval",
              "instance_exec",
              "class_exec"
            )
          ),
      "code-execution"
    )
    // Reflection steered by data: a method or constant named by a non-literal
    tag(
      nonLiteralFirst(
        atom.call.nameExact(
          "send",
          "public_send",
          "__send__",
          "const_get",
          "method",
          "instance_variable_get",
          "instance_variable_set"
        )
      ) ++ named("constantize", "safe_constantize"),
      "reflection"
    )
    // SQL: the connection's query methods, and ActiveRecord's query builders given SQL as text
    tag(
      atom.call.nameExact(
        "find_by_sql",
        "count_by_sql",
        "execute",
        "exec_query",
        "exec_update",
        "exec_delete",
        "exec_insert",
        "select_all",
        "select_one",
        "select_value",
        "select_values",
        "select_rows",
        "sanitize_sql"
      ) ++
          positionalFirst(
            atom.call.nameExact(
              "where",
              "rewhere",
              "not",
              "order",
              "reorder",
              "group",
              "having",
              "joins",
              "from",
              "select",
              "pluck",
              "lock",
              "update_all",
              "delete_all",
              "destroy_all",
              "exists?",
              "find_by",
              "calculate",
              "sum",
              "average",
              "minimum",
              "maximum"
            )
          ),
      "sql"
    )
    // Files
    tag(
      onReceivers(
        Seq("File", "IO"),
        Seq(
          "open",
          "new",
          "read",
          "readlines",
          "binread",
          "write",
          "binwrite",
          "foreach",
          "delete",
          "unlink",
          "rename",
          "symlink",
          "link",
          "chmod",
          "chown",
          "truncate"
        )
      ) ++ onReceivers(
        Seq("FileUtils"),
        Seq(
          "cp",
          "cp_r",
          "mv",
          "rm",
          "rm_r",
          "rm_rf",
          "rm_f",
          "mkdir_p",
          "ln_s",
          "touch",
          "copy",
          "move",
          "remove",
          "remove_dir",
          "install",
          "chmod",
          "chown"
        )
      ) ++ onReceivers(
        Seq("Dir"),
        Seq("glob", "entries", "children", "each_child", "scan", "mkdir", "rmdir")
      )
          ++ onReceivers(
            Seq("YAML", "Psych"),
            Seq("load_file", "safe_load_file", "unsafe_load_file")
          ),
      "file-io"
    )
    tag(atom.call.nameExact("send_file", "send_data"), "file-io", "framework-output")
    // Deserialisation that instantiates objects from attacker-controlled bytes
    tag(
      onReceivers(Seq("Marshal"), Seq("load", "restore")) ++
          onReceivers(Seq("YAML", "Psych"), Seq("load", "unsafe_load", "load_stream", "parse")) ++
          onReceivers(Seq("Oj"), Seq("load", "object_load")) ++
          onReceivers(Seq("JSON"), Seq("load", "restore")),
      "unsafe-deserialization"
    )
    // Output: raw HTML, a template rendered from data, a redirect to a data-chosen target
    tag(named("html_safe") ++ atom.call.nameExact("raw"), "framework-output")
    tag(
      atom.call.nameExact("render").filter(_.argument.exists(a =>
          a.argumentName.exists(Set("inline", "html", "plain", "body"))
      )),
      "framework-output",
      "template-injection"
    )
    // a redirect to a target the request chose: not a literal, not a route helper (`root_url`,
    // `user_path(user)`), which are the application's own
    // (an argument-less helper is lowered as a field access, so its code is matched)
    val routeHelper = """(?s)^(?:[\w.]*\.)?\w+_(?:path|url)\b.*""".r
    tag(
      atom.call.nameExact("redirect_to", "redirect_back").filter(
        _.argument.argumentIndex(1).exists {
            case _: Literal => false
            case target     => !routeHelper.matches(target.code)
        }
      ),
      "framework-output"
    )
  end tagRubySinkFamilies

  private def tagRubyCryptoPatterns(dstGraph: DiffGraphBuilder): Unit =
    val cryptoPrefix =
        "^(?:OpenSSL|Digest|SecureRandom|JWT|BCrypt|RbNaCl|SCrypt|Argon2)\\..*".r
    val cryptoReceiverType =
        "^(?:OpenSSL|Digest|BCrypt|RbNaCl|SCrypt|Argon2)(?:\\..*)?$".r
    val cryptoGeneratePattern =
        ("^(?:" +
            "OpenSSL\\.Cipher(?:\\.[A-Za-z0-9_]+)*\\.(?:update|final|random_key|random_iv)|" +
            "OpenSSL\\.Digest(?:\\.[A-Za-z0-9_]+)*\\.(?:digest|hexdigest|base64digest|update)|" +
            "OpenSSL\\.HMAC\\.(?:digest|hexdigest|base64digest|update)|" +
            "OpenSSL\\.PKey(?:\\.[A-Za-z0-9_]+)*\\.(?:generate|sign|verify|sign_raw|verify_raw|derive|encapsulate|decapsulate|dh_compute_key|public_encrypt|private_decrypt|private_encrypt|public_decrypt)|" +
            "OpenSSL\\.HPKE(?:\\.[A-Za-z0-9_]+)*\\.(?:encap|decap|seal|open|export)|" +
            "OpenSSL\\.KDF\\.(?:pbkdf2_hmac|scrypt|hkdf)|" +
            "OpenSSL\\.PKCS5\\.(?:pbkdf2_hmac|pbkdf2_hmac_sha1)|" +
            "OpenSSL\\.Random\\.random_bytes|" +
            "Digest\\.[A-Za-z0-9_]+\\.(?:digest|hexdigest|base64digest|file)|" +
            "SecureRandom\\.(?:random_bytes|hex|base64|urlsafe_base64|bytes|alphanumeric|uuid)|" +
            "JWT\\.(?:encode|decode)|" +
            "BCrypt\\.Password\\.(?:create|new|initialize)|" +
            "(?:RbNaCl|SCrypt|Argon2)(?:\\.[A-Za-z0-9_]+)*\\.(?:encrypt|decrypt|box|open|sign|verify|hash|digest|create|generate)" +
            ")$").r
    val cryptoAlgoClassPattern =
        ("^(?:" +
            "OpenSSL\\.PKey\\.(?:RSA|EC|DSA|DH)\\..*|" +
            "OpenSSL\\.Cipher\\.(?:AES|DES|BF|CAST5|RC4|ChaCha20).*|" +
            "OpenSSL\\.Digest\\.(?:MD5|SHA1|SHA224|SHA256|SHA384|SHA512).*|" +
            "Digest\\.(?:MD5|SHA1|SHA2|SHA256|SHA384|SHA512|RMD160)\\..*|" +
            "BCrypt\\.Password\\..*" +
            ")$").r
    // `cipher.encrypt` and `cipher.decrypt` only select the mode of an OpenSSL::Cipher (the
    // counterpart of Java's Cipher.init): crypto calls, but the operation is `update` or `final`.
    val cipherModeOps = Set("encrypt", "decrypt")
    val zeroArgCryptoOps =
        Set(
          "final",
          "digest",
          "hexdigest",
          "base64digest",
          "random_key",
          "encapsulate",
          "random_iv"
        )

    // Every pattern above is anchored at one of these names, so a string that starts with none of
    // them skips the regexes.
    val cryptoStarts =
        Seq("OpenSSL", "Digest", "SecureRandom", "JWT", "BCrypt", "RbNaCl", "SCrypt", "Argon2")
    def startsCrypto(s: String): Boolean = cryptoStarts.exists(s.startsWith)

    tagNodes(
      atom.identifier
          .filter(id =>
              startsCrypto(id.typeFullName) && cryptoReceiverType.matches(id.typeFullName)
          ),
      "crypto"
    )(using dstGraph)

    atom.call.foreach { call =>
      val candidates = (Option(call.methodFullName).filterNot(_.startsWith("<")) ++
          call.possibleTypes ++ call.dynamicTypeHintFullName).toSeq.filter(startsCrypto)
      val isCryptoCall = candidates.exists(cryptoPrefix.matches)
      if isCryptoCall then
        tagNode(call, "crypto")(using dstGraph)
        if candidates.exists(cryptoGeneratePattern.matches) then
          tagNode(call, "crypto-generate")(using dstGraph)
        if candidates.exists(cryptoAlgoClassPattern.matches) then
          tagNode(call, "crypto-algorithm")(using dstGraph)
        tagNodes(
          call.argument.isLiteral
              .filter(lit => EasyTagsPass.isCryptoAlgorithmLiteral(lit.code, anyCase = true)),
          "crypto-algorithm"
        )(using dstGraph)
      else if call.name == Operators.fieldAccess then
        // Argument-less Ruby calls like `cipher.final` or `digest.hexdigest` lower to fieldAccess.
        val baseIsCrypto = call.argument.argumentIndex(1).isIdentifier.exists(id =>
            cryptoReceiverType.matches(id.typeFullName)
        )
        val op = call.argument.argumentIndex(2).isFieldIdentifier.map(
          _.canonicalName.stripPrefix("@")
        ).headOption
        if baseIsCrypto && op.exists(o => zeroArgCryptoOps.contains(o) || cipherModeOps.contains(o))
        then
          tagNode(call, "crypto")(using dstGraph)
          if op.exists(zeroArgCryptoOps.contains) then
            tagNode(call, "crypto-generate")(using dstGraph)
      end if
    }
  end tagRubyCryptoPatterns

  private def tagRubyPatterns(dstGraph: DiffGraphBuilder): Unit =
    tagRubySinkFamilies(dstGraph)
    tagRubyCryptoPatterns(dstGraph)
    val httpLibraries =
        Seq("URI", "Net::HTTP", "HTTParty", "RestClient", "Faraday", "HTTP", "Excon")

    httpLibraries.foreach { httpLib =>
      val httpClientMethod = s".*$httpLib.*(new|get|post|parse).*"
      atom.call.code(httpClientMethod).newTagNode("http-client").store()(using dstGraph)

      atom.call.code(httpClientMethod)
          .argument
          .isLiteral
          .filterNot(l => l.code.length < 4)
          .filterNot(l => l.code.startsWith("'/#"))
          .filter(l => Seq("http", "api", "/").exists(l.code.contains))
          .newTagNode("http-endpoint")
          .store()(using dstGraph)
    }

  // Raw-HTML template sinks: the value is interpolated into the DOM without
  // escaping, which is the XSS sink shape of every JS template dialect the
  // JavaScript frontend ingests.
  //
  //   Svelte  {@html expr}                    -> TEMPLATE_DOM JSXExpressionContainer
  //   Vue     v-html="expr"                   -> TEMPLATE_DOM JSXAttribute
  //   React   dangerouslySetInnerHTML={{...}}  -> TEMPLATE_DOM JSXAttribute
  //
  // Anchored at the start of the node's `code` on purpose: the enclosing
  // JSXFragment's code is the whole template, so an unanchored `.*@html.*`
  // would tag the entire component as a sink.
  private val RAW_HTML_TEMPLATE_SINKS =
      "(?s)(\\{@html\\b.*|x-html\\b.*|v-html\\b.*|dangerouslySetInnerHTML\\b.*)"

  // Svelte's `{@html}` is named after the construct (`SvelteHtmlTag`) when astgen supplies the
  // `svelteKind` key, which is a stronger signal than the code pattern; the code pattern still
  // covers Vue and React, and Svelte output from an older astgen.
  private val RAW_HTML_TEMPLATE_DOM_NAMES =
      "JSXAttribute|JSXExpressionContainer|SvelteHtmlTag"

  private val SVELTE_RAW_HTML_DOM_NAME = "SvelteHtmlTag"

  private val RawHtmlCodePattern = RAW_HTML_TEMPLATE_SINKS.r

  /** Tags raw-HTML template interpolations as `framework-output`, at the DOM node and at the
    * interpolated expression.
    *
    * The TEMPLATE_DOM node is tagged as an inventory of render sites, queried from the DOM side
    * (`cpg.templateDom.where(_.tag.name("framework-output")).code.l`) because `tag` has no
    * `templateDom` step. Reachability does not consume this tag.
    *
    * The reachable half is the interpolated expression itself. `AstForTemplateDomCreator` wraps a
    * template interpolation in an `<operator>.interpolation` call, so the rendered value is a call
    * argument with a reaching definition, and `ReachableSlicing.collectBasicFlows` picks the call
    * up via its `.call` sink category. A flow therefore terminates on the markup that renders the
    * value, not on the script-side line that computed it.
    */
  private def tagRawHtmlTemplateSinks(dstGraph: DiffGraphBuilder): Unit =
    val sinkSites = atom.templateDom
        .name(RAW_HTML_TEMPLATE_DOM_NAMES)
        .filter(dom =>
            dom.name == SVELTE_RAW_HTML_DOM_NAME || RawHtmlCodePattern.matches(dom.code)
        )
        .l
    if sinkSites.isEmpty then return

    sinkSites.iterator.newTagNode("framework-output").store()(using dstGraph)

    // The interpolation wrapper, or the expression's own call when it already was one
    // (`{@html render()}`). Restricted to the sink site's own subtree so a nested element's
    // interpolation is not tagged along with it. `xss` names the sink's category, so that a flow
    // through an HTML sanitiser (`sanitizer-xss`, e.g. DOMPurify) is recognised as neutralised.
    val rendered = sinkSites.iterator.ast.collectAll[Call].dedup.l
    rendered.iterator.newTagNode("framework-output").store()(using dstGraph)
    rendered.iterator.newTagNode("xss").store()(using dstGraph)

  private def tagJavaScriptPatterns(dstGraph: DiffGraphBuilder): Unit =
    def matches(p: java.util.regex.Pattern, c: Call) = p.matcher(c.code).matches()
    def isAssignment(c: Call)                        = c.name.startsWith("<operator>.assignment")
    // Request/Response patterns
    atom.call
        .filter(c => !isAssignment(c) && matches(JsRequestRead, c))
        .newTagNode("framework-input")
        .store()(using dstGraph)
    atom.call
        .filter { c =>
            if isAssignment(c) then matches(JsResponseWrite, c)
            else if c.name == Operators.fieldAccess then
              matches(JsSdkVerb, c) && !isNotSdkClient(c)
            else
              !c.name.startsWith("<operator>") &&
              matches(JsResponseCall, c) &&
              !(JsHeaderMethods.contains(c.name) && c.argument.argumentIndexGt(0).l.forall(
                _.isInstanceOf[Literal]
              ))
        }
        .newTagNode("framework-output")
        .store()(using dstGraph)

    tagRawHtmlTemplateSinks(dstGraph)

    // Prototype risks
    atom.method.name("create")
        .external
        .callIn(using NoResolve)
        .argumentIndex(1)
        .codeExact("Object.create(null)")
        .newTagNode("no-proto")
        .store()(using dstGraph)

    val protoAssignmentMethods = Seq(
      "Object.assign",
      "Object.defineProperty",
      "Object.defineProperties",
      "Object.setPrototypeOf",
      "Reflect.defineProperty",
      "Reflect.setPrototypeOf",
      "Reflect.set"
    )

    protoAssignmentMethods.foreach { method =>
        atom.call
            .filter(_.dynamicTypeHintFullName.contains(method))
            .newTagNode("proto-assign")
            .store()(using dstGraph)
    }

    // HTTP client calls
    val httpClientPackages = EasyTagsPass.HttpClientPackages

    httpClientPackages.foreach { pkg =>
      val pkgTag = s"pkg:npm/$pkg@.*"

      atom.tag.name(pkgTag)
          .method
          .callIn(using NoResolve)
          .newTagNode("http-client")
          .store()(using dstGraph)

      atom.tag.name(pkgTag)
          .method
          .callIn(using NoResolve)
          .argument
          .isIdentifier
          .typeFullName(s"$pkg.*")
          .newTagNode("http-client")
          .store()(using dstGraph)

      atom.tag.name(pkgTag)
          .method
          .callIn(using NoResolve)
          .argument
          .isLiteral
          .newTagNode("http-endpoint")
          .store()(using dstGraph)

      atom.tag.name(pkgTag)
          .method
          .callIn(using NoResolve)
          .argument
          .isIdentifier
          .typeFullNameExact("__ecma.String")
          .filter(i => i.name == i.name.toUpperCase)
          .newTagNode("http-endpoint")
          .store()(using dstGraph)
    }

    // CLI source tagging
    atom.method.internal
        .fullName("(index|app).(js|jsx|ts|tsx)::program")
        .newTagNode("cli-source")
        .store()(using dstGraph)

    // Exported methods
    atom.call
        .where(_.methodFullName(Operators.assignment))
        .code("(module\\.)?exports.*")
        .argument
        .isCall
        .methodFullName
        .filterNot(_.startsWith("<"))
        .foreach { methodName =>
            atom.method.nameExact(methodName).newTagNode("exported").store()(using dstGraph)
        }

    // DOM-related events
    atom.method.external
        .name(
          "(addEventListener|fetch|createElement|createTextNode|importNode|appendChild|insertBefore)"
        )
        .parameter
        .newTagNode("dom")
        .store()(using dstGraph)

    atom.method.internal
        .name("(GET|POST|PUT|DELETE|HEAD|OPTIONS|request)")
        .parameter
        .newTagNode("http")
        .store()(using dstGraph)

    tagJsCryptoPatterns(dstGraph)
  end tagJavaScriptPatterns

  private def tagJsCryptoPatterns(dstGraph: DiffGraphBuilder): Unit =
    val rules = JsCryptoRules(atom)
    atom.call.foreach { call =>
      val fullName  = Option(call.methodFullName).getOrElse("")
      val webCrypto = rules.webCrypto(call)
      val isBuilder = rules.isJoseBuilder(call)
      // the cheap substring tests keep the regexes off every call that names no crypto module
      val isLibrary = JsCryptoRules.FullNameLiterals.exists(fullName.contains) &&
          JsCryptoRules.Library.matches(fullName)
      if isLibrary || isBuilder || webCrypto.isDefined then
        tagNode(call, "crypto")(using dstGraph)
        val generates = isBuilder || webCrypto.contains(true) ||
            (isLibrary && JsCryptoRules.Generate.matches(fullName))
        if generates then tagNode(call, "crypto-generate")(using dstGraph)
        // an algorithm is passed as a literal or in an options object, which is lowered to a
        // block of property assignments (`{ algorithm: "HS256" }`, `{ name: "AES-GCM" }`), or
        // as a constant of the file
        val options = call.argument.isBlock.astChildren.isCall.argument.l
        val values  = call.argument.l ++ options
        tagNodes(
          (values.iterator.collect { case l: Literal => l } ++
              values.iterator.collect { case i: Identifier => i }.flatMap(rules.constantOf))
              .filter(lit => EasyTagsPass.isCryptoAlgorithmLiteral(lit.code, anyCase = true)),
          "crypto-algorithm"
        )(using dstGraph)
    }
  end tagJsCryptoPatterns

  private def tagPythonPatterns(dstGraph: DiffGraphBuilder): Unit =
    val pyResponseRegexes = PY_RESPONSE_PATTERNS.map(_.r)
    val pyResponseCallRegex =
        ".*(HttpResponse|render|Response|abort|jsonify|make_response|render_template).*".r
    val pyResponseFileRegex = ".*(views|engine|core|api|base|http).py.*".r
    val validationRegex     = "^is_[a-z].*$".r
    val cliFilenameRegex    = ".*(cli|main|command).*".r

    // Identifiers and calls are both per-node loops over the whole graph; every PrefilteredRegex
    // below declares the literals its pattern cannot match without, so the regex engine is
    // skipped for the vast majority of nodes.
    val aiohttpRegex = PrefilteredRegex(".*aiohttp.*", Seq("aiohttp"))
    val socketRegex = PrefilteredRegex(
      ".*socket\\.(socket|connect|send|recv|sendto|recvfrom|wrap_socket|getprotobyname).*",
      Seq("socket.")
    )
    val sslRegex = PrefilteredRegex(
      ".*ssl\\.(wrap_socket|SSLContext|create_default_context|get_server_certificate).*",
      Seq("ssl.")
    )
    val netProtocolRegex = PrefilteredRegex(
      ".*(ftplib\\.FTP|poplib\\.POP3|impacket\\.smbconnection|telnetlib\\.Telnet).*",
      Seq("ftplib.", "poplib.", "impacket.", "telnetlib.")
    )
    val shutilRegex =
        PrefilteredRegex(".*(shutil\\.copy|Path\\.open).*", Seq("shutil.", "Path."))
    // Safe (round-trippable) (de)serialisation: json/yaml-safe/csv. Kept distinct from the unsafe
    // loaders below so an `appsec`-style profile can treat only the dangerous ones as sinks.
    val serializationRegex = PrefilteredRegex(
      ".*(json\\.(loads|dumps)|yaml\\.(safe_load|dump)|csv\\.DictWriter).*",
      Seq("json.", "yaml.", "csv.")
    )
    // Unsafe deserialisation: loaders that can instantiate arbitrary objects / execute code when fed
    // attacker-controlled bytes. base64/json are intentionally excluded (encoding, not deser).
    val deserializationRegex = PrefilteredRegex(
      ".*(pickle\\.(load|loads)|cPickle\\.(load|loads)|_pickle\\.(load|loads)|yaml\\.(unsafe_load|full_load)|yaml\\.load|marshal\\.(load|loads)|jsonpickle\\.decode|dill\\.(load|loads)|shelve\\.open).*",
      Seq("pickle.", "cPickle.", "_pickle.", "yaml.", "marshal.", "jsonpickle.", "dill.", "shelve.")
    )
    // Django/SQLAlchemy ORM read accessors. Their return value is data already persisted in the
    // datastore, a different trust level from live request input; tagged `db-read` so profiles can
    // treat the accessor as a declassification barrier and prune object-identity over-tainting.
    // Matched by call name (helpers) or accessor-name + an `objects`/`query` manager in the
    // methodFullName, since the frontend lowers the receiver chain to a temporary.
    val dbReadHelperNames =
        Set("get_object_or_404", "get_list_or_404", "get_object", "get_queryset")
    val ormAccessorNames =
        Set("get", "filter", "first", "last", "all", "get_or_create", "earliest", "latest")
    // Well-known Django/DRF/stdlib neutralisers. A flow passing through one of these is
    // considered sanitised for the relevant category (open-redirect guards, HTML/JS escapers,
    // tag strippers). Tagged `sanitization` so the appsec profile drops the flow.
    val sanitizerCallNames =
        Set(
          "url_has_allowed_host_and_scheme",
          "is_safe_url",
          "escape",
          "conditional_escape",
          "escapejs",
          "strip_tags",
          "format_html",
          "urlize"
        )
    val regexLibRegex  = PrefilteredRegex(".*re\\.(compile|findall|search|match).*", Seq("re."))
    val importlibRegex = PrefilteredRegex(".*importlib\\.import_module.*", Seq("importlib."))
    val sqlRegex = PrefilteredRegex(
      ".*(sqlalchemy|apsw|cursor|conn|session|sqlite3)\\.(execute|executemany|executescript|raw|extra|query|add|commit|create_engine|sessionmaker).*",
      Seq("sqlalchemy", "apsw", "cursor", "conn", "session", "sqlite3")
    )
    val sqlIdentifierRegex = PrefilteredRegex(
      ".*(sqlalchemy|apsw|sqlite3).*",
      Seq("sqlalchemy", "apsw", "sqlite3")
    )
    val concurrentRegex = PrefilteredRegex(
      ".*(multiprocess|multiprocessing|threading)\\.(Process|Thread).*",
      Seq("multiprocess", "threading")
    )
    val cryptoLibPrefix =
        "^(?:cryptography|Crypto|Cryptodome|ecdsa|nacl|OpenSSL|hashlib|hmac|secrets|jwt|jose|authlib\\.jose|jwcrypto|bcrypt|argon2|passlib)"
    val cryptoLibs = s"$cryptoLibPrefix\\..*"
    val cryptoLibLiterals = Seq(
      "cryptography",
      "Crypto",
      "Cryptodome",
      "ecdsa",
      "nacl",
      "OpenSSL",
      "hashlib",
      "hmac",
      "secrets",
      "jwt",
      "jose",
      "authlib",
      "jwcrypto",
      "bcrypt",
      "argon2",
      "passlib"
    )
    val cryptoLibsRegex = PrefilteredRegex(cryptoLibs, cryptoLibLiterals)
    // Two groups, ANDed: a match must contain a crypto library name AND one of the operation
    // names. `++` here would flatten them into a single OR - still correct, since a wider
    // prefilter can only pass more, but it would let every `cryptography.*` node through to the
    // regex and give back most of what the prefilter is for.
    val cryptoGenerateRegex = PrefilteredRegex(
      s"$cryptoLibPrefix(?:\\.[A-Za-z0-9_]+)*\\.(?:generate|generate_key|generate_private_key|generate_parameters|encrypt|decrypt|derive|derive_private_key|sign|verify|public_bytes|private_bytes|exchange|new|update|digest|hexdigest|encrypt_and_digest|decrypt_and_verify|finalize|compare_digest|export_key|import_key|from_string|from_pem|to_pem|load_certificate|load_pem_private_key|load_der_private_key|load_ssh_private_key|load_pem_public_key|load_der_public_key|load_ssh_public_key|pbkdf2_hmac|scrypt|md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|blake2b|blake2s|shake_128|shake_256|token_bytes|token_hex|token_urlsafe|randbits|randbelow|encode|decode|hash|hashpw|checkpw|gensalt|wrap_key|unwrap_key|key_wrap|key_unwrap|encapsulate|decapsulate)(?:\\.__init__)?$$",
      cryptoLibLiterals,
      Seq(
        "generate",
        "encrypt",
        "decrypt",
        "derive",
        "sign",
        "verify",
        "public_bytes",
        "private_bytes",
        "exchange",
        "new",
        "update",
        "digest",
        "finalize",
        "compare_digest",
        "export_key",
        "import_key",
        "from_string",
        "from_pem",
        "to_pem",
        "load_certificate",
        "load_pem",
        "load_der",
        "load_ssh",
        "pbkdf2",
        "scrypt",
        "md5",
        "sha",
        "blake2",
        "shake_",
        "token_",
        "rand",
        "encode",
        "decode",
        "hash",
        "checkpw",
        "gensalt",
        "wrap_key",
        "key_wrap",
        "encapsulate",
        "decapsulate"
      )
    )
    val cryptoAlgorithmRegex = PrefilteredRegex(
      s"$cryptoLibs(primitives|serialization|fernet|Cipher|Hash|PublicKey|Signature).*",
      cryptoLibLiterals,
      Seq("primitives", "serialization", "fernet", "Cipher", "Hash", "PublicKey", "Signature")
    )
    val cryptoAlgoNameRegex = "^[A-Z][A-Za-z0-9_]*$".r
    // Classes of the crypto modules that name no algorithm: errors (`InvalidSignature`,
    // `InvalidToken`) and serialization options (`NoEncryption`, `PrivateFormat`)
    val cryptoNonAlgoClass =
        "^(?:Invalid\\w*|\\w*(?:Error|Exception|Warning)|No\\w+|BestAvailable\\w*|Encoding|PrivateFormat|PublicFormat|ParameterFormat)$".r
    val cryptoHashlibAlgoName =
        "^(md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|blake2b|blake2s|shake_128|shake_256)$".r
    // PyCryptodome names the algorithm by the module whose `new` builds the cipher, hash or
    // signature scheme: `AES.new(key, AES.MODE_GCM)`, `SHA256.new(data)`, `pkcs1_15.new(key)`.
    val cryptodomeAlgoNew =
        "^(?:Crypto|Cryptodome)\\.(?:Cipher|Hash|Signature|PublicKey)\\.[A-Za-z0-9_]+\\.new$".r
    val cryptodomeModeAttr = "^MODE_[A-Z0-9_]+$".r
    // Calls that state their own algorithm although the called name is no class: key generation
    // and key loading (`rsa.generate_private_key`, `X25519PublicKey.from_public_bytes`), key
    // derivation and password hashing (`hashlib.scrypt`, `bcrypt.hashpw`), and the PyNaCl
    // classes, whose names are outside the modules `cryptoAlgorithmRegex` lists. Matched on the
    // whole full name. Every repeated part ends at a literal `.`, `Key` or the end of the name,
    // so matching stays linear in practice.
    val cryptoAsymmetric = "cryptography\\.hazmat\\.primitives\\.asymmetric\\."
    val cryptoNamedCallRegex = PrefilteredRegex(
      Seq(
        cryptoAsymmetric + "(?:rsa|dsa|ec)\\.generate_private_key",
        cryptoAsymmetric + "(?:rsa|dsa|dh)\\.generate_parameters",
        cryptoAsymmetric + "ec\\.derive_private_key",
        cryptoAsymmetric + "(?:x25519|x448|ed25519|ed448|mlkem|mldsa|slhdsa)\\.[A-Za-z0-9]+Key\\." +
            "(?:generate|from_private_bytes|from_public_bytes|from_seed_bytes)",
        "cryptography\\.hazmat\\.primitives\\.ciphers\\.aead\\.[A-Za-z0-9]+\\.generate_key",
        "cryptography\\.fernet\\.Fernet\\.generate_key",
        "cryptography\\.hazmat\\.primitives\\.keywrap\\.aes_key_(?:wrap|unwrap)(?:_with_padding)?",
        "hashlib\\.(?:pbkdf2_hmac|scrypt)",
        "nacl\\.secret\\.(?:SecretBox|Aead)",
        "nacl\\.public\\.(?:Box|SealedBox|PrivateKey(?:\\.(?:generate|from_seed))?)",
        "nacl\\.signing\\.(?:VerifyKey|SigningKey(?:\\.generate)?)",
        "nacl\\.pwhash(?:\\.(?:argon2i|argon2id|scrypt))?\\.(?:kdf|str|verify)",
        "nacl\\.hash\\.(?:sha256|sha512|blake2b|siphash24|siphashx24)",
        "(?:Crypto|Cryptodome)\\.PublicKey\\.(?:RSA|DSA|ECC|ElGamal)\\." +
            "(?:generate|construct|import_key|importKey)",
        "(?:Crypto|Cryptodome)\\.Protocol\\.KDF\\.(?:PBKDF1|PBKDF2|scrypt|bcrypt|HKDF)",
        "OpenSSL\\.crypto\\.PKey\\.generate_key",
        "bcrypt\\.(?:hashpw|checkpw|kdf|gensalt)",
        "argon2\\.(?:low_level\\.)?(?:hash_secret|hash_secret_raw|verify_secret|hash_password|" +
            "hash_password_raw|verify_password)",
        "passlib\\.hash\\.[a-z0-9_]+\\.(?:hash|verify|encrypt|using|genhash|genconfig)",
        "ecdsa\\.(?:keys\\.)?(?:SigningKey|VerifyingKey)\\." +
            "(?:generate|from_string|from_pem|from_der|from_secret_exponent)"
      ).mkString("^(?:", "|", ")(?:\\.__init__)?$"),
      cryptoLibLiterals
    )
    // Key derivations and key wraps whose names are not in `cryptoGenerateRegex`
    val cryptoNamedOperationRegex = PrefilteredRegex(
      Seq(
        "cryptography\\.hazmat\\.primitives\\.keywrap\\.aes_key_(?:wrap|unwrap)(?:_with_padding)?",
        "(?:Crypto|Cryptodome)\\.Protocol\\.KDF\\.(?:PBKDF1|PBKDF2|bcrypt|HKDF)",
        "nacl\\.pwhash(?:\\.(?:argon2i|argon2id|scrypt))?\\.(?:kdf|str)",
        "bcrypt\\.kdf",
        "argon2\\.low_level\\.(?:hash_secret|hash_secret_raw)"
      ).mkString("^(?:", "|", ")(?:\\.__init__)?$"),
      cryptoLibLiterals
    )
    // Classes that wrap an algorithm given to them and name none themselves. A `Cipher` built
    // from an algorithm or mode written in its arguments states it, see `statesItsChoice`.
    val cryptoWrapperClass =
        "^cryptography\\.hazmat\\.primitives\\.(?:ciphers\\.(?:Cipher|CipherContext)|hashes\\.(?:Hash|HashContext|HashAlgorithm))(?:\\.__init__)?$".r
    val cryptoCipherClass =
        "^cryptography\\.hazmat\\.primitives\\.ciphers\\.Cipher(?:\\.__init__)?$".r
    val cryptoCipherPart =
        "^cryptography\\.hazmat\\.(?:primitives\\.ciphers|decrepit\\.ciphers)\\.(?:algorithms|modes)\\.[A-Za-z0-9]+(?:\\.__init__)?$".r
    // `Cipher(AES(key), CTR(iv))` and `CryptContext(schemes=[...])` are the one call that shows
    // everything that was chosen together
    def statesItsChoice(call: Call, methodFullName: String): Boolean =
        if cryptoCipherClass.matches(methodFullName) then
          call.argument.isCall.exists(a => cryptoCipherPart.matches(a.methodFullName))
        else if methodFullName == "passlib.context.CryptContext.__init__" then
          call.argument.argumentName("schemes").ast.isLiteral.nonEmpty
        else false

    // Code-execution sinks. Covering only `eval`/`exec` would miss most realistic Python
    // taint results. Matched on methodFullName first (cross-module
    // call resolution is good: `subprocess.getoutput` resolves to `subprocess.getoutput`), with
    // a `code` fallback for unresolved calls.
    //
    // The module must END at the alternation and START at a module boundary. The lookbehind
    // supplies the second half - it rejects both `myos.system` (a longer name merely ending in
    // a sink module) and `venv.subprocess.run`, where a leading dot means a DIFFERENT outer
    // module that happens to vendor one. `(\\.\\w+)*` supplies the first half, admitting modules
    // INSIDE the package: once `python-deps=full` puts real dependency bodies in the graph a
    // resolved call carries `subprocess.compat.run`, and a pattern that only knew
    // `subprocess.run` would go deaf exactly when the callee is real. `subprocessing.utils.run`
    // matches nothing either way - that near-miss is what keeps the widening from being a
    // wildcard, and EasyTagsPassTests pins both halves.
    val moduleSep = "(\\.\\w+)*\\."
    val codeExecutionSinks = Seq(
      "subprocess" -> Seq(
        "run",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
        "Popen"
      ),
      "os" -> Seq(
        "system",
        "popen",
        "execv",
        "execve",
        "execl",
        "execlp",
        "execvp",
        "spawnl",
        "spawnv",
        "posix_spawn"
      ),
      "commands" -> Seq("getoutput", "getstatusoutput"),
      "pty"      -> Seq("spawn"),
      "asyncio"  -> Seq("create_subprocess_shell", "create_subprocess_exec")
    )
    // Every match contains its module literal followed by a dot - `moduleSep` always ends in one,
    // whether or not it took the package-internal hop - so the prefilter can demand `subprocess.`
    // rather than the looser `subprocess`. The module alternatives form ONE or-group: a match
    // contains exactly one of them. Derived from the sink list itself, never from a neighbouring
    // one, so adding a module to a family cannot leave its prefilter behind - that would be a
    // prefilter narrower than its regex, which is a silent detection loss.
    def modulePrefilter(sinks: Seq[(String, Seq[String])]): Seq[String] = sinks.map(_._1 + ".")
    val codeExecutionModulePrefilter: Seq[Seq[String]] = Seq(modulePrefilter(codeExecutionSinks))
    val codeExecutionFullNameRegex = PrefilteredRegex(
      ".*(?<![\\w.])(" + codeExecutionSinks
          .map { case (mod, fns) => s"""$mod$moduleSep(${fns.mkString("|")})""" }
          .mkString("|") + ")$",
      codeExecutionModulePrefilter*
    )
    val codeExecutionCallPrefilter: Seq[Seq[String]] =
        Seq(modulePrefilter(codeExecutionSinks), Seq("("))
    val codeExecutionCodeRegex = PrefilteredRegex(
      ".*(" + codeExecutionSinks
          .map { case (mod, fns) => s"""\\b$mod\\.(${fns.mkString("|")})\\s*\\(""" }
          .mkString("|") + ")",
      codeExecutionCallPrefilter*
    )

    // The subset of code-execution sinks that runs the command through a shell.
    // `subprocess.run(["ls", x])` and `subprocess.run("ls " + x, shell=True)` are not
    // the same risk and must not rank the same. The argv-list APIs (os.exec*, spawn*,
    // posix_spawn) are excluded: they never invoke a shell.
    val shellCapableSinks = Seq(
      "subprocess" -> Seq(
        "run",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
        "Popen"
      ),
      "os"       -> Seq("system", "popen"),
      "commands" -> Seq("getoutput", "getstatusoutput"),
      "pty"      -> Seq("spawn"),
      "asyncio"  -> Seq("create_subprocess_shell")
    )
    val shellTrueCodeRegex =
        PrefilteredRegex(".*shell\\s*=\\s*True.*", Seq("shell"))
    val shellCapableFullNameRegex = PrefilteredRegex(
      ".*(?<![\\w.])(" + shellCapableSinks
          .map { case (mod, fns) => s"""$mod$moduleSep(${fns.mkString("|")})""" }
          .mkString("|") + ")$",
      modulePrefilter(shellCapableSinks)
    )
    val shellCapableCallPrefilter: Seq[Seq[String]] =
        Seq(modulePrefilter(shellCapableSinks), Seq("("))
    val shellCapableCodeRegex = PrefilteredRegex(
      ".*(" + shellCapableSinks
          .map { case (mod, fns) => s"""\\b$mod\\.(${fns.mkString("|")})\\s*\\(""" }
          .mkString("|") + ")",
      shellCapableCallPrefilter*
    )

    // Sink families for Python parity with the Java tagger.
    val ssrfFullNameRegex = PrefilteredRegex(
      ".*(?<![\\w.])(requests|httpx|urllib|aiohttp|httplib)(\\.\\w+)*\\.(get|post|put|patch|delete|head|options|request|urlopen|open)$",
      Seq("requests.", "httpx.", "urllib.", "aiohttp.", "httplib.")
    )
    val ssrfCodeRegex = PrefilteredRegex(
      ".*\\b(requests|httpx|urllib\\.request|aiohttp)\\.(get|post|put|patch|delete|head|options|request|urlopen)\\s*\\(",
      Seq("requests.", "httpx.", "urllib.", "aiohttp."),
      Seq("(")
    )
    val pathTraversalFullNameRegex = PrefilteredRegex(
      ".*(?<![\\w.])(posixpath|ntpath|pathlib|glob)(\\.\\w+)*\\.(join|Path|glob|iglob)$",
      Seq("posixpath.", "ntpath.", "pathlib.", "glob.")
    )
    val templateInjectionFullNameRegex = PrefilteredRegex(
      ".*(?<![\\w.])jinja2(\\.\\w+)*\\.(Template|Environment)$",
      Seq("jinja2.")
    )
    val ldapFullNameRegex = PrefilteredRegex(
      ".*(?<![\\w.])ldap(\\.\\w+)*\\.(initialize|open|search_s|search_st|search_ext_s|modify_s|modify_ext_s|add_s|delete_s|bind_s|simple_bind_s|unbind_ext_s)$",
      Seq("ldap.")
    )
    val ldapCodeRegex = PrefilteredRegex(
      ".*\\bldap\\.(initialize|search_s|search_st|search_ext_s|modify_s|modify_ext_s|add_s|delete_s|bind_s|simple_bind_s|unbind_ext_s)\\s*\\(",
      Seq("ldap."),
      Seq("(")
    )
    val xxeFullNameRegex = PrefilteredRegex(
      ".*(lxml|xml\\.etree|ElementTree).*\\.(fromstring|parse|XMLParser|XML|iterparse)$",
      Seq("lxml", "xml.etree", "ElementTree"),
      Seq(".fromstring", ".parse", ".XMLParser", ".XML", ".iterparse")
    )
    val xxeCodeRegex = PrefilteredRegex(
      ".*\\b(etree|ElementTree)\\.(fromstring|parse|XMLParser|XML|iterparse)\\s*\\(",
      Seq("etree.", "ElementTree."),
      Seq("(")
    )

    // Precompiled: this is tested against every call node's name, and String.matches would
    // recompile the pattern per node (the juice-shop lesson, ChennaiTagsPass:66).
    val dbReadHelperRegex = "get_object_or_\\w+|get_list_or_\\w+".r

    def hasDynamicArgument(call: Call): Boolean =
        call.argument.exists(a => a.label == "IDENTIFIER" || a.label == "CALL")

    // Receiver accesses (`conn.execute`, `render_template_string`) are lowered to
    // `<operator>.fieldAccess` CALL nodes with the same name as the invocation. They are
    // not sinks themselves; tagging them double-counts every sink site.
    def isOperatorCall(call: Call): Boolean =
        call.methodFullName.startsWith("<operator") || call.name.startsWith("<operator")

    val methodTags = scala.collection.mutable.LinkedHashMap.empty[
      String,
      scala.collection.mutable.LinkedHashSet[StoredNode]
    ]
    def addTag(tag: String, node: StoredNode): Unit =
        methodTags.getOrElseUpdate(tag, scala.collection.mutable.LinkedHashSet.empty) += node

    // 1. Methods & Parameters
    atom.method.foreach { method =>
      val fullName = method.fullName

      var matchedResp = false
      var i           = 0
      while i < pyResponseRegexes.length do
        if pyResponseRegexes(i).matches(fullName) then matchedResp = true
        i += 1
      if matchedResp then
        method.parameter.foreach(p => addTag("framework-output", p))

      if !method.isExternal && validationRegex.matches(method.name) then
        addTag("validation", method)

      if cliFilenameRegex.matches(method.filename) then
        method.parameter.foreach(p => addTag("cli-source", p))
    }

    // 2. Identifiers
    atom.identifier.foreach { identifier =>
      val name         = identifier.name
      val typeFullName = identifier.typeFullName
      if name == "flask_request" then
        addTag("framework-input", identifier)
      if aiohttpRegex.matches(typeFullName) then
        addTag("http-client", identifier)
      if sqlIdentifierRegex.matches(typeFullName) then
        addTag("sql", identifier)
      if cryptoLibsRegex.matches(typeFullName) then
        addTag("crypto", identifier)
    }

    // 3. Calls
    atom.call.foreach { call =>
      val name           = call.name
      val methodFullName = call.methodFullName
      val code           = call.code

      // A render/redirect whose dynamic argument is a constant is not an
      // attacker-influenced output (template name is a literal, redirect target is a
      // url-name literal or `reverse(...)`). Skip framework-output for these benign sinks.
      val benignOutput =
          if name == "render" || name == "render_to_string" || name == "get_template" ||
            name == "get_template_names" || name == "render_template"
          then
            // A template resolver (self.get_template()) is itself benign, and a render whose
            // template comes from a literal, a resolver call or a member access (self.template)
            // is not attacker-influenced. The template sits at positional arg 2 of render.
            name == "get_template" || name == "get_template_names" ||
            call.argument.isLiteral.exists(l =>
                Seq(".html", ".txt", ".xml", ".json", ".htm").exists(l.code.contains)
            ) ||
            call.argument.isCall.name(
              "get_template|get_template_names|get_template_name"
            ).nonEmpty ||
            call.argument.argumentIndex(2).exists(x => x.label == "CALL" || x.label == "LITERAL")
          else if name == "redirect" || name == "HttpResponseRedirect" ||
            name == "HttpResponsePermanentRedirect"
          then
            call.argument.isLiteral.nonEmpty || call.argument.isCall.name("reverse").nonEmpty
          else false

      var matchedResp = false
      var i           = 0
      while i < pyResponseRegexes.length do
        if pyResponseRegexes(i).matches(code) then matchedResp = true
        i += 1
      if matchedResp && !benignOutput then
        addTag("framework-output", call)

      if !benignOutput && pyResponseCallRegex.matches(code) then
        val filename = call.method.filename
        if pyResponseFileRegex.matches(filename) then
          addTag("framework-output", call)

      // ORM read accessor - return value is persisted data, a distinct trust level
      // from live request input. Tagged so profiles can use it as a declassification barrier.
      if dbReadHelperNames.contains(name) ||
        dbReadHelperRegex.matches(name) ||
        (ormAccessorNames.contains(name) &&
            (methodFullName.contains(".objects.") || methodFullName.contains(".query.")))
      then
        addTag("db-read", call)

      // DRF/serializer validation entrypoint.
      if name == "is_valid" then
        addTag("validation", call)

      // Django/DRF/stdlib security neutralisers (open-redirect guards, HTML escapers, ...).
      if sanitizerCallNames.contains(name) then
        addTag("sanitization", call)

      if name == "get_value" then
        addTag("framework-input", call)

      if aiohttpRegex.matches(methodFullName) then
        addTag("http-client", call)

      if socketRegex.matches(methodFullName) then
        addTag("network", call)

      if sslRegex.matches(methodFullName) then
        addTag("network", call)

      if netProtocolRegex.matches(methodFullName) then
        addTag("network", call)

      if name == "open" then
        addTag("file-io", call)

      if shutilRegex.matches(methodFullName) then
        addTag("file-io", call)

      if serializationRegex.matches(methodFullName) then
        addTag("serialization", call)

      // Unsafe deserialisation is a true code-exec-class sink, kept distinct from safe
      // (de)serialisation above.
      if deserializationRegex.matches(methodFullName) || deserializationRegex.matches(code) then
        addTag("unsafe-deserialization", call)

      if regexLibRegex.matches(methodFullName) then
        addTag("regex", call)

      if importlibRegex.matches(methodFullName) then
        addTag("reflection", call)

      // getattr/setattr/delattr is only reflection-as-a-sink when the attribute name is
      // dynamic. A string-literal attribute (e.g. getattr(user, "is_anonymous")) is an ordinary
      // field access and must not be flagged.
      if name == "getattr" || name == "delattr" || name == "setattr" then
        val attrArg = call.argument.argumentIndex(2).headOption
        // A literal attribute, or a member access on self/cls (self.target_name), is an
        // effectively constant field name - not attacker-controlled reflection.
        val constantAttr = attrArg.exists { a =>
            a.label == "LITERAL" ||
            (a.label == "CALL" && (a.code.startsWith("self.") || a.code.startsWith("cls.")))
        }
        if !constantAttr then
          addTag("reflection", call)

      if sqlRegex.matches(methodFullName) then
        addTag("sql", call)

      // The code-execution sink family. `eval`/`exec` are the builtins only: a method of the
      // same name on an object (`model.eval()`, a cursor's `exec`) has a receiver and runs no
      // source text.
      val builtinEvalOrExec = (name == "eval" || name == "exec") &&
          (methodFullName.startsWith("__builtin.") || call.argumentOption(0).isEmpty)
      if builtinEvalOrExec ||
        codeExecutionFullNameRegex.matches(methodFullName) ||
        codeExecutionCodeRegex.matches(code)
      then
        addTag("code-execution", call)
        // Shell-execution risk rank. shell=True, or a single string command
        // rather than an argv list, means the command line reaches a shell.
        val argvListArg = call.argument.argumentIndex(1).exists { a =>
            a.code.startsWith("[") || a.code.startsWith("(")
        }
        if shellTrueCodeRegex.matches(code) ||
          (shellCapableFullNameRegex.matches(methodFullName) ||
              shellCapableCodeRegex.matches(code)) && !argvListArg
        then
          addTag("shell-exec", call)

      // SQL sinks beyond the receiver-keyed sqlRegex above. `.execute` on any
      // receiver is a SQL entrypoint (Django `cursor.execute(...)` resolves through a
      // temporary and carries no receiver hint), and `.raw()`/`.extra()` are true SQLi
      // sinks. `text()` is constrained to SQLAlchemy to avoid colliding with other
      // `text` methods.
      if !isOperatorCall(call) &&
        (name == "execute" || name == "executemany" || name == "executescript" ||
            name == "raw" || name == "extra" ||
            (name == "text" && (methodFullName.contains("sqlalchemy") || code.contains(
              "sqlalchemy"
            ))))
      then
        addTag("sql", call)

      // SSRF - HTTP client calls whose URL is not a literal.
      if ssrfFullNameRegex.matches(methodFullName) || ssrfCodeRegex.matches(code) then
        if hasDynamicArgument(call) then
          addTag("ssrf", call)
        else
          addTag("http-client", call)

      // Path traversal - open/os.path.join/pathlib.Path/glob with a dynamic
      // (non-literal) path component.
      if !isOperatorCall(call) &&
        ((name == "open" && hasDynamicArgument(call)) ||
            (pathTraversalFullNameRegex.matches(methodFullName) && hasDynamicArgument(call)))
      then
        addTag("path-traversal", call)

      // Template injection.
      if !isOperatorCall(call) &&
        (name == "render_template_string" || templateInjectionFullNameRegex.matches(
          methodFullName
        ))
      then
        addTag("template-injection", call)

      // LDAP injection.
      if ldapFullNameRegex.matches(methodFullName) || ldapCodeRegex.matches(code) then
        addTag("ldap", call)

      // XXE - XML parsers of the lxml/ElementTree families. lxml resolves
      // entities by default, so the parse entrypoints themselves carry the risk.
      if xxeFullNameRegex.matches(methodFullName) || xxeCodeRegex.matches(code) then
        addTag("xxe", call)

      if concurrentRegex.matches(methodFullName) then
        addTag("concurrent", call)

      if cryptoLibsRegex.matches(methodFullName) then
        addTag("crypto", call)
        // Tag string-literal algorithm arguments passed to crypto calls (e.g. hashlib.new("sha256"),
        // jwt.encode(payload, key, algorithm="HS256")).
        call.argument.isLiteral.foreach { lit =>
            if EasyTagsPass.isCryptoAlgorithmLiteral(lit.code, anyCase = true) then
              addTag("crypto-algorithm", lit)
        }

      // nacl.encoding only converts bytes to text (`HexEncoder.encode`)
      if (cryptoGenerateRegex.matches(methodFullName) &&
            !methodFullName.startsWith("nacl.encoding.")) ||
        cryptoNamedOperationRegex.matches(methodFullName)
      then addTag("crypto-generate", call)

      if name.nonEmpty && cryptoAlgoNameRegex.matches(name) &&
        !cryptoNonAlgoClass.matches(name) && !methodFullName.contains(".exceptions.") &&
        !cryptoWrapperClass.matches(methodFullName) &&
        cryptoAlgorithmRegex.matches(methodFullName)
      then
        addTag("crypto-algorithm", call)
      else if methodFullName.startsWith("hashlib.") && cryptoHashlibAlgoName.matches(name) then
        addTag("crypto-algorithm", call)
      else if cryptoNamedCallRegex.matches(methodFullName) ||
        statesItsChoice(call, methodFullName)
      then
        addTag("crypto-algorithm", call)
      else if name == "new" && methodFullName.startsWith("Crypto") &&
        cryptodomeAlgoNew.matches(methodFullName)
      then
        addTag("crypto-algorithm", call)
        // the mode of operation (`AES.MODE_GCM`) is an argument read as a field of the module
        call.argument.isCall.nameExact(Operators.fieldAccess).filter(
          _.argument.argumentIndex(2).isFieldIdentifier.exists(fi =>
              cryptodomeModeAttr.matches(fi.canonicalName)
          )
        ).foreach(arg => addTag("crypto-algorithm", arg))
      else if name == Operators.fieldAccess then
        // `hmac.new(key, data, hashlib.sha256)` passes `hashlib.sha256` as a fieldAccess reference.
        val baseIsHashlib = call.argument.argumentIndex(1).isIdentifier.exists(id =>
            id.typeFullName == "hashlib" || id.name == "hashlib"
        )
        val fieldIsHashAlgo = call.argument.argumentIndex(2).isFieldIdentifier.exists(fi =>
            cryptoHashlibAlgoName.matches(fi.canonicalName)
        )
        if baseIsHashlib && fieldIsHashAlgo then
          addTag("crypto", call)
          addTag("crypto-algorithm", call)
      end if
    }

    // PEP 750 t-strings: tag the template and each of its interpolations `template-literal` so
    // profiles can treat them as interpolation boundaries rather than string sinks. NOT a
    // sanitiser: the taint sits in the interpolations, and a consumer that renders the template
    // (str(), a sql driver) receives it - the tag marks the deferral, not a declassification.
    atom.call.name("<operator>.templateString").newTagNode("template-literal").store()(using
    dstGraph)
    atom.call.name("<operator>.interpolation").newTagNode("template-literal").store()(using
    dstGraph)

    // 3b. Request-access EXPRESSIONS as framework-input.
    //
    // Tagging a request source only where it is assigned to a local (the assignment's LHS
    // identifier) would leave an inline use -- `sink(request.args["v"])` -- with no tagged
    // source at all and no flow. Tag the access expression itself so both forms work.
    //
    // Framework-agnostic on purpose: matched on the expression, not on the file name,
    // so Flask in app.py is covered as well as Django in views.py. The framework
    // recognizers (passes/taggers/python/) add proxy/parameter tagging on top of this.
    // ANCHORED at the head of the expression on purpose. Matching `request.args` as a
    // substring anywhere would also match every *enclosing* expression -- the code of
    // `sink(request.args["v"])` contains it too -- and the outermost-wins rule below
    // would then tag the sink call as the source. An optional dotted qualifier admits
    // `self.request.args` (Django CBVs) and `flask.request.args` while still excluding
    // anything with a `(` before the accessor.
    //
    // The `session` arm covers `session.(args|get|post|put|form)` accesses: Flask's
    // session is client-supplied signed-cookie data.
    // `query`/`query_params`/`match_info` are aiohttp/Starlette-style request-proxy
    // accessors, tagged the same way as the Flask/Django ones.
    val requestAccessRegex =
        ("""(?s)(\w+\.)*(request\.(form|args|values|json|data|files|headers|cookies|""" +
            """query_string|query_params|query|match_info|remote_addr|host|method|full_path|url|""" +
            """path|user_agent|GET|POST|COOKIES|META|body|get_json|get_data|getlist)""" +
            """|session\.(args|get|post|put|form))\b.*""").r

    val requestAccessCalls = atom.call
        // Cheap substring prefilter before the regex. This runs over every call node in the
        // graph - 1.3M of them on the django wheel - and the pattern can only match code
        // containing one of these literals, so the regex engine is skipped for the vast
        // majority. Same technique as the Vue `$route` prefilter in ChennaiTagsPass, which
        // was added after `Pattern.compile` dominated the juice-shop tagging phase.
        .filter(c => c.code.contains("request.") || c.code.contains("session."))
        // The RHS is the source; tagging the assignment as well would double-report it.
        .filterNot(c => c.name == Operators.assignment)
        .filter(c => requestAccessRegex.matches(c.code))
        .l
    val requestAccessIds = requestAccessCalls.map(_.id()).toSet

    // `request.args["v"]` yields nested matching calls (fieldAccess `request.args`
    // inside indexAccess `request.args["v"]`). Keep only the outermost, otherwise one
    // source is reported once per nesting level.
    requestAccessCalls
        .filterNot { c =>
            // `astParentOption`: "is my parent one of these calls" is a question with a
            // legitimate "there is no parent" answer, and a tagging pass must not die on a
            // parentless node - which the asserting `astParent` would now make it do.
            c.astParentOption match
              case Some(p: Call) => requestAccessIds.contains(p.id())
              case _             => false
        }
        .foreach(c => addTag("framework-input", c))

    // 4. CLI Source controlled calls & their callees
    val cliSourceCalls = atom.call
        .methodFullName(Operators.equals)
        .code("""__name__ == ["']__main__["']""")
        .controls
        .isCall
        .filterNot(_.name.startsWith("<operator"))
        .l

    cliSourceCalls.foreach { c =>
      addTag("cli-source", c)
      c.callee(using NoResolve).foreach(m => addTag("cli-source", m))
    }

    python.SandboxRenderTagger.tagCalls(atom, addTag)

    // Emit tags to dstGraph
    methodTags.foreach { case (tag, nodes) =>
        nodes.iterator.newTagNode(tag).store()(using dstGraph)
    }
  end tagPythonPatterns

  private def tagCPatterns(dstGraph: DiffGraphBuilder): Unit =
    // CLI source patterns
    atom.method.internal.name("main").parameter.newTagNode("cli-source").store()(using dstGraph)
    atom.method.internal.name("wmain").parameter.newTagNode("cli-source").store()(using dstGraph)

    // No `.*(ucm_|ucbuf_|event).*` method-name heuristic here: untrusted input for C is
    // tagged from the memory-API inventory (MemoryApiPass's untrusted-read), a list with
    // named sources rather than a name regex that fires on any function mentioning "event".

    val eventVerbs   = Seq("call", "handle", "emit", "invoke", "store")
    val eventPattern = raw".*(?:${eventVerbs.mkString("|")})[_A-Z].*"

    atom.method.internal.name(eventPattern).parameter.newTagNode("event").store()(using dstGraph)
    atom.method.internal.name(eventPattern).callIn(using NoResolve).argument.newTagNode("event")
        .store()(
          using dstGraph
        )

    // Likewise no `.*(validate|check|verify)[_A-Z].*` method-name heuristic for C: a sanitiser is something declared in a validation config or an
    // inventory entry, not any function whose name happens to start with "check_".

    atom.method.internal.name(".*(parse[_A-Z]).*").parameter.newTagNode("parse").store()(using
    dstGraph)

    // Library calls
    val libraryTags =
        Seq("json", "glibc", "regex", "decode", "wasm", "execution", "unicode", "utf8")
    libraryTags.foreach { tag =>
      atom.method.external.name(s".*$tag.*").callIn(using NoResolve).argument.newTagNode(tag).store()(
        using dstGraph
      )
      atom.method.external.name(s".*$tag.*").callIn(using NoResolve).argument.newTagNode(
        "library-call"
      )
          .store()(using dstGraph)
    }

    atom.method.external.name("(cuda|curl_|BIO_).*").parameter.newTagNode("library-call").store()(
      using dstGraph
    )

    // Driver patterns
    atom.method.external.name("DriverEntry").parameter.newTagNode("driver-source").store()(using
    dstGraph)
    atom.method.external.name("WdfDriverCreate").parameter.newTagNode("driver-source").store()(
      using dstGraph
    )
    atom.method.external.name("OnDeviceAdd").parameter.newTagNode("driver-source").store()(using
    dstGraph)

    // Cloud and system patterns
    atom.method.external.fullName("(Aws|Azure|google|cloud)(::|\\.).*").parameter.newTagNode(
      "cloud"
    ).store()(using dstGraph)
    atom.method.external.fullName("(CDevice|CDriver)(::|\\.).*").parameter.newTagNode(
      "device-driver"
    ).store()(using dstGraph)
    atom.method.external.fullName("(Windows|WEX|WDMAudio|winrt|wilEx)(::|\\.).*").parameter
        .newTagNode("windows").store()(using dstGraph)
    atom.method.external.fullName("(RpcServer)(::|\\.).*").parameter.newTagNode("rpc").store()(
      using dstGraph
    )
    atom.method.external.fullName(
      "(Pistache|Http|Rest|oatpp|HttpClient|HttpRequest|WebSocketClient|HttpResponse|drogon|chrono|httplib|web)(::|\\.).*"
    ).parameter.newTagNode("http").store()(using dstGraph)
    atom.method.external.name("(kore_|onion_|coro_).*").parameter.newTagNode("http").store()(
      using dstGraph
    )

    tagCCryptoPatterns(dstGraph)
  end tagCPatterns

  private def tagCCryptoPatterns(dstGraph: DiffGraphBuilder): Unit =
    val cCryptoGenerate =
        ("^(?:" +
            // OpenSSL / BoringSSL / LibreSSL EVP & high-level APIs
            "EVP_(?:Encrypt|Decrypt|Cipher)(?:Init|Init_ex|Init_ex2|Update|Final|Final_ex)|" +
            "EVP_Digest(?:Init|Init_ex|Update|Final|Final_ex|FinalXOF)?|" +
            "EVP_Digest(?:Sign|Verify)(?:Init|Update|Final)?|" +
            "EVP_(?:Sign|Verify)(?:Init|Init_ex|Update|Final)|" +
            "EVP_PKEY_(?:keygen|paramgen|generate|sign|verify|encrypt|decrypt|derive|encapsulate|decapsulate|Q_keygen)|" +
            "EVP_MAC_(?:init|update|final)|EVP_Q_mac|EVP_Q_digest|EVP_KDF_derive|" +
            "PKCS5_PBKDF2_HMAC(?:_SHA1)?|HMAC(?:_Init_ex|_Update|_Final)?|RAND_(?:bytes|priv_bytes)(?:_ex)?|" +
            "(?:AES|DES|RC4|BF|CAST|ChaCha20)_(?:encrypt|decrypt|cbc_encrypt|ecb_encrypt|cfb\\w*|ofb\\w*|ctr\\w*|set_encrypt_key|set_decrypt_key)|" +
            "(?:MD5|SHA1|SHA224|SHA256|SHA384|SHA512)(?:_Init|_Update|_Final)?|" +
            "RSA_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt|sign|verify|generate_key_ex)|" +
            "ECDSA_(?:sign|verify|do_sign|do_verify)|ECDH_compute_key|" +
            // libsodium
            "crypto_aead_[a-z0-9_]+_(?:encrypt|decrypt)(?:_detached)?|" +
            "crypto_secretbox(?:_easy|_open_easy|_detached|_open_detached)?|" +
            "crypto_box(?:_easy|_open_easy|_seal|_seal_open|_keypair|_seed_keypair|_beforenm)?|" +
            "crypto_sign(?:_open|_detached|_verify_detached|_keypair|_seed_keypair|_update|_final_create|_final_verify)?|" +
            "crypto_generichash(?:_init|_update|_final)?|" +
            "crypto_hash(?:_sha256|_sha512)?(?:_init|_update|_final)?|" +
            "crypto_auth(?:_hmacsha256|_hmacsha512|_hmacsha512256)?(?:_verify|_init|_update|_final)?|" +
            "crypto_pwhash(?:_str|_str_verify)?|crypto_kdf_derive_from_key|" +
            "crypto_kx_[a-z0-9_]+_session_keys|crypto_scalarmult(?:_base)?|crypto_stream_[a-z0-9_]+|randombytes_buf|" +
            // mbedTLS & PSA Crypto
            "mbedtls_aes_(?:crypt_ecb|crypt_cbc|crypt_ctr|crypt_cfb128|crypt_ofb|setkey_enc|setkey_dec)|" +
            "mbedtls_gcm_(?:crypt_and_tag|auth_decrypt|starts|update|finish|setkey)|" +
            "mbedtls_ccm_(?:encrypt_and_tag|auth_decrypt|setkey)|" +
            "mbedtls_chachapoly_(?:encrypt_and_tag|auth_decrypt|setkey)|" +
            "mbedtls_cipher_(?:crypt|update|finish|setup|setkey)|" +
            "mbedtls_(?:md|md5|sha1|sha256|sha512|sha3)(?:_ret|_starts|_update|_finish|_hmac)?|" +
            "mbedtls_pk_(?:sign|verify|encrypt|decrypt)|" +
            "mbedtls_rsa_(?:pkcs1_encrypt|pkcs1_decrypt|pkcs1_sign|pkcs1_verify|gen_key)|" +
            "mbedtls_ecdsa_(?:write_signature|read_signature|sign|verify|genkey)|" +
            "mbedtls_ecdh_(?:compute_shared|gen_public)|" +
            "mbedtls_hkdf(?:_extract|_expand)?|mbedtls_pkcs5_pbkdf2_hmac(?:_ext)?|mbedtls_ctr_drbg_random|" +
            "psa_(?:cipher|aead|hash|mac|sign|verify|key_derivation|asymmetric)_[a-z0-9_]+|" +
            "psa_generate_(?:key|random)|" +
            // libgcrypt
            "gcry_cipher_(?:open|encrypt|decrypt|setkey)|gcry_md_(?:open|hash_buffer|read|write)|" +
            "gcry_pk_(?:sign|verify|encrypt|decrypt|genkey)|gcry_kdf_derive|gcry_randomize" +
            ")$").r
    val cCryptoAlgoCall =
        ("^(?:" +
            "EVP_(?:aes|des|des_ede|des_ede3|bf|cast5|rc2|rc4|camellia|aria|sm4|chacha20|seed|idea)_[a-z0-9_]+|" +
            "EVP_(?:md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|shake128|shake256|blake2b512|blake2s256|ripemd160|sm3|whirlpool)|" +
            "(?:AES|DES|RC4|BF|CAST|ChaCha20)_[a-z0-9_]+|" +
            "(?:MD5|SHA1|SHA224|SHA256|SHA384|SHA512)(?:_Init|_Update|_Final)?|" +
            // the object's lifecycle and size queries name no operation
            "(?:RSA|ECDSA|ECDH)_(?!(?:new|free|up_ref|size|bits|security_bits)$)[a-z0-9_]+|" +
            "crypto_(?:aead_[a-z0-9_]+|secretbox[a-z0-9_]*|box[a-z0-9_]*|sign[a-z0-9_]*|generichash[a-z0-9_]*|hash_(?:sha256|sha512)[a-z0-9_]*|auth_hmacsha[0-9_]+|pwhash[a-z0-9_]*)|" +
            "mbedtls_(?:aes|gcm|ccm|chachapoly|md5|sha1|sha256|sha512|sha3|rsa|ecdsa|ecdh|hkdf|pkcs5_pbkdf2_hmac)[a-z0-9_]*" +
            ")$").r
    val cCryptoSetupCall =
        ("^(?:" +
            "EVP_CIPHER_(?:CTX_new|fetch)|EVP_MD_(?:CTX_new|fetch)|EVP_MAC_(?:CTX_new|fetch)|" +
            "EVP_KDF_(?:CTX_new|fetch)|EVP_PKEY_CTX_new(?:_id|_from_name)?|" +
            "EVP_get_(?:cipherbyname|digestbyname)|" +
            "mbedtls_(?:cipher|md)_info_from_(?:type|string)" +
            ")$").r
    val cCryptoAlgoConstant =
        "^(?:MBEDTLS_(?:CIPHER|MD|PK)_[A-Z0-9_]+|PSA_ALG_[A-Z0-9_]+|GCRY_(?:CIPHER|MD)_[A-Z0-9_]+|EVP_PKEY_[A-Z0-9_]+)$".r

    // Every name the three patterns accept starts with one of these, so other calls skip them.
    val cCryptoStarts = Seq(
      "EVP_",
      "PKCS5_",
      "HMAC",
      "RAND_",
      "AES_",
      "DES_",
      "RC4_",
      "BF_",
      "CAST_",
      "ChaCha20_",
      "MD5",
      "SHA",
      "RSA_",
      "ECDSA_",
      "ECDH_",
      "crypto_",
      "randombytes_",
      "mbedtls_",
      "psa_",
      "gcry_"
    )

    atom.call.filterNot(_.name.startsWith("<")).filter(c =>
        cCryptoStarts.exists(c.name.startsWith)
    ).foreach { call =>
      val name    = call.name
      val isGen   = cCryptoGenerate.matches(name)
      val isAlgo  = cCryptoAlgoCall.matches(name)
      val isSetup = cCryptoSetupCall.matches(name)
      if isGen || isAlgo || isSetup then
        tagNode(call, "crypto")(using dstGraph)
        if isGen then tagNode(call, "crypto-generate")(using dstGraph)
        if isAlgo then tagNode(call, "crypto-algorithm")(using dstGraph)
        tagNodes(
          call.argument.isLiteral
              .filter(lit => EasyTagsPass.isCryptoAlgorithmLiteral(lit.code, anyCase = true)),
          "crypto-algorithm"
        )(using dstGraph)
        tagNodes(
          call.argument.isIdentifier.filter(id => cCryptoAlgoConstant.matches(id.name)),
          "crypto-algorithm"
        )(using dstGraph)
    }
  end tagCCryptoPatterns

  /** PHP sink families, on the vocabulary of the Python and Java arms. A built-in function's call
    * carries its bare name as full name (`shell_exec`); a method call's full name ends in `->name`
    * or `::name`.
    */
  private def tagPhpSinkFamilies(dstGraph: DiffGraphBuilder): Unit =
    lazy val byText = phpCallsByText
    // what runs there is known, and is judged by its name
    lazy val namedInText = byText.valuesIterator.flatten.toSet
    def builtin(names: String*): Iterator[Call] =
        atom.call.methodFullNameExact(names*) ++ names.iterator.flatMap(byText.getOrElse(_, Nil))
    def method(names: String*): Iterator[Call] =
        atom.call.nameExact(names*).methodFullName(s".*(->|::)(${names.mkString("|")})")
    def madeOf(classes: String*): Iterator[Call] =
        atom.call.methodFullNameExact(classes.map(c => s"$c->__construct")*)
    def tag(nodes: Iterator[Expression], names: String*): Unit =
      val sinks = nodes.l
      names.foreach(name => sinks.iterator.newTagNode(name).store()(using dstGraph))

    tag(
      builtin("exec", "shell_exec", "system", "passthru", "popen", "proc_open", "pcntl_exec") ++
          atom.call.nameExact("<operator>.shellExec"),
      "code-execution",
      "shell-exec"
    )
    tag(builtin("eval", "assert", "create_function"), "code-execution")
    // including a file runs it
    tag(builtin("include", "include_once", "require", "require_once"), "code-execution", "file-io")
    tag(builtin("extract", "parse_str"), "reflection")
    tag(phpNamesRun(namedInText), "reflection")
    tag(
      builtin(
        "mysqli_query",
        "mysqli_execute_query",
        "mysqli_multi_query",
        "mysqli_real_query",
        "mysqli_prepare",
        "mysql_query",
        "mysql_unbuffered_query",
        "mysql_db_query",
        "pg_query",
        "pg_query_params",
        "pg_send_query",
        "pg_send_query_params",
        "pg_prepare",
        "pg_send_prepare",
        "sqlite_query",
        "sqlite_exec",
        "db2_exec",
        "db2_prepare",
        "oci_parse",
        "odbc_exec",
        "odbc_prepare",
        "sqlsrv_query",
        "sqlsrv_prepare"
      ) ++
          method(
            "query",
            "exec",
            "prepare",
            "multi_query",
            "real_query",
            "unprepared",
            "statement",
            "createCommand",
            "executeQuery",
            "executeStatement",
            "querySingle",
            "raw",
            "whereRaw",
            "orWhereRaw",
            "havingRaw",
            "orderByRaw",
            "selectRaw",
            "groupByRaw",
            "fromRaw"
          ),
      "sql"
    )
    tag(
      builtin(
        "fopen",
        "file_get_contents",
        "file_put_contents",
        "readfile",
        "file",
        "fpassthru",
        "unlink",
        "copy",
        "rename",
        "move_uploaded_file",
        "mkdir",
        "rmdir",
        "opendir",
        "scandir",
        "glob",
        "parse_ini_file",
        "highlight_file",
        "show_source",
        "tempnam",
        "touch",
        "chmod",
        "fwrite",
        "fputs",
        "fputcsv",
        "symlink",
        "link",
        "gzopen",
        "gzfile",
        "readgzfile"
      ) ++ madeOf(
        "SplFileObject",
        "SplFileInfo",
        "DirectoryIterator",
        "FilesystemIterator",
        "RecursiveDirectoryIterator"
      ),
      "file-io"
    )
    tag(builtin("unserialize", "igbinary_unserialize", "yaml_parse"), "unsafe-deserialization")
    tag(
      builtin("simplexml_load_string", "simplexml_load_file") ++
          method("loadXML", "loadHTML") ++ madeOf("SimpleXMLElement"),
      "xxe"
    )
    tag(
      builtin(
        "curl_exec",
        "curl_init",
        "fsockopen",
        "pfsockopen",
        "stream_socket_client",
        "get_headers"
      ) ++ madeOf("SoapClient"),
      "http-client"
    )
    tag(builtin("ldap_search", "ldap_list", "ldap_read"), "ldap")
    tag(builtin("mail"), "mail")
    // what the response carries: the page, its headers
    tag(
      atom.call.nameExact("echo", "print") ++
          // PSR-7, `$response->getBody()->write($html)`
          atom.call.nameExact("write").methodFullName(
            "(?i).*(\\$response|getBody\\(\\))->write"
          ) ++
          builtin(
            "printf",
            "vprintf",
            "print_r",
            "var_dump",
            "var_export",
            "exit",
            "header",
            "setcookie",
            "setrawcookie",
            "wp_redirect",
            "wp_die"
          ),
      "framework-output"
    )
  end tagPhpSinkFamilies

  /** The calls that run a function named in place, by that name: `array_map("system", $a)`,
    * `array_map(system(...), $a)`, and `$f($x)` where the function around it assigns only such
    * names to `$f`.
    */
  private def phpCallsByText: Map[String, List[Call]] =
    // every function it may be, and none when one of them is not known
    def named(e: Expression): List[String] =
        e match
          case c: Call if c.name == Operators.conditional =>
              val branches = c.argument.filter(_.argumentIndex > 1).map(named).l
              if branches.exists(_.isEmpty) then Nil else branches.flatten
          case c: Call if c.code == s"${c.name}(...)" => List(c.methodFullName.toLowerCase)
          case _ => PhpCallbacks.literal(e).map(_.stripPrefix("\\").toLowerCase).toList
    val calledBack = atom.call.filter(call => call.methodFullName == call.name).flatMap { call =>
        PhpCallbacks.of(call).flatMap(PhpCallbacks.functionArgument(call, _)).flatMap(named)
            .map(_ -> call)
    }
    val called = atom.call.name("\\$\\w+").filter(_.method != null).flatMap { call =>
        call.argumentOption(0).collect { case f: Identifier => f }.toList.flatMap { f =>
          val values = call.method.ast.isCall.nameExact(Operators.assignment).filter(
            _.argumentOption(1).exists {
                case i: Identifier => i.name == f.name
                case _             => false
            }
          ).map(_.argumentOption(2).toList.flatMap(named)).l
          if values.forall(_.nonEmpty) then values.flatten.distinct.map(_ -> call) else Nil
        }
    }
    (calledBack ++ called).toList.distinct.groupMap(_._1)(_._2)
  end phpCallsByText

  /** What names a function, method or class that PHP code runs: `$f` in `$f($x)`, `$o->$f()`, `new
    * $f`, `call_user_func($f, $x)` and `usort($a, $f)`. What the function is given is not among
    * them, and neither is a variable that is known to hold a function of the project, or whose
    * function is one of `named`.
    */
  private def phpNamesRun(named: Set[Call]): Iterator[Expression] =
    def runsKnownFunction(call: Call): Boolean =
        call._callOut.exists {
            case m: Method => !m.isExternal
            case _         => false
        }
    // the written name stays one of the targets where the value may also be something else
    def runsOnlyKnownFunctions(call: Call): Boolean =
        runsKnownFunction(call) && call._callOut.forall {
            case m: Method => !m.isExternal
            case _         => true
        }
    // `[$object, $method]` and `[$class, "run"]`: the two parts name what runs
    def partsNaming(array: Block): List[Expression] =
        PhpCallbacks.elementsOf(array).toList.flatten.map(_._3).filterNot {
            case i: Identifier => i.name == "this"
            case _             => false
        }
    val called =
        atom.call.name("\\$.*").filterNot(runsOnlyKnownFunctions).filterNot(named).flatMap { call =>
            call.argumentOption(0) match
              case Some(access: Call) if access.name == Operators.fieldAccess =>
                  access.argumentOption(2)
              case function => function
        }
    val made = atom.call.nameExact(Operators.alloc).flatMap(_.argumentOption(0))
    val calledBack = atom.call.filter(call =>
        call.methodFullName == call.name &&
            (!runsKnownFunction(call) || PhpCallbacks.mayCallUnknown(call))
    ).flatMap(call => PhpCallbacks.of(call).flatMap(PhpCallbacks.functionArgument(call, _)))
    (called ++ made ++ calledBack).flatMap {
        case array: Block => partsNaming(array)
        case one          => List(one)
    }.collect {
        case i: Identifier => i
        // request data in place, `usort($a, $_GET["f"])`: a flow needs a second node to end at
        case c: Call if c.tag.nameExact("framework-input").nonEmpty => c.inCall.head
        case c: Call                                                => c
    }.dedup
  end phpNamesRun

  private def tagPhpCryptoPatterns(dstGraph: DiffGraphBuilder): Unit =
    val phpCryptoGenerateBuiltins = Set(
      "openssl_encrypt",
      "openssl_decrypt",
      "openssl_sign",
      "openssl_verify",
      "openssl_digest",
      "openssl_seal",
      "openssl_open",
      "openssl_public_encrypt",
      "openssl_private_decrypt",
      "openssl_private_encrypt",
      "openssl_public_decrypt",
      "openssl_pkey_new",
      "openssl_pkey_derive",
      "openssl_pkey_export",
      "openssl_pkey_export_to_file",
      "openssl_pbkdf2",
      "openssl_random_pseudo_bytes",
      "openssl_csr_new",
      "openssl_csr_sign",
      "openssl_x509_sign",
      "hash",
      "hash_file",
      "hash_hmac",
      "hash_hmac_file",
      "hash_final",
      "hash_pbkdf2",
      "hash_hkdf",
      "md5",
      "md5_file",
      "sha1",
      "sha1_file",
      "crypt",
      "password_hash",
      "password_verify",
      "random_bytes",
      "random_int",
      "mcrypt_encrypt",
      "mcrypt_decrypt",
      "mcrypt_generic",
      "mdecrypt_generic"
    )
    val phpCryptoSetupBuiltins = Set(
      "hash_init",
      "hash_update",
      "openssl_pkey_get_private",
      "openssl_pkey_get_public",
      "openssl_cipher_iv_length"
    )
    val phpSelfAlgoBuiltins = Set("md5", "md5_file", "sha1", "sha1_file")
    val phpSodiumGenerate =
        ("^sodium_crypto_(?:" +
            "aead_[a-z0-9_]+_(?:encrypt|decrypt)|" +
            "box(?:_open|_seal|_seal_open|_keypair)?|" +
            "secretbox(?:_open)?|" +
            "sign(?:_open|_detached|_verify_detached|_keypair)?|" +
            "generichash(?:_final)?|" +
            "auth(?:_verify)?|" +
            "pwhash(?:_str|_str_verify)?|" +
            "kdf_derive_from_key|" +
            "kx_[a-z0-9_]+_session_keys|" +
            "scalarmult[a-z0-9_]*|" +
            "shorthash" +
            ")$").r
    val phpSodiumSelfAlgo =
        "^sodium_crypto_(?:aead_[a-z0-9_]+|box|secretbox|sign|generichash|pwhash).*".r
    val phpCryptoLibraryMethod =
        ("^(?:.*\\\\)?(?:" +
            "Defuse\\\\Crypto\\\\[A-Za-z0-9_\\\\]+(?:->|::)(?:encrypt|decrypt|createNewRandomKey)|" +
            "Firebase\\\\JWT\\\\JWT::(?:encode|decode)|" +
            "phpseclib3?\\\\Crypt\\\\[A-Za-z0-9_\\\\]+(?:->|::)(?:encrypt|decrypt|sign|verify|createKey)" +
            ")$").r
    val phpCryptoAlgoConst =
        "^(?:OPENSSL_ALGO_[A-Z0-9_]+|PASSWORD_(?:DEFAULT|BCRYPT|ARGON2I|ARGON2ID)|MCRYPT_[A-Z0-9_]+)$".r

    atom.call.filterNot(_.name.startsWith("<")).foreach { call =>
      val name     = call.name
      val fullName = Option(call.methodFullName).getOrElse("")
      val isGlobalBuiltin =
          fullName == name || fullName.endsWith(s"\\$name") ||
              call.dynamicTypeHintFullName.contains(name)
      val isGenBuiltin   = isGlobalBuiltin && phpCryptoGenerateBuiltins.contains(name)
      val isSetupBuiltin = isGlobalBuiltin && phpCryptoSetupBuiltins.contains(name)
      val isSodium       = isGlobalBuiltin && name.startsWith("sodium_crypto_")
      val isSodiumGen    = isSodium && phpSodiumGenerate.matches(name)
      // the library methods all live in a namespace named Crypto, Crypt or JWT
      val isLibGen = (fullName.contains("Crypt") || fullName.contains("JWT")) &&
          phpCryptoLibraryMethod.matches(fullName)
      if isGenBuiltin || isSetupBuiltin || isSodium || isLibGen then
        tagNode(call, "crypto")(using dstGraph)
        if isGenBuiltin || isSodiumGen || isLibGen then
          tagNode(call, "crypto-generate")(using dstGraph)
        if (isGenBuiltin && phpSelfAlgoBuiltins.contains(name)) ||
          (isSodium && phpSodiumSelfAlgo.matches(name))
        then
          tagNode(call, "crypto-algorithm")(using dstGraph)
        tagNodes(
          call.argument.isLiteral
              .filter(lit => EasyTagsPass.isCryptoAlgorithmLiteral(lit.code, anyCase = true)),
          "crypto-algorithm"
        )(using dstGraph)
        call.argument.foreach { arg =>
            if phpCryptoAlgoConst.matches(arg.code.trim) then
              tagNode(arg, "crypto-algorithm")(using dstGraph)
        }
    }
  end tagPhpCryptoPatterns

  private def tagPhpPatterns(dstGraph: DiffGraphBuilder): Unit =
    tagPhpSinkFamilies(dstGraph)
    tagPhpCryptoPatterns(dstGraph)
    // Request/Response patterns
    atom.parameter.name("request.*").newTagNode("framework-input").store()(using dstGraph)
    atom.parameter.name("response.*").newTagNode("framework-output").store()(using dstGraph)

    atom.ret
        .where(_.method.parameter.name("request.*"))
        .newTagNode("framework-output")
        .store()(using dstGraph)

    // WordPress patterns. A method of a class with such a name is not the function.
    atom.method.name("add_action", "add_filter")
        .filterNot(m => m.fullName.contains("->") || m.fullName.contains("::"))
        .parameter.newTagNode("framework-input").store()(using dstGraph)

    // Other PHP patterns
    atom.method.name("wp_cron").newTagNode("cron").store()(using dstGraph)
    atom.method.name("wp_mail").newTagNode("mail").store()(using dstGraph)
    atom.method.name("wp_signon").newTagNode("authentication").store()(using dstGraph)
    atom.method.name("wp_remote_.*").newTagNode("http").store()(using dstGraph)
  end tagPhpPatterns

  /** Java sink families, on the same vocabulary the Python arm of this pass uses - until these
    * existed, a Java graph had NO tagged sinks at all and every reachables flow needed a
    * hand-written `chennai.json` to pin source and sink types.
    *
    * Matched on `methodFullName` first (the JDK resolves in a normal run, and the client SDKs
    * resolve through their jars), with a name-plus-type fallback for the common unresolved
    * receiver: `Runtime.getRuntime().exec(cmd)` keeps the bare name `exec` but its call type is the
    * returned `java.lang.Process`.
    */
  private def tagJavaSinkFamilies(dstGraph: DiffGraphBuilder): Unit =
    // Command/code execution: Runtime.exec, ProcessBuilder.start, script engines, method
    // handles.
    val codeExecutionPatterns = Seq(
      "java.lang.Runtime.*exec.*",
      "java.lang.ProcessBuilder.*start.*",
      "javax.script.ScriptEngine.*eval.*",
      "java.lang.invoke.MethodHandle.*(invoke|invokeExact|invokeWithArguments).*",
      "jdk.jshell.*",
      "org.codehaus.groovy.*evaluate.*",
      "bsh.Interpreter.*"
    )
    codeExecutionPatterns.foreach { pattern =>
        atom.call.methodFullName(pattern).newTagNode("code-execution").store()(using dstGraph)
    }
    atom.call
        .name("exec")
        .typeFullName("java.lang.Process.*")
        .newTagNode("code-execution")
        .store()(using dstGraph)
    atom.call
        .name("start")
        .typeFullName("java.lang.Process.*")
        .newTagNode("code-execution")
        .store()(using dstGraph)

    // SSRF: outbound HTTP whose target is not a literal is attacker-steerable; a literal target
    // is still an inventory-worthy client call.
    // SSRF vs plain client usage is decided at TARGET CONSTRUCTION, not at the request call:
    // the receiver of `openStream`/`send`/`execute` is essentially always an identifier or
    // call, so an argument-label test at the request site can never distinguish a constant URL
    // from an attacker-steerable one. A `URL`/`URI` built from a NON-LITERAL argument is the
    // ssrf shape; a literal target is inventory only (`http-client`). The request calls
    // themselves are always `http-client`.
    val urlConstructionPatterns = Seq(
      "java.net.URL.<init>.*",
      "java.net.URI.create.*"
    )
    urlConstructionPatterns.foreach { pattern =>
      val constructions = atom.call.methodFullName(pattern).l
      constructions.iterator
          .filter(c =>
              // Argument 1 is the target string/URI (argument 0 is the receiver); a literal
              // there is a fixed endpoint, anything else may be steerable.
              c.argument.argumentIndex(1).exists(a => a.label != "LITERAL")
          )
          .newTagNode("ssrf")
          .store()(using dstGraph)
      constructions.iterator.newTagNode("http-client").store()(using dstGraph)
    }

    val httpClientPatterns = Seq(
      "java.net.URL.*(openStream|openConnection).*",
      "java.net.http.HttpClient.*send.*",
      "java.net.http.HttpRequest.*newBuilder.*",
      "org.apache.http.client.*(execute|wrap).*",
      "okhttp3.*newCall.*"
    )
    httpClientPatterns.foreach { pattern =>
        atom.call
            .methodFullName(pattern)
            .newTagNode("http-client")
            .store()(using dstGraph)
    }

    // File I/O: the NIO and classic stream entry points.
    val fileIoPatterns = Seq(
      "java.nio.file.Files.*",
      "java.io.FileInputStream.*",
      "java.io.FileOutputStream.*",
      "java.io.FileWriter.*",
      "java.io.FileReader.*",
      "java.io.PrintWriter.*",
      "java.io.RandomAccessFile.*"
    )
    fileIoPatterns.foreach { pattern =>
        atom.call.methodFullName(pattern).newTagNode("file-io").store()(using dstGraph)
    }

    // Deserialisation: an ObjectInputStream's contents are attacker-controlled bytes.
    val deserializationPatterns = Seq(
      "java.io.ObjectInputStream.*readObject.*",
      "java.io.ObjectInputStream.*readUnshared.*",
      "javax.xml.bind.Unmarshaller.*unmarshal.*"
    )
    deserializationPatterns.foreach { pattern =>
        atom.call.methodFullName(pattern).newTagNode("unsafe-deserialization").store()(using
        dstGraph)
    }

    // Reflection: Class.forName + ClassLoader.loadClass instantiate by name.
    val reflectionPatterns = Seq(
      "java.lang.Class.forName.*",
      "java.lang.ClassLoader.loadClass.*",
      "java.lang.reflect.Method.invoke.*",
      "java.lang.reflect.Constructor.newInstance.*"
    )
    reflectionPatterns.foreach { pattern =>
        atom.call.methodFullName(pattern).newTagNode("reflection").store()(using dstGraph)
    }
  end tagJavaSinkFamilies

  private def tagJdkStandardClasses(dstGraph: DiffGraphBuilder): Unit =
    // File I/O operations
    val fileIoPatterns = Seq(
      "java.io.*",
      "java.nio.*",
      "java.nio.file.*",
      "java.nio.channels.*"
    )
    fileIoPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("io").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("io").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("io").store()(using dstGraph)
    }
    // Network operations
    val networkPatterns = Seq(
      "java.net.*",
      "java.net.http.*",
      "javax.net.*"
    )
    networkPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("network").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("network").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("network").store()(using
      dstGraph)
    }
    // SQL operations
    val sqlPatterns = Seq(
      "java.sql.*",
      "javax.sql.*"
    )
    sqlPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("sql").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("sql").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("sql").store()(using dstGraph)
    }
    // XML operations
    val xmlPatterns = Seq(
      "javax.xml.*",
      "org.w3c.dom.*",
      "org.xml.sax.*"
    )
    xmlPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("xml").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("xml").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("xml").store()(using dstGraph)
    }
    // Concurrency operations
    val concurrentPatterns = Seq(
      "java.util.concurrent.*",
      "java.util.concurrent.atomic.*",
      "java.util.concurrent.locks.*"
    )
    concurrentPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("concurrent").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("concurrent").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("concurrent").store()(using
      dstGraph)
    }
    // Process operations
    val processPatterns = Seq(
      "java.lang.Process.*",
      "java.lang.ProcessBuilder.*"
    )
    processPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("process").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("process").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("process").store()(using
      dstGraph)
    }
    // Reflection operations
    val reflectionPatterns = Seq(
      "java.lang.reflect.*",
      "java.lang.Class.*"
    )
    reflectionPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("reflection").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("reflection").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("reflection").store()(using
      dstGraph)
    }
    // System operations
    val systemPatterns = Seq(
      "java.lang.System.*",
      "java.lang.Runtime.*"
    )
    systemPatterns.foreach { pattern =>
      atom.call.methodFullName(s"$pattern.*").newTagNode("system").store()(using dstGraph)
      atom.identifier.typeFullName(s"$pattern.*").newTagNode("system").store()(using dstGraph)
      atom.method.parameter.typeFullName(s"$pattern.*").newTagNode("system").store()(using dstGraph)
    }
  end tagJdkStandardClasses

  private def tagJavaPatterns(dstGraph: DiffGraphBuilder): Unit =
    tagJdkStandardClasses(dstGraph)
    tagJavaSinkFamilies(dstGraph)
    val cryptoPatterns = Seq(
      "java.security.*",
      "org.bouncycastle.*",
      "org.apache.xml.security.*",
      "javax.(security|crypto).*"
    )

    // Crypto tagging
    cryptoPatterns.foreach { pattern =>
      atom.identifier.typeFullName(pattern).newTagNode("crypto").store()(using dstGraph)
      atom.call.methodFullName(pattern).newTagNode("crypto").store()(using dstGraph)
    }

    // Crypto generate patterns (by class and method for java.security / javax.crypto), one
    // alternation so a call matching several (Cipher.doFinal) gets one tag in one scan
    val cryptoGeneratePattern = Seq(
      "java\\.security\\.MessageDigest.*\\.digest[:(].*",
      "java\\.security\\.Signature.*\\.(sign|verify)[:(].*",
      "java\\.security\\.KeyPairGenerator.*\\.(generateKeyPair|genKeyPair)[:(].*",
      "java\\.security\\.KeyFactory.*\\.(generatePrivate|generatePublic|translateKey)[:(].*",
      "java\\.security\\.AlgorithmParameterGenerator.*\\.generateParameters[:(].*",
      "java\\.security\\.SecureRandom.*\\.(nextBytes|generateSeed)[:(].*",
      "java\\.security\\.cert\\.CertificateFactory.*\\.generateCert.*[:(].*",
      "javax\\.crypto\\.Cipher.*\\.(doFinal|wrap|unwrap)[:(].*",
      "javax\\.crypto\\.KeyGenerator.*\\.generateKey[:(].*",
      "javax\\.crypto\\.KeyAgreement.*\\.generateSecret[:(].*",
      "javax\\.crypto\\.SecretKeyFactory.*\\.(generateSecret|translateKey)[:(].*",
      "javax\\.crypto\\.KEM(\\$[A-Za-z]+)?\\.(encapsulate|decapsulate|newEncapsulator|newDecapsulator)[:(].*",
      "javax\\.crypto\\.KDF.*\\.(deriveKey|deriveData)[:(].*",
      "javax\\.(security|crypto).*doFinal.*",
      // the operation is the method name, never a package (`digests`, `signers`) or class name
      "org\\.bouncycastle\\..*\\.(doFinal|generate\\w*|build|sign|verify\\w*|processBlock|processBytes|derive\\w*|encapsulate|decapsulate|calculateAgreement)[:(].*",
      "org\\.apache\\.xml\\.security.*(doFinal|create|decrypt|encrypt|load|martial).*"
    ).mkString("(?:", "|", ")")

    atom.call.methodFullName(cryptoGeneratePattern).newTagNode("crypto-generate").store()(using
    dstGraph)

    // Crypto algorithms (including asymmetric, EdDSA and post-quantum algorithm names)
    atom.literal
        .filter(lit => EasyTagsPass.isCryptoAlgorithmLiteral(lit.code))
        .newTagNode("crypto-algorithm")
        .store()(using dstGraph)
  end tagJavaPatterns

  private def containsRegex(str: String): Boolean =
      str.exists(RE_CHARS.contains)
end EasyTagsPass

object EasyTagsPass:

  /** Algorithm, transformation, curve, digest, KDF and protocol names, as an alternation. A name
    * may carry a JCA transformation suffix (`/GCM/NoPadding`, `HmacSHA512/256`).
    */
  private val CryptoAlgorithmNames =
      ("(?:" +
          // Symmetric ciphers and modes
          "AES(?:[-_]?(?:128|192|256)(?:-[A-Za-z0-9]+)*|-(?:GCM|CBC|CTR|KW)|Wrap(?:_\\d+)?)?|" +
          "DES(?:ede3?|EDE3?|3)?(?:-[A-Za-z0-9]+)*|BF(?:-[A-Za-z0-9]+)*|" +
          "ChaCha20(?:-?Poly1305)?|" +
          "(?:Blowfish|Twofish|Serpent|Camellia|ARIA|CAST[56]|RC[2456]|IDEA|Rijndael|Skipjack|GOST-?28147|SM4)(?:-[A-Za-z0-9]+)*|" +
          "ARCFOUR|XSalsa20(?:-?Poly1305)?|OpenPGPCFB|" +
          // Digests and XOFs
          "MD[245]|" +
          "SHA-?(?:1|224|256|384|512(?:/224|/256)?)|" +
          "SHA2-?(?:224|256|384|512)|" +
          "SHA3-?(?:224|256|384|512)|" +
          "SHAKE-?(?:128|256)|" +
          "BLAKE2[bs](?:-?\\d+)?|BLAKE3|" +
          "RIPEMD-?(?:128|160|256|320)|Whirlpool|SM3|" +
          // MACs and KDFs
          "Hmac(?:MD5|SHA-?(?:1|224|256|384|512)|SHA3-?(?:224|256|384|512))|HMAC|" +
          "PBKDF2(?:WithHmacSHA\\d+)?|HKDF(?:-?SHA-?\\d+)?|Argon2(?:i|d|id)?|BCrypt|SCrypt|" +
          "PBEWith[A-Za-z0-9_\\-]+|" +
          // Asymmetric, signatures, curves and key exchange
          "RSA(?:-[A-Za-z0-9]+)*|RSASSA-?PSS|RSAPSS|RSASSA-PKCS1-v1_5|" +
          "DSA(?:-[A-Za-z0-9]+)*|ECDSA(?:-[A-Za-z0-9]+)*|" +
          "ECDH(?:E)?|ECIES|ECMQV|EC|" +
          "EdDSA|Ed25519(?:ph|ctx)?|Ed448(?:ph)?|X25519|X448|XDH|" +
          "DH|DiffieHellman|ElGamal|SM2|GOST-?3410|ECGOST-?3410|" +
          "(?:NONE|MD2|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3-(?:224|256|384|512))with(?:RSA|ECDSA|DSA|EdDSA)(?:inP1363Format|andMGF1)?|" +
          "(?:secp(?:192|224|256|384|521)[rk]1|prime256v1|P-(?:256|384|521))|" +
          // Post-quantum (NIST FIPS 203/204/205 & BouncyCastle)
          "ML-?KEM(?:-(?:512|768|1024))?|" +
          "ML-?DSA(?:-(?:44|65|87))?|" +
          "SLH-?DSA(?:-(?:SHA2|SHAKE)-(?:128|192|256)[fs])?|" +
          "Kyber(?:-?\\d+)?|Dilithium(?:-?\\d+)?|SPHINCS\\+?(?:-[A-Za-z0-9\\-]+)?|Falcon(?:-?\\d+)?|FrodoKEM(?:-?\\d+)?|LMS|HSS|XMSS(?:MT)?|" +
          // JWS / JWE / WebCrypto algorithm names
          "(?:HS|RS|ES|PS)(?:256|384|512)|ES256K|RSA-OAEP(?:-256)?|" +
          "A(?:128|192|256)(?:GCM|CBC-HS(?:256|384|512)|KW|GCMKW)|" +
          // Padding, keystore, PRNG, SASL and TLS/SSL protocol suites
          "OAEP(?:With[A-Za-z0-9\\-]+)?|" +
          "(?:PKCS1|PKCS5|PKCS7|SSL3|ISO10126(?:-2)?|ISO7816-4|TBC|X9\\.23|ZeroByte)Padding|" +
          "PKCS(?:7|11|12)|X\\.509|PkiPath|PKIX|" +
          "(?:NativePRNG(?:Blocking|NonBlocking)?|SHA1PRNG|Windows-PRNG|DRBG)|" +
          "(?:CRAM-MD5|DIGEST-MD5|GSSAPI|NTLM)|" +
          "(?:SSL|TLS|SSLv[23]|TLSv1(?:\\.[123])?|DTLS(?:v1\\.\\d)?|(?:SSL|TLS)_[A-Z0-9_]+)" +
          ")(?:/[A-Za-z0-9\\-]+){0,2}")

  /** Every string literal of a Java program is checked, so there the names must be spelled as the
    * JCA spells them: case-insensitively, `"idea"`, `"des"` or `"aria-label"` would be algorithms.
    */
  private val CryptoAlgorithmValuePattern = s"^$CryptoAlgorithmNames$$".r

  /** A literal passed straight to a crypto call is checked in any case, since the library spells
    * names its own way (`"aes-256-gcm"`, `"sha256"`).
    */
  private val CryptoAlgorithmArgumentPattern = s"(?i)^$CryptoAlgorithmNames$$".r

  /** True when `literalCode` is a quoted string literal whose content names a cryptographic
    * algorithm, cipher transformation, curve, digest, KDF, or protocol suite.
    */
  private[taggers] def isCryptoAlgorithmLiteral(
    literalCode: String,
    anyCase: Boolean = false
  ): Boolean =
    val trimmed = literalCode.trim
    val unquoted =
        if trimmed.length >= 2 && ((trimmed.head == '"' && trimmed.last == '"') ||
              (trimmed.head == '\'' && trimmed.last == '\''))
        then Some(trimmed.substring(1, trimmed.length - 1))
        else if trimmed
              .length >= 3 && (trimmed.head == 'b' || trimmed.head == 'r' || trimmed.head == 'u') &&
          ((trimmed(1) == '"' && trimmed.last == '"') || (trimmed(1) == '\'' && trimmed.last == '\''))
        then Some(trimmed.substring(2, trimmed.length - 1))
        else None
    val pattern = if anyCase then CryptoAlgorithmArgumentPattern else CryptoAlgorithmValuePattern
    unquoted.exists(s => s.nonEmpty && pattern.matches(s))

  /** The npm packages that send HTTP requests: a call into one is an `http-client` sink. */
  private[taggers] val HttpClientPackages: Seq[String] = Seq(
    "got",
    "axios",
    "undici",
    "ky",
    "node-fetch",
    "cross-fetch",
    "superagent",
    "needle",
    "isomorphic-fetch",
    "unfetch",
    "wretch",
    "request",
    "cacheable-lookup",
    "cacheable-request",
    "http2-wrapper",
    "responselike"
  )
end EasyTagsPass
