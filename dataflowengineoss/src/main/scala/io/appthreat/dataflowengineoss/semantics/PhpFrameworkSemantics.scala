package io.appthreat.dataflowengineoss.semantics

/** Framework taint identifiers for PHP (Laravel, Symfony, WordPress).
  *
  * This object is the single documented home for the PHP framework taint model. It records, per
  * framework, the SOURCE / SINK / SANITIZER / ENTRYPOINT identifiers as they appear in a php2atom
  * CPG.
  *
  * Every part of the model is consumed:
  *
  *   1. SANITIZERS drive taint clearing.
  *      [[io.appthreat.dataflowengineoss.DefaultSemantics.phpFlows]] is derived from
  *      [[allSanitizerNames]]: each sanitizer becomes a `FlowSemantic` with an empty mapping list,
  *      so taint does not pass from its argument to its return. Those flows are applied by the OSS
  *      dataflow layer (`OssDataFlow`) *only to PHP graphs* - see
  *      `DefaultSemantics.flowsForLanguage` - so a bare name like `e` cannot silently clear taint
  *      in a C/Java/JS graph.
  *
  * 2. SOURCES and SINKS drive CPG tagging. `io.appthreat.php2atom.passes.PhpFrameworkTagsPass`
  * consumes [[Sources]] / [[Sinks]] and tags matching nodes `framework-input` / `framework-output`
  * (plus `sql` for database sinks), which is the vocabulary atom's reachable slicing already
  * queries.
  *
  * 3. ENTRYPOINTS are tagged `framework-route` by `x2cpg`'s `ChennaiTagsPass.tagPhpRoutes`
  * (attribute routes and WordPress `add_action`/`add_filter` registrars).
  *
  * The `*FullName` / `*Name` shapes below reflect how php2atom actually names the constructs:
  *   - Static calls `Class::method(...)` -> methodFullName `Class::method` (call name `method`).
  *   - Instance calls `$obj->method(...)` -> methodFullName `<unresolvedNamespace>\$obj->method`
  *     (call name `method`); matching by call name plus a receiver check is the robust choice.
  *   - Free/builtin calls `foo(...)` -> methodFullName `foo` (call name `foo`).
  *   - Superglobal access `$_GET['k']` -> `<operator>.indexAccess` over identifier named `_GET`.
  */
object PhpFrameworkSemantics:

  /** Laravel (Illuminate). */
  object Laravel:
    /** Request sources. `Request::input` is a static call; `request()->input` is an instance call
      * whose call name is `input`.
      */
    val sourceFullNames: Set[String] =
        for
          facade <- Set("Request", "Input")
          read   <- Set("input", "get", "all", "only", "except", "query", "post", "cookie", "json")
        yield s"$facade::$read"

    /** Bare call names. These are ambiguous on their own (`->all()`, `->query()` and `->post()` are
      * everyday collection/ORM/HTTP-client methods), so the tagging pass only accepts them when the
      * receiver looks like a request object - see [[Sources.requestReceiverRegex]].
      */
    val sourceCallNames: Set[String] = Set(
      "input",
      "all",
      "query",
      "post",
      "only",
      "except",
      "validate",
      "validated",
      "json",
      "cookie",
      "header",
      "file",
      "route",
      "segment",
      "segments",
      "string",
      "str",
      "collect"
    )

    /** The registrars of a route, `Route::get('/x/{id}', $handler)`. */
    val routeRegistrar: String =
        "(?i)(.*\\\\)?(Route|Router)::(get|post|put|patch|delete|options|any|match)"

    /** Raw query sink. */
    val sinkFullNames: Set[String] = Set(
      "DB::delete",
      "DB::insert",
      "DB::raw",
      "DB::select",
      "DB::selectOne",
      "DB::statement",
      "DB::unprepared",
      "DB::update"
    )

    /** Bare call names, receiver-gated against [[Sinks.databaseReceiverRegex]] (`raw` and
      * `statement` are far too common to accept unconditionally).
      */
    val sinkCallNames: Set[String] = Set("raw", "statement")

    /** HTML escaper. Enforced via DefaultSemantics.phpFlows. */
    val sanitizerNames: Set[String] = Set("e")
  end Laravel

  /** Symfony (HttpFoundation / Doctrine). */
  object Symfony:
    /** Request sources from HttpFoundation. `Request::get` is a static call. */
    val sourceFullNames: Set[String] = Set("Request::get")

    /** Bare call names, receiver-gated (a bare `get`/`query` matches almost anything). */
    val sourceCallNames: Set[String] = Set("get", "query", "request")

    /** Raw Doctrine DQL sink - `$em->createQuery(...)` (instance call, name `createQuery`). These
      * names are distinctive enough to accept without a receiver check.
      */
    val sinkCallNames: Set[String] = Set("createQuery", "createNativeQuery")

    /** Route mapping is expressed via the `#[Route]` attribute (entrypoint marker). */
    val routeAttribute: String = "Route"

    /** Symfony escaping is handled by the templating/binding layer; no free-function sanitizer is
      * modeled here.
      */
    val sanitizerNames: Set[String] = Set.empty

  /** The request object of PSR-7, which Slim, Laminas and CakePHP use, and the accessors that
    * CakePHP, Symfony and Yii add to it. Accepted on a request-shaped receiver only.
    */
  object Psr7:
    val sourceCallNames: Set[String] = Set(
      "getQueryParams",
      "getParsedBody",
      "getCookieParams",
      "getUploadedFiles",
      "getAttribute",
      "getHeader",
      "getHeaderLine",
      "getBody",
      "getContent",
      "getQuery",
      "getData",
      "getParam",
      "getParams",
      "getCookie",
      "getQueryParam",
      "getBodyParam",
      "getBodyParams",
      "getQueryString",
      "getPathInfo",
      "getRequestUri"
    )

    /** The registrars of a route, `$app->get('/x/{id}', $handler)`. */
    val routeRegistrar: String =
        "(?i).*\\$(app|router|routes|r|group)->(get|post|put|patch|delete|options|any|map)"
  end Psr7

  /** CodeIgniter. */
  object CodeIgniter:
    /** Version 4, on the request: `$this->request->getGet('q')`. */
    val sourceCallNames: Set[String] = Set(
      "getGet",
      "getPost",
      "getVar",
      "getGetPost",
      "getPostGet",
      "getJSON",
      "getJsonVar",
      "getRawInput",
      "getRawInputVar"
    )

    /** Version 3, on the input class: `$this->input->get('q')`. */
    val inputCallNames: Set[String] = Set(
      "get",
      "post",
      "get_post",
      "post_get",
      "cookie",
      "input_stream",
      "user_agent",
      "request_headers",
      "get_request_header"
    )

    /** The receiver of version 3's accessors. */
    val inputReceiverRegex: String = "^\\$(this->|CI->|ci->)?input$"
  end CodeIgniter

  /** WordPress. */
  object WordPress:
    /** The superglobals whose reads are sources. `_SESSION` holds what earlier requests stored.
      * `$_ENV` is the process environment, not request data, and is left out. `_SERVER` is included
      * because `HTTP_REFERER`, `REQUEST_URI`, `QUERY_STRING` and friends are attacker controlled
      * and are real XSS / SQLi vectors.
      */
    val sourceSuperglobals: Set[String] =
        Set("_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SESSION", "_SERVER")

    /** Keys of a `$_FILES` entry that PHP sets itself; `name`, `type` and `full_path` come from the
      * client.
      */
    val serverFileKeys: Set[String] = Set("tmp_name", "error", "size")

    /** Calls that tell something about an array without handing on any of its values. */
    val arrayTestNames: Set[String] = Set(
      "count",
      "sizeof",
      "is_array",
      "is_countable",
      "is_iterable",
      "array_key_exists",
      "key_exists",
      "in_array"
    )

    /** `$_SERVER` keys that are attacker controlled. `$_SERVER` as a whole is not tainted (e.g.
      * `DOCUMENT_ROOT` is not), so a literal-keyed `$_SERVER[...]` read is only a source when the
      * key is one of these. A dynamically keyed read is treated as a source conservatively.
      */
    val taintedServerKeys: Set[String] =
        Set(
          "REQUEST_URI",
          "QUERY_STRING",
          "PATH_INFO",
          "ORIG_PATH_INFO",
          "PHP_SELF",
          "REQUEST_METHOD",
          "CONTENT_TYPE",
          "argv"
        )

    /** `$_SERVER` keys carrying request headers are all attacker controlled (`HTTP_REFERER`,
      * `HTTP_USER_AGENT`, `HTTP_X_FORWARDED_FOR`, ...).
      */
    val taintedServerKeyPrefixes: Set[String] = Set("HTTP_")

    /** Output sinks. `echo`/`print` are PHP language constructs with no receiver, so they are
      * accepted unconditionally.
      */
    val outputSinkNames: Set[String] = Set("echo", "print")

    /** Database sinks - `$wpdb->query(...)`, `$wpdb->get_results(...)` (instance calls). These are
      * receiver-gated: a bare `query()` is also a Symfony/Laravel request accessor.
      */
    val databaseSinkNames: Set[String] =
        Set("query", "get_results", "get_row", "get_col", "get_var")

    /** Sinks: output plus `$wpdb` database access. */
    val sinkCallNames: Set[String] = outputSinkNames ++ databaseSinkNames

    /** Output escapers and input sanitizers. Enforced via DefaultSemantics.phpFlows. */
    val sanitizerNames: Set[String] =
        Set(
          "esc_html",
          "esc_attr",
          "esc_url",
          "sanitize_text_field",
          "sanitize_email",
          "wp_kses",
          "wp_kses_post"
        )

    /** Functions that write what they are given to the response. */
    val responseFunctionNames: Set[String] = Set("wp_redirect", "wp_die")

    /** Entrypoints: `add_action('hook', callable)` / `add_filter('hook', callable)`. The callable
      * (2nd argument) is the tagged entrypoint.
      */
    val entrypointRegistrars: Set[String] = Set("add_action", "add_filter")
  end WordPress

  /** What PHP itself offers, whatever the framework. */
  object Php:
    /** Escapers of the language. */
    val sanitizerNames: Set[String] = Set("htmlspecialchars", "htmlentities")

    /** Functions whose result is made of some of their arguments, by position. The others are a
      * size, an offset, a separator or what to compare with, and say only which part of them.
      */
    val partsOfArguments: Map[String, List[Int]] =
        """
        array_chunk array_column array_diff array_diff_assoc array_diff_key
        array_intersect array_intersect_assoc array_intersect_key array_keys array_rand
        array_slice basename date dirname gmdate html_entity_decode
        htmlspecialchars_decode json_decode json_encode ltrim mb_convert_case
        mb_convert_encoding mb_str_split mb_strstr mb_substr nl2br parse_url rtrim
        str_getcsv str_repeat str_split strip_tags stristr strpbrk strrchr strstr substr
        trim
        """.split("\\s+").filter(_.nonEmpty).map(_ -> List(1)).toMap ++ Map(
          "array_fill"     -> List(3),
          "array_pad"      -> List(1, 3),
          "array_search"   -> List(2),
          "chunk_split"    -> List(1, 3),
          "explode"        -> List(2),
          "iconv"          -> List(3),
          "mb_strimwidth"  -> List(1, 4),
          "number_format"  -> List(3, 4),
          "preg_grep"      -> List(2),
          "preg_split"     -> List(2),
          "str_pad"        -> List(1, 3),
          "substr_replace" -> List(1, 2),
          "wordwrap"       -> List(1, 3)
        )

    /** The constructors of objects that hold a date and nothing of the text it was read from. */
    val dateConstructors: Set[String] =
        Set("DateTime", "DateTimeImmutable", "DateInterval", "DateTimeZone").map(
          _ + "->__construct"
        )

    /** Functions that are given strings, numbers and arrays, all by value: the result may hold any
      * of the arguments, and no argument is changed. Those that work on a handle or an object
      * (`curl_setopt`, `mysqli_stmt_bind_param`) or call a function back are not among them.
      */
    val functionsByValue: Set[String] = """
      addcslashes addslashes array_change_key_case array_column array_combine
      array_count_values array_diff array_diff_assoc array_diff_key array_fill
      array_fill_keys array_flip array_intersect array_intersect_assoc
      array_intersect_key array_key_exists array_key_first array_key_last array_keys
      array_merge array_merge_recursive array_product array_rand array_replace
      array_replace_recursive array_reverse array_search array_sum array_unique
      array_values base64_decode base64_encode base_convert basename bin2hex checkdate
      chr chunk_split convert_uuencode crypt ctype_alnum ctype_alpha ctype_digit
      date_default_timezone_set define dirname error_log explode fdiv
      file_put_contents filter_var fmod hash hash_equals hash_hmac header
      hex2bin html_entity_decode htmlspecialchars_decode http_build_query iconv
      implode in_array intdiv join json_decode json_encode key_exists lcfirst
      levenshtein ltrim max mb_convert_case mb_convert_encoding mb_detect_encoding
      mb_str_pad mb_str_split mb_stripos mb_strpos mb_strrpos mb_strstr mb_strtolower
      mb_strtoupper mb_substr_count md5 min mktime money_format nl2br
      parse_url password_hash password_verify pathinfo pow preg_grep preg_quote
      preg_split printf quotemeta range rawurldecode rawurlencode round rtrim
      serialize setcookie setrawcookie sprintf str_contains str_ends_with str_getcsv
      str_split str_starts_with str_word_count strcasecmp strcmp strcspn strftime
      strip_tags stripcslashes stripos stripslashes stristr strnatcasecmp strnatcmp
      strncasecmp strncmp strpbrk strpos strrchr strrev strripos strrpos strspn strstr
      strtok strtolower strtotime strtoupper strtr substr_compare substr_count
      substr_replace trigger_error trim ucfirst ucwords unserialize urldecode
      urlencode utf8_decode utf8_encode version_compare vprintf vsprintf
      """.split("\\s+").filter(_.nonEmpty).toSet

    /** Functions like those, except that they write one argument with what others hold. */
    val functionsWritingArgument: Map[String, List[(Int, Int)]] = Map(
      "preg_match"     -> List((1, 3), (2, 3)),
      "preg_match_all" -> List((1, 3), (2, 3)),
      "preg_replace"   -> Nil,
      "str_ireplace"   -> Nil,
      "str_replace"    -> Nil
    )

    /** Functions that read a request variable, of the kind their first argument names. */
    val inputFilterNames: Set[String] = Set("filter_input", "filter_input_array")

    /** The kinds of request variables that `filter_input` reads and that come from the client;
      * `INPUT_SERVER` does for some keys only, and `INPUT_ENV` never does.
      */
    val clientInputTypes: Set[String] = Set("INPUT_GET", "INPUT_POST", "INPUT_COOKIE")

    /** The filters that leave a number or a truth value. */
    val numberFilters: Set[String] = Set(
      "FILTER_VALIDATE_INT",
      "FILTER_VALIDATE_FLOAT",
      "FILTER_VALIDATE_BOOL",
      "FILTER_VALIDATE_BOOLEAN",
      "FILTER_SANITIZE_NUMBER_INT",
      "FILTER_SANITIZE_NUMBER_FLOAT"
    )

    /** Functions that open or read the stream their first argument names. */
    val streamReaderNames: Set[String] = Set("file_get_contents", "fopen", "file", "readfile")

    /** The stream with the body of the request. */
    val requestBodyStream = "php://input"

    /** Functions that return the headers of the request. */
    val requestHeaderNames: Set[String] = Set("getallheaders", "apache_request_headers")
  end Php

  /** Every sanitizer name across the frameworks and the language itself. Drives
    * `DefaultSemantics.phpFlows`.
    */
  val allSanitizerNames: Set[String] =
      Laravel.sanitizerNames ++ Symfony.sanitizerNames ++ WordPress.sanitizerNames ++
          Php.sanitizerNames

  /** The functions named here are global, and code in a namespace calls them without saying so. */
  val globalFunctionNames: Set[String] = allSanitizerNames ++ WordPress.responseFunctionNames ++
      WordPress.entrypointRegistrars

  /** Source matchers used by the tagging pass.
    *
    * `fullNames` are qualified (`Class::method`) and therefore unambiguous.
    * `receiverGatedCallNames` are bare method names shared with ordinary collection/ORM/HTTP-client
    * APIs, so a match also requires the receiver to look like a request object.
    */
  object Sources:
    val fullNames: Set[String] = Laravel.sourceFullNames ++ Symfony.sourceFullNames

    val receiverGatedCallNames: Set[String] =
        Laravel.sourceCallNames ++ Symfony.sourceCallNames ++ Psr7.sourceCallNames ++
            CodeIgniter.sourceCallNames

    val routeRegistrars: List[String] = List(Laravel.routeRegistrar, Psr7.routeRegistrar)

    val superglobals: Set[String] = WordPress.sourceSuperglobals

    val serverFileKeys: Set[String] = WordPress.serverFileKeys

    val arrayTestNames: Set[String] = WordPress.arrayTestNames

    /** Matches a receiver that denotes an HTTP request: `$request`, `Request`, `request()`,
      * `$this->request`, `$httpRequest`, `$req`. Anchored on word boundaries so `$myrequests` or
      * `$requester` do not match.
      */
    val requestReceiverRegex: String =
        "(?i)(^|[^a-z0-9_])(request|req|httprequest)([^a-z0-9_]|$)"
  end Sources

  /** Sink matchers used by the tagging pass.
    *
    * `unambiguousCallNames` are accepted on the call name alone; `receiverGatedCallNames` require a
    * database-looking receiver.
    */
  object Sinks:
    val fullNames: Set[String] = Laravel.sinkFullNames

    val unambiguousCallNames: Set[String] =
        WordPress.outputSinkNames ++ Symfony.sinkCallNames

    val receiverGatedCallNames: Set[String] =
        Laravel.sinkCallNames ++ WordPress.databaseSinkNames

    /** Matches a receiver that denotes a database handle / query builder: `$wpdb`, `DB`, `$db`,
      * `$dbh`, `$pdo`, `$connection`, `$em`, `$entityManager`.
      */
    val databaseReceiverRegex: String =
        "(?i)(^|[^a-z0-9_])(wpdb|db|dbh|pdo|conn|connection|database|em|entitymanager|queryb(uild)?er)([^a-z0-9_]|$)"

    /** Sink names that write to a SQL store; tagged `sql` in addition to `framework-output`. */
    val sqlCallNames: Set[String] =
        Laravel.sinkCallNames ++ WordPress.databaseSinkNames ++ Symfony.sinkCallNames

    val sqlFullNames: Set[String] = Laravel.sinkFullNames
  end Sinks
end PhpFrameworkSemantics
