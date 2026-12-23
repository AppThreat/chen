package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** Finds the places where Java, Python, C and C++, PHP and Ruby code sets TLS versions, cipher
  * suites or groups (AppThreat/chen#362).
  *
  * A call or assignment that sets something is tagged [[TlsConfigTags.TagName]] with the kind of
  * setting as the tag value (one of the `Kind` constants below). A TLS constant, wherever it is
  * used, is tagged with the same name and its canonical spelling as the value, for example
  * `ssl.PROTOCOL_TLSv1` for a name brought in by `from ssl import PROTOCOL_TLSv1`.
  *
  * A call is matched by its resolved method or type name where the frontend has one. Where it has
  * none (an untyped Python or Ruby receiver, a PHP function, a C function), the name is used
  * together with the import that brings the API in, or with the definition of the receiver.
  */
object TlsConfigTags:

  final val TagName = "crypto-tls-config"

  /** A single protocol or method selection, such as `SSLContext.getInstance("TLSv1")`. */
  final val KindProtocol = "protocol"

  /** A list of enabled protocol versions. */
  final val KindProtocols        = "protocols"
  final val KindMinVersion       = "min-version"
  final val KindMaxVersion       = "max-version"
  final val KindCipherSuites     = "cipher-suites"
  final val KindCipherSuitesTls3 = "cipher-suites-tls13"
  final val KindGroups           = "groups"

  /** Protocol option flags, such as `ctx.options |= ssl.OP_NO_TLSv1`. */
  final val KindOptions = "options"

  /** A call that states several settings, as keyword arguments or as an option array. */
  final val KindContextOptions = "context-options"

  /** A context that takes the library defaults, such as `ssl.create_default_context()`. */
  final val KindContext = "context"

  /** A context object handed to a client or an adapter (`ssl_context=ctx`). */
  final val KindContextUse = "context-use"

  /** `SSL_CONF_cmd` with a command name the source does not fix. */
  final val KindConfCommand = "conf-command"

  val SettingKinds: Set[String] = Set(
    KindProtocol,
    KindProtocols,
    KindMinVersion,
    KindMaxVersion,
    KindCipherSuites,
    KindCipherSuitesTls3,
    KindGroups,
    KindOptions,
    KindContextOptions,
    KindContext,
    KindContextUse,
    KindConfCommand
  )

  /** The nodes to tag, each with the tag value. */
  def find(atom: Cpg, language: String): Seq[(StoredNode, String)] =
      language match
        case lang
            if Seq(Languages.JAVA, Languages.JAVASRC, "JAR", "JIMPLE", "ANDROID", "APK", "DEX")
                .contains(lang) => java(atom)
        case lang if lang == Languages.PYTHON || lang == Languages.PYTHONSRC => python(atom)
        case lang if lang == Languages.NEWC || lang == Languages.C           => c(atom)
        case lang if lang == Languages.PHP                                   => php(atom)
        case lang if lang == Languages.RUBYSRC                               => ruby(atom)
        case _                                                               => Seq.empty

  private def stringLiteral(e: AstNode): Option[String] = e match
    case l: Literal =>
        val code = l.code.trim
        val at   = code.indexWhere(c => c == '"' || c == '\'')
        if at >= 0 && code.length >= at + 2 && code.last == code.charAt(at) then
          Some(code.substring(at + 1, code.length - 1))
        else None
    case _ => None

  private def argumentAt(call: Call, index: Int): Option[Expression] =
      call.argument.l.find(a => a.argumentIndex == index && a.argumentName.isEmpty)

  private def keyword(call: Call, name: String): Option[Expression] =
      call.argument.l.find(_.argumentName.contains(name))

  // ---------------------------------------------------------------------------------------------
  // Java
  // ---------------------------------------------------------------------------------------------

  private val JavaSslTypes =
      "javax\\.net\\.ssl\\.(SSLParameters|SSLSocket|SSLServerSocket|SSLEngine)"

  private val JavaEnabledLists: Map[String, String] = Map(
    "setProtocols"           -> KindProtocols,
    "setEnabledProtocols"    -> KindProtocols,
    "setCipherSuites"        -> KindCipherSuites,
    "setEnabledCipherSuites" -> KindCipherSuites,
    "setNamedGroups"         -> KindGroups
  )

  private val JavaProperties: Map[String, String] = Map(
    "jdk.tls.namedGroups"         -> KindGroups,
    "jdk.tls.client.protocols"    -> KindProtocols,
    "https.protocols"             -> KindProtocols,
    "jdk.tls.client.cipherSuites" -> KindCipherSuites,
    "jdk.tls.server.cipherSuites" -> KindCipherSuites,
    "https.cipherSuites"          -> KindCipherSuites
  )

  private val OkHttpLists: Map[String, String] =
      Map("tlsVersions" -> KindProtocols, "cipherSuites" -> KindCipherSuites)

  private val OkHttpConstant = "(TlsVersion|CipherSuite)\\.([A-Z][A-Z0-9_]*)".r

  private def java(atom: Cpg): Seq[(StoredNode, String)] =
    lazy val imports: Map[String, Set[String]] =
        atom.imports.l
            .flatMap(i =>
                i.astParent match
                  case n: NamespaceBlock => Some(n.filename -> i.importedEntity.getOrElse(""))
                  case _                 => None
            )
            .groupMap(_._1)(_._2)
            .map((file, entities) => file -> entities.toSet)
    def importsFrom(call: Call, prefix: String): Boolean =
        imports.getOrElse(call.method.filename, Set.empty).exists(_.startsWith(prefix))

    val result = Seq.newBuilder[(StoredNode, String)]

    atom.call.nameExact("getInstance")
        .methodFullName("javax\\.net\\.ssl\\.SSLContext\\.getInstance:.*")
        .foreach(c => result += c -> KindProtocol)

    atom.call.nameExact(JavaEnabledLists.keys.toSeq*).foreach { call =>
      val fullName = call.methodFullName
      val kind     = JavaEnabledLists(call.name)
      val resolved = fullName.matches(s"$JavaSslTypes\\.${call.name}:.*")
      // a receiver the frontend could not type, in a file that imports the JSSE package
      val unresolved =
          fullName.startsWith("<unresolvedNamespace>") && importsFrom(call, "javax.net.ssl")
      if resolved || unresolved then result += call -> kind
    }

    atom.call.nameExact("setProperty")
        .methodFullName("java\\.lang\\.System\\.setProperty:.*")
        .foreach { call =>
            argumentAt(call, 1).flatMap(stringLiteral).flatMap(JavaProperties.get).foreach { kind =>
                result += call -> kind
            }
        }

    // OkHttp is not on the class path, so its calls are matched by name, the import and the
    // ConnectionSpec builder they belong to.
    atom.call.nameExact(OkHttpLists.keys.toSeq*).foreach { call =>
      val builderCall = call.methodFullName.contains("ConnectionSpec") ||
          call.ast.isCall.methodFullName(".*ConnectionSpec.*").nonEmpty
      if builderCall && importsFrom(call, "okhttp3") then result += call -> OkHttpLists(call.name)
    }

    atom.call.nameExact(Operators.fieldAccess).foreach { access =>
        access.code match
          case OkHttpConstant(owner, constant) if importsFrom(access, "okhttp3") =>
              result += access -> s"$owner.$constant"
          case _ =>
    }
    result.result()
  end java

  // ---------------------------------------------------------------------------------------------
  // Python
  // ---------------------------------------------------------------------------------------------

  private val PyContextFactory =
      "(ssl\\.(SSLContext(\\.__init__)?|create_default_context|_create_unverified_context)|(urllib3\\.util(\\.ssl_)?\\.)?create_urllib3_context)"

  private val PyMethods: Map[String, String] = Map(
    "set_ciphers"    -> KindCipherSuites,
    "set_ecdh_curve" -> KindGroups,
    "set_groups"     -> KindGroups
  )

  private val PyVersionAttributes: Map[String, String] =
      Map("minimum_version" -> KindMinVersion, "maximum_version" -> KindMaxVersion)

  private val PyUrllibKeywords =
      Set("ssl_version", "ssl_minimum_version", "ssl_maximum_version", "ciphers")

  private val PyConstant =
      "(ssl\\.)?(PROTOCOL_[A-Za-z0-9_]+|TLSVersion\\.[A-Za-z0-9_]+|OP_NO_(SSL|TLS)v[0-9_]+)".r

  private def python(atom: Cpg): Seq[(StoredNode, String)] =
    val result = Seq.newBuilder[(StoredNode, String)]
    lazy val importedBy: Map[String, Set[String]] =
        atom.call.nameExact("import").l
            .flatMap { c =>
              val parts = c.argument.l.collect { case l: Literal => l.code }
              parts match
                case from :: name :: _ =>
                    Some(c.method.filename -> (if from.isEmpty then name else s"$from.$name"))
                case _ => None
            }
            .groupMap(_._1)(_._2)
            .map((file, names) => file -> names.toSet)
    def imports(node: Call, module: String): Boolean =
        importedBy.getOrElse(node.method.filename, Set.empty)
            .exists(n => n == module || n.startsWith(module + "."))

    lazy val definitions = Definitions(atom)

    /** Whether `receiver` is a TLS context: by its type, by the call that defined it, or, when
      * neither is known, `None`.
      */
    def isContext(receiver: Expression, site: Call): Option[Boolean] =
      val typed = receiver match
        case i: Identifier if i.typeFullName != "ANY" && !i.typeFullName.startsWith("<") =>
            Some(i.typeFullName.startsWith("ssl.SSLContext"))
        case _ => None
      typed.filter(identity).orElse(
        definitions.of(receiver.code, site)
            .map(_.exists(_.ast.isCall.methodFullName(PyContextFactory).nonEmpty))
      ).orElse(typed)

    def versionValue(value: Expression): Boolean =
        value.ast.isCall.code("(ssl\\.)?TLSVersion\\.[A-Za-z0-9_]+").nonEmpty ||
            value.ast.isIdentifier.typeFullName("ssl\\.TLSVersion\\..*").nonEmpty

    atom.call.filterNot(_.name.startsWith("<operator")).foreach { call =>
      val fullName = call.methodFullName
      if fullName == "ssl.SSLContext.__init__" || fullName == "ssl.SSLContext" then
        if argumentAt(call, 1).orElse(keyword(call, "protocol")).isDefined then
          result += call                                                   -> KindProtocol
      else if fullName == "ssl.create_default_context" then result += call -> KindContext
      else if PyMethods.contains(call.name) then
        argumentAt(call, 0).foreach { receiver =>
            isContext(receiver, call) match
              case Some(true) => result += call -> PyMethods(call.name)
              // `set_groups` alone is too common a name to guess from the import
              case None if call.name != "set_groups" && imports(call, "ssl") =>
                  result += call -> PyMethods(call.name)
              case _ =>
        }
      else if fullName == "ssl.wrap_socket" || call.name == "create_urllib3_context" then
        val ofModule =
            fullName == "ssl.wrap_socket" || fullName.startsWith("urllib3.") ||
                imports(call, "urllib3")
        if ofModule && PyUrllibKeywords.exists(keyword(call, _).isDefined) then
          result += call -> KindContextOptions
      else if call.argument.argumentName.nonEmpty then
        val ofUrllib = fullName.startsWith("urllib3.") ||
            (call.name == "init_poolmanager" &&
                (fullName.startsWith("requests.") || imports(call, "requests")))
        if ofUrllib then
          if PyUrllibKeywords.exists(keyword(call, _).isDefined) then
            result += call -> KindContextOptions
          else if keyword(call, "ssl_context").isDefined then result += call -> KindContextUse
      end if
    }

    atom.call.name("<operators?>\\.assignment.*").foreach { assignment =>
      val target = argumentAt(assignment, 1)
      val value  = argumentAt(assignment, 2)
      (target, value) match
        case (Some(access: Call), Some(v)) if access.name == Operators.fieldAccess =>
            val field    = access.argument.l.lastOption.map(_.code).getOrElse("")
            val receiver = argumentAt(access, 1)
            if PyVersionAttributes.contains(field) then
              receiver.foreach { r =>
                  isContext(r, assignment) match
                    case Some(true) => result += assignment -> PyVersionAttributes(field)
                    case None if versionValue(v) && imports(assignment, "ssl") =>
                        result += assignment -> PyVersionAttributes(field)
                    case _ =>
              }
            // an assignment to the options of a context counts with any value: one that
            // switches a version back on need not name it
            else if field == "options" &&
              (v.ast.isCall.code("(ssl\\.)?OP_NO_(SSL|TLS)v[0-9_]+").nonEmpty ||
                  receiver.exists(isContext(_, assignment).contains(true)))
            then result += assignment -> KindOptions
        case (Some(index: Call), Some(_)) if index.name == Operators.indexAccess =>
            // `kwargs["ssl_context"] = ctx` in a requests transport adapter
            if argumentAt(index, 2).flatMap(stringLiteral).contains("ssl_context") &&
              (imports(assignment, "requests") || imports(assignment, "urllib3"))
            then result += assignment -> KindContextUse
        case _ =>
      end match
    }

    atom.call.nameExact(Operators.fieldAccess).foreach { access =>
        access.code match
          case PyConstant(prefix, name, _) =>
              val base = argumentAt(access, 1).map {
                  case i: Identifier => i.typeFullName
                  case c: Call       => c.code
                  case other         => other.code
              }.getOrElse("")
              if base == "ssl" || base.startsWith("ssl.") then
                result += access -> s"ssl.$name"
          case _ =>
    }
    atom.identifier.typeFullName("ssl\\.(PROTOCOL_[A-Za-z0-9_]+|OP_NO_(SSL|TLS)v[0-9_]+)")
        .filterNot(
          _.inCall.name("<operator>.assignment").argument(2).isCall.name("import").nonEmpty
        )
        .foreach(i => result += i -> i.typeFullName)
    result.result()
  end python

  // ---------------------------------------------------------------------------------------------
  // C and C++
  // ---------------------------------------------------------------------------------------------

  private val CFunctions: Map[String, String] = (
    for
      prefix <- Seq("SSL_CTX_", "SSL_")
      (suffix, kind) <- Seq(
        "set_min_proto_version" -> KindMinVersion,
        "set_max_proto_version" -> KindMaxVersion,
        "set_cipher_list"       -> KindCipherSuites,
        "set_ciphersuites"      -> KindCipherSuitesTls3,
        "set1_groups_list"      -> KindGroups,
        "set1_groups"           -> KindGroups,
        "set1_curves_list"      -> KindGroups,
        "set1_curves"           -> KindGroups,
        "set_options"           -> KindOptions,
        "clear_options"         -> KindOptions
      )
    yield s"$prefix$suffix" -> kind
  ).toMap

  private val CurlOptions: Map[String, String] = Map(
    "CURLOPT_SSLVERSION"            -> KindProtocol,
    "CURLOPT_PROXY_SSLVERSION"      -> KindProtocol,
    "CURLOPT_SSL_CIPHER_LIST"       -> KindCipherSuites,
    "CURLOPT_PROXY_SSL_CIPHER_LIST" -> KindCipherSuites,
    "CURLOPT_TLS13_CIPHERS"         -> KindCipherSuitesTls3,
    "CURLOPT_PROXY_TLS13_CIPHERS"   -> KindCipherSuitesTls3,
    "CURLOPT_SSL_EC_CURVES"         -> KindGroups
  )

  private val ConfCommands: Map[String, String] = Map(
    "groups"       -> KindGroups,
    "curves"       -> KindGroups,
    "minprotocol"  -> KindMinVersion,
    "maxprotocol"  -> KindMaxVersion,
    "protocol"     -> KindProtocols,
    "cipherstring" -> KindCipherSuites,
    "ciphersuites" -> KindCipherSuitesTls3
  )

  private val CConstant =
      ("(TLS1(_[1-3])?_VERSION|SSL3_VERSION|DTLS1(_2)?_VERSION|SSL_OP_NO_(SSL|TLS|DTLS)v[0-9_]+|" +
          "CURL_SSLVERSION_[A-Za-z0-9_]+|NID_(X9_62_prime256v1|secp[0-9]+[rk]1|brainpool[A-Za-z0-9]+|" +
          "X25519|X448|ffdhe[0-9]+))")

  private def c(atom: Cpg): Seq[(StoredNode, String)] =
    val result = Seq.newBuilder[(StoredNode, String)]
    // a member call of a C++ class that happens to carry the name has a receiver
    def isFunction(call: Call): Boolean = !call.argument.argumentIndex(0).hasNext
    atom.call.nameExact(CFunctions.keys.toSeq*).filter(isFunction).foreach { call =>
      val kind = CFunctions(call.name)
      // options other than the protocol switches are no TLS version setting; clearing a
      // value the source does not name may switch any version back on
      if kind != KindOptions || call.name.endsWith("clear_options") ||
        call.argument.ast.isIdentifier.name("SSL_OP_NO_(SSL|TLS|DTLS)v.*").nonEmpty ||
        call.argument.ast.isCall.name("SSL_OP_NO_(SSL|TLS|DTLS)v.*").nonEmpty
      then result += call -> kind
    }
    atom.call.nameExact("SSL_CONF_cmd").filter(isFunction).foreach { call =>
        argumentAt(call, 2).flatMap(stringLiteral) match
          case Some(command) =>
              ConfCommands.get(command.stripPrefix("-").toLowerCase)
                  .foreach(kind => result += call -> kind)
          case None => result += call -> KindConfCommand
    }
    atom.call.nameExact("curl_easy_setopt").filter(isFunction).foreach { call =>
        argumentAt(call, 2).map(_.code).flatMap(CurlOptions.get)
            .foreach(kind => result += call -> kind)
    }
    atom.identifier.name(CConstant).foreach(i => result += i -> i.name)
    // a constant a header defines as a macro is a call named after it
    atom.call.name(CConstant).foreach(m => result += m -> m.name)
    result.result()
  end c

  // ---------------------------------------------------------------------------------------------
  // PHP
  // ---------------------------------------------------------------------------------------------

  private val PhpCurlOptions = CurlOptions

  private val PhpContextSettings: Map[String, String] = Map(
    "crypto_method" -> KindProtocol,
    "ciphers"       -> KindCipherSuites
  )

  private val PhpConstant =
      "\\\\?((STREAM_CRYPTO_(METHOD|PROTO)_|CURL_SSLVERSION_)[A-Za-z0-9_]+)".r

  private def php(atom: Cpg): Seq[(StoredNode, String)] =
    val result                  = Seq.newBuilder[(StoredNode, String)]
    lazy val definitions        = Definitions(atom)
    def builtin(names: String*) = atom.call.methodFullNameExact(names*)

    /** Whether an option array holds one of `keys`, written in place or in the variable that
      * carries it. An array literal lowers to one `$tmp["key"] = value` assignment per entry.
      */
    def holds(array: Expression, keys: Set[String], site: Call): Boolean =
      def inPlace(node: AstNode): Boolean =
          node.ast.isCall.nameExact(Operators.indexAccess).argument(2).exists { key =>
              keys.contains(stringLiteral(key).getOrElse(key.code))
          }
      inPlace(array) || (array match
        case i: Identifier => definitions.of(i.code, site).exists(_.exists(inPlace))
        case _             => false
      )

    builtin("curl_setopt").foreach { call =>
        argumentAt(call, 2).map(_.code.stripPrefix("\\")).flatMap(PhpCurlOptions.get)
            .foreach(kind => result += call -> kind)
    }
    builtin("curl_setopt_array").foreach { call =>
        argumentAt(call, 2).foreach { options =>
            if holds(options, PhpCurlOptions.keySet, call) then result += call -> KindContextOptions
        }
    }
    builtin("stream_context_create").foreach { call =>
        argumentAt(call, 1).foreach { options =>
            if holds(options, Set("ssl"), call) && holds(options, PhpContextSettings.keySet, call)
            then result += call -> KindContextOptions
        }
    }
    builtin("stream_context_set_option").foreach { call =>
        if argumentAt(call, 2).flatMap(stringLiteral).contains("ssl") then
          argumentAt(call, 3).flatMap(stringLiteral).flatMap(PhpContextSettings.get)
              .foreach(kind => result += call -> kind)
    }
    builtin("stream_socket_enable_crypto").foreach { call =>
        if argumentAt(call, 3).isDefined then result += call -> KindProtocol
    }
    atom.call.nameExact(Operators.fieldAccess).foreach { access =>
        access.code match
          case PhpConstant(name, _, _) => result += access -> name
          case _                       =>
    }
    result.result()
  end php

  // ---------------------------------------------------------------------------------------------
  // Ruby
  // ---------------------------------------------------------------------------------------------

  private val RubyAttributes: Map[String, String] = Map(
    "min_version" -> KindMinVersion,
    "max_version" -> KindMaxVersion,
    "ssl_version" -> KindProtocol,
    "ciphers"     -> KindCipherSuites,
    "ecdh_curves" -> KindGroups
  )

  private val RubyFactory =
      "(OpenSSL\\.SSL\\.SSLContext\\.(initialize|new)|Net\\.HTTP\\.(initialize|new|start))"

  private val RubyConstant =
      "(::)?OpenSSL::SSL::((TLS1(_[1-3])?|SSL[23])_VERSION|OP_NO_(SSL|TLS)v[0-9_]+)"

  private val RubyVersionSymbol = ":(TLS1(_[1-3])?|TLSv1(_[1-3])?|SSLv(2|3|23))"

  private def ruby(atom: Cpg): Seq[(StoredNode, String)] =
    val result           = Seq.newBuilder[(StoredNode, String)]
    lazy val definitions = Definitions(atom)
    lazy val tlsFiles: Set[String] = atom.call.nameExact("require")
        .filter(_.argument.isLiteral.code("[\"'](openssl|net/https?)[\"']").nonEmpty)
        .method.filename.toSet

    def isContext(receiver: Expression, site: Call): Option[Boolean] =
      val typed = receiver match
        case i: Identifier if i.typeFullName != "ANY" && !i.typeFullName.startsWith("<") =>
            Some(i.typeFullName.matches("OpenSSL\\.SSL\\.SSLContext|Net\\.HTTP"))
        case _ => None
      typed.filter(identity).orElse(
        definitions.of(receiver.code, site)
            .map(_.exists(_.ast.isCall.methodFullName(RubyFactory).nonEmpty))
      ).orElse(typed)

    def tlsValue(value: Expression): Boolean =
        value.ast.code(RubyConstant).nonEmpty ||
            value.ast.isLiteral.code(RubyVersionSymbol).nonEmpty

    atom.call.nameExact(Operators.assignment).foreach { assignment =>
        (argumentAt(assignment, 1), argumentAt(assignment, 2)) match
          case (Some(access: Call), Some(value)) if access.name == Operators.fieldAccess =>
              val field = access.argument.l.lastOption.map(_.code).getOrElse("")
              RubyAttributes.get(field).foreach { kind =>
                  argumentAt(access, 1).filterNot(_.code == "self").foreach { receiver =>
                      isContext(receiver, assignment) match
                        case Some(true) => result += assignment -> kind
                        // a parameter or a field: the value or the attribute has to say TLS
                        case None
                            if tlsFiles.contains(assignment.method.filename) &&
                                (field == "ecdh_curves" || field == "ssl_version" || tlsValue(
                                  value
                                )) =>
                            result += assignment -> kind
                        case _ =>
                  }
              }
          case _ =>
    }
    atom.call.name("<operators?>\\.assignment.*").foreach { assignment =>
        (argumentAt(assignment, 1), argumentAt(assignment, 2)) match
          case (Some(access: Call), Some(value)) if access.name == Operators.fieldAccess =>
              if access.argument.l.lastOption.exists(_.code == "options") then
                argumentAt(access, 1).foreach { receiver =>
                    if value.ast.code(RubyConstant).nonEmpty ||
                      isContext(receiver, assignment).contains(true)
                    then result += assignment -> KindOptions
                }
          case _ =>
    }
    atom.call.nameExact("set_params").foreach { call =>
        argumentAt(call, 0).foreach { receiver =>
            if RubyAttributes.keys.exists(keyword(call, _).isDefined) &&
              isContext(receiver, call).contains(true)
            then result += call -> KindContextOptions
        }
    }
    atom.call.nameExact("start").code("(?s).*Net::HTTP.*").foreach { call =>
        if RubyAttributes.keys.exists(keyword(call, _).isDefined) then
          result += call -> KindContextOptions
    }
    atom.typeRef.code(RubyConstant).foreach { t =>
        result += t -> t.code.stripPrefix("::")
    }
    atom.call.nameExact(Operators.fieldAccess).code(RubyConstant).foreach { access =>
        result += access -> access.code.stripPrefix("::")
    }
    result.result()
  end ruby

  /** The values assigned to a name or field, looked up in the enclosing method first and then in
    * the file.
    */
  private class Definitions(atom: Cpg):
    private lazy val byFile: Map[String, Map[String, List[(Long, Expression)]]] =
        atom.call.nameExact(Operators.assignment).l
            .flatMap { a =>
                for
                  target <- argumentAt(a, 1)
                  value  <- argumentAt(a, 2)
                yield (a.method.filename, target.code, (a.method.id, value))
            }
            .groupBy(_._1)
            .map((file, entries) => file -> entries.groupMap(_._2)(_._3))

    def of(name: String, site: Call): Option[List[Expression]] =
      val all    = byFile.get(site.method.filename).flatMap(_.get(name)).getOrElse(Nil)
      val local  = all.filter(_._1 == site.method.id)
      val chosen = if local.nonEmpty then local else all
      // a parameter of the enclosing method hides the definitions of the file
      val isParameter = local.isEmpty && site.method.parameter.name.l.contains(name)
      Option.when(chosen.nonEmpty && !isParameter)(chosen.map(_._2))
  end Definitions

end TlsConfigTags
