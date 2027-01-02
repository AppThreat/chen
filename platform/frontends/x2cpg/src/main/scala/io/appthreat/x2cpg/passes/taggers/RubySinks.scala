package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.util.matching.Regex

/** The calls of a Ruby program that act on the data they are given, on the vocabulary of the Python
  * and Java sinks.
  *
  * Kernel methods resolve to `__core.Kernel.<name>`; other calls mostly stay unresolved, so a class
  * receiver is matched in the call's code, as written (`File.open(path)`) or lowered through a
  * temporary (`(<tmp-0> = User).where(...)`).
  *
  * Many of these calls act on one of their arguments only: `where("name = ?", name)` binds its
  * second argument as a value, and `redirect_to` goes where its first argument says. Such a sink
  * names its arguments, which are tagged [[RubySinks.SinkArgument]].
  */
class RubySinks(atom: Cpg):

  import RubySinks.*

  def all: Iterator[Sink] =
      Iterator(
        commands,
        code,
        reflection,
        sql,
        files,
        deserialisation,
        templates,
        output,
        requests,
        xml,
        directories,
        patterns
      ).flatten.filterNot(sink => isOwnMethod(sink.call))

  /** `eval(tree)` in a class with a method `eval` of its own. The methods of Kernel that the own
    * one calls are sinks themselves. What a library does with a value is not always seen, so that a
    * `redirect_to` of the project is left out only when it hands the value to nothing.
    */
  private def isOwnMethod(call: Call): Boolean =
      isOnPart(call) || call.name != "initialize" && !call.name.startsWith("<operator>") && {
          val own = call._callOut.collect { case m: Method if !m.isExternal => m }.toList
          own.nonEmpty &&
          RubyReceiver.textOf(call, call.name).matches("|self|[A-Z]\\w*\\.new.*") &&
          own.forall { m =>
            val calls = m.ast.isCall.l
            m.name == call.name && !calls.exists(_.name == "super") &&
            (OfKernel.contains(call.name) ||
                !calls.exists(c =>
                    c.name == Operators.assignment || c.argument.exists(_.argumentIndex > 0) &&
                        !c.name.startsWith("<operator>")
                ))
          }
      }

  /** `@left.eval(scope)` in the `eval` of a tree, which the parts of the tree have as well */
  private def isOnPart(call: Call): Boolean =
      call.name == "eval" && call.method.name == call.name && call.method.parameter.size > 1 &&
          !RubyReceiver.textOf(call, call.name).matches("|self|Kernel|(?i).*(binding|context|vm).*")

  private val OfKernel = Set("eval", "system", "exec", "spawn", "open", "load", "require")

  private def whole(calls: Iterator[Call], tags: String*): Iterator[Sink] =
      calls.map(Sink(_, Nil, tags))

  /** The sinks among `calls` that are given one of the arguments `of` names. */
  private def byArgument(calls: Iterator[Call], tags: String*)(
    of: Call => List[Expression]
  ): Iterator[Sink] =
      calls.map(c => Sink(c, of(c).filterNot(isConstant), tags)).filter(_.arguments.nonEmpty)

  // ---- finding calls ----

  /** Calls with arguments by name. */
  private def called(names: Iterable[String]): Iterator[Call] = atom.call.nameExact(names.toSeq*)

  /** Calls by name. One without arguments or parentheses (`klass.constantize`) is lowered as a
    * field access.
    */
  private def named(names: String*): Iterator[Call] = called(names) ++ bare(names)

  private def bare(names: Seq[String]): Iterator[Call] =
      atom.call.nameExact(Operators.fieldAccess).filter(c =>
          c._receiverIn.isEmpty && !isWritten(c) &&
              c.argument.argumentIndex(2).exists(f => names.contains(f.code))
      )

  /** Calls on a constant. `X.new(v)` is a call of `initialize` with the code as written. */
  private def onReceivers(receivers: String, methods: String*): Iterator[Call] =
    val names = if methods.contains("new") then methods :+ "initialize" else methods
    val pattern =
        raw"""(?s)^(?:\(<tmp-\d+> = )?(?:::)?(?:__core\.)?(?:$receivers)\)?(?:&?\.|::)(?:${methods
                .map(java.util.regex.Pattern.quote).mkString("|")})(?!\w).*"""
    called(names).code(pattern)

  /** Kernel's methods, called on `self` or on `Kernel` itself. */
  private def kernel(methods: String*): Iterator[Call] =
      atom.call.methodFullName(s"__core\\.Kernel\\.(${methods.mkString("|")})") ++
          onReceivers("Kernel", methods*).filterNot(
            _.methodFullName.startsWith("__core.Kernel.")
          ) ++
          called(methods).filter(c =>
              c.methodFullName == "<unknownFullName>" &&
                  KernelByName.findPrefixOf(c.code).isDefined
          ) ++ called(Seq("call")).filter(c =>
              heldMethod(c).exists(methods.contains)
          )

  /** `system` of `run.call(x)` and `run.(x)` after `run = method(:system)` */
  private def heldMethod(c: Call): Option[String] =
    // `run.(x)` is a call of `call`, too
    val receiver = RubyReceiver.textOf(c, if c.code.contains(".call") then "call" else "(")
    (receiver :: valuesOf(c, receiver).map(codeOf)) match
      case texts if texts.sizeIs <= 2 =>
          texts.flatMap(MethodObject.findPrefixMatchOf(_))
              .map(_.group(1)).headOption
      case _ => None

  /** Calls on an object made by what `origin` matches: on a variable that holds one, or on the
    * expression itself.
    */
  private def onMade(origin: Regex, methods: String*): Iterator[Call] =
      called(methods).filter(c => madeBy(origin, c))

  private def madeBy(origin: Regex, c: Call): Boolean =
    val receiver = RubyReceiver.textOf(c) match
      case "" if c.name == "<<" => c.code.split("<<", 2).head.trim
      case text                 => text
    receiver.nonEmpty && (origin.findPrefixOf(receiver).isDefined ||
        valuesOf(c, receiver).exists(v => origin.findPrefixOf(codeOf(v)).isDefined) ||
        givenToBlocks.getOrElse((c.method.filename, receiver), Nil).exists(
          origin.findPrefixOf(_).isDefined
        ))

  /** The code of the call that gives a block its first parameter, `file` in `File.open(path) do
    * \|file|`, by file and name.
    */
  private lazy val givenToBlocks: Map[(String, String), List[String]] =
      atom.methodRef.flatMap { ref =>
          for
            call      <- ref.inCall.headOption
            block     <- ref._refOut.collectFirst { case m: Method => m }
            parameter <- block.parameter.find(_.index == 1)
          yield (block.filename, parameter.name) -> codeOf(call)
      }.toList.groupMap(_._1)(_._2)

  /** What a variable is given in the file of `node`. */
  private def valuesOf(node: CfgNode, variable: String): List[Expression] =
      valuesOfVariables.getOrElse((node.method.filename, variable.stripPrefix("self.")), Nil)

  /** `File.open(path)`, and `File.new(path)`, which is written as a block. */
  private def codeOf(value: Expression): String =
    val code = value match
      case made: Block =>
          made.astChildren.isCall.nameExact("initialize").code.headOption.getOrElse("")
      case other => other.code
    RubyReceiver.withoutTemporary(code)

  private lazy val valuesOfVariables: Map[(String, String), List[Expression]] =
      atom.call.name("<operators?>.assignment.*").filter(_.argument.size == 2).map(a =>
          (a.method.filename, a.argument(1).code.stripPrefix("self.")) -> a.argument(2)
      ).toList.groupMap(_._1)(_._2)

  /** Calls a framework's base class or the project's own code answers, on `self`. */
  private def onSelf(methods: String*): Iterator[Call] =
      called(methods).filter(_.argument.find(_.argumentIndex == 0).forall(_.code == "self"))

  // ---- arguments ----

  private def positional(c: Call): List[Expression] =
      c.argument.filter(a => a.argumentIndex >= 1 && a.argumentName.isEmpty).l
          .sortBy(_.argumentIndex)

  private def first(c: Call): List[Expression] =
      positional(c).headOption.filter(_.argumentIndex == 1).toList

  private def keywords(names: Set[String])(c: Call): List[Expression] =
      c.argument.filter(_.argumentName.exists(names.contains)).l

  /** What an SQL text is built from: a list is a statement and the values bound to it. */
  private def sqlText(value: Expression): List[Expression] =
      value match
        case list: Call if list.name == Operators.arrayInitializer =>
            list.argument.filter(_.argumentIndex == 1).filterNot(isConstant).l
        case hash: Block if hash.code.startsWith("{") => Nil
        case hash: Block
            if hash.astChildren.isCall.argument.isCall.nameExact(HashInitializer).nonEmpty => Nil
        // `exists?(user.id)`, and `find_by(params.permit(:name))`, which is a hash of plain values
        case id: Call if id.name == Operators.fieldAccess && id.code.endsWith(".id") => Nil
        case values: Call if isPermitted(values)                                     => Nil
        // `User.arel_table[:name].eq(name)` binds its argument
        case predicate: Call if ArelPredicates.contains(predicate.name) => Nil
        case _                                                          => List(value)

  /** `params.require(:user).permit(:name)`, and a method that ends with it */
  private def isPermitted(values: Call): Boolean =
      values.name == "permit" || values._callOut.collect { case m: Method if !m.isExternal => m }
          .toList.match
            case single :: Nil =>
                val returned = single.ast.isReturn.astChildren.l
                returned.nonEmpty && returned.forall {
                    case c: Call => c.name == "permit"
                    case _       => false
                }
            case _ => false

  /** `names.count(name)` after `names = text.split(",")` */
  private def isOnList(c: Call): Boolean =
    val values = valuesOf(c, RubyReceiver.textOf(c))
    values.nonEmpty && values.forall {
        case list: Call =>
            list.name == Operators.arrayInitializer || MakesList.contains(list.name) ||
            list.name == Operators.fieldAccess && list.argumentOption(2).exists(f =>
                MakesList.contains(f.code)
            )
        case _ => false
    }

  // ---- the families ----

  private def commands: Iterator[Sink] =
      whole(
        kernel("system", "exec", "spawn", "`") ++
            atom.call.nameExact("<operator>.backticks") ++
            onReceivers("IO", "popen") ++ onReceivers("Process", "spawn", "exec") ++
            onReceivers("PTY", "spawn") ++
            onReceivers(
              "Open3",
              "capture2",
              "capture2e",
              "capture3",
              "popen2",
              "popen2e",
              "popen3",
              "pipeline",
              "pipeline_r",
              "pipeline_rw",
              "pipeline_start",
              "pipeline_w"
            ) ++
            onReceivers("(?:Terrapin|Cocaine)::CommandLine", "new") ++
            // Net::SSH runs it on the other host, and Rake's `sh` here
            called(Seq("exec!")) ++ onObject("exec").filterNot(onDatabase) ++ onSelf("sh"),
        "code-execution",
        "shell-exec"
      ) ++
          // Kernel#open runs a command for a path starting with `|`
          byArgument(kernel("open"), "file-io", "shell-exec")(first)

  private def onObject(methods: String*): Iterator[Call] =
      called(methods).filterNot(_.methodFullName.startsWith("__core.")).filter(c =>
          c.argument.find(_.argumentIndex == 0).exists(r =>
              r.code != "self" && !r.code.endsWith("Kernel") && !r.code.endsWith("Process)")
          )
      )

  private def code: Iterator[Sink] =
      byArgument(
        kernel("eval", "instance_eval", "class_eval", "module_eval") ++
            called(Evaluators).filterNot(_.methodFullName.startsWith("__core.Kernel.")),
        "code-execution"
      )(first) ++
          byArgument(
            onReceivers("RubyVM::InstructionSequence", "new", "compile", "eval"),
            "code-execution"
          )(first) ++
          byArgument(kernel("load", "require", "require_relative"), "code-execution", "file-io")(
            first
          )

  /** A method, a constant or a variable named by data. */
  private def reflection: Iterator[Sink] =
      byArgument(
        called(Seq(
          "send",
          "public_send",
          "__send__",
          "try",
          "const_get",
          "method",
          "instance_method",
          "define_method",
          "instance_variable_get",
          "instance_variable_set"
        )),
        "reflection"
      )(first) ++ whole(named("constantize", "safe_constantize"), "reflection")

  private def sql: Iterator[Sink] =
      // in a template `order` is a helper
      byArgument(
        (called(QueryBuilders) ++ called(Statements)).filterNot(c =>
            isTemplate(c.method.filename) && c.argument.exists(a =>
                a.argumentIndex == 0 && a.code == "self"
            ) || isOfProject(c) || NoTable.findPrefixOf(RubyReceiver.textOf(c))
                .isDefined || isOnList(c) ||
                c.name == "execute" && isPrepared(c)
        ),
        "sql"
      )(c =>
          first(c).flatMap(sqlText)
      ) ++
          // `calculate(:sum, column)`
          byArgument(called(Seq("calculate")), "sql")(positional(_).slice(1, 2)) ++
          byArgument(onObject("exec").filter(onDatabase), "sql")(first) ++
          byArgument(called(Finders), "sql")(c => keywords(SqlOptions)(c).flatMap(sqlText)) ++
          byArgument(
            onReceivers("Arel", "sql") ++ onReceivers("Sequel", "lit") ++
                onReceivers("DB", "run", "fetch", "<<") ++
                called(Seq("update", "insert", "delete")).filter(onConnection),
            "sql"
          )(first) ++
          // Sequel's `DB["SELECT ..."]`
          byArgument(
            atom.call.nameExact(Operators.indexAccess).filter(c =>
                ConstantDb.matches(c.argument(1).code)
            ),
            "sql"
          )(_.argument.filter(_.argumentIndex == 2).l)

  private def isOfProject(c: Call): Boolean = c._callOut.exists {
      case m: Method => !m.isExternal
      case _         => false
  }

  /** `statement = db.prepare(sql)` was given its text already, and `execute` binds values. */
  private def isPrepared(c: Call): Boolean =
    val receiver = RubyReceiver.textOf(c)
    receiver.contains(".prepare(") || valuesOf(c, receiver).exists(_.code.contains(".prepare("))

  private def onDatabase(c: Call): Boolean =
      DatabaseName.matches(RubyReceiver.textOf(c)) || madeBy(DatabaseClient, c)

  private def onConnection(c: Call): Boolean =
      c.receiver.code.exists(_.matches("(?s).*\\b(?:connection|conn|db)\\)?\\.\\w+"))

  private def files: Iterator[Sink] =
      whole(
        onReceivers(
          "File|IO",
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
          "truncate",
          "copy_stream"
        ) ++ onReceivers(
          "FileUtils",
          "cp",
          "cp_r",
          "mv",
          "rm",
          "rm_r",
          "rm_rf",
          "rm_f",
          "mkdir",
          "mkdir_p",
          "ln_s",
          "touch",
          "copy",
          "copy_file",
          "move",
          "remove",
          "remove_dir",
          "remove_entry",
          "install",
          "chmod",
          "chown"
        ) ++ onReceivers(
          "Dir",
          "glob",
          "entries",
          "children",
          "each_child",
          "foreach",
          "open",
          "new",
          "scan",
          "mkdir",
          "rmdir",
          "chdir"
        ) ++ onReceivers("YAML|Psych", "load_file", "safe_load_file", "unsafe_load_file") ++
            onReceivers("CSV", "read", "open", "foreach", "readlines", "table") ++
            onReceivers("Zip::File|PStore|YAML::Store", "open", "new") ++
            onMade(FtpClient, "get", "put", "getbinaryfile", "gettextfile", "delete", "rename") ++
            // after `include FileUtils`, and in a Rakefile
            onSelf("rm_rf", "rm_r", "rm_f", "rm", "cp", "cp_r", "mv", "mkdir_p", "ln_s").filterNot(
              isOfProject
            ),
        "file-io"
      ) ++
          // the file itself was opened elsewhere
          byArgument(
            onMade(
              OpenedFile,
              "write",
              "puts",
              "print",
              "printf",
              "syswrite",
              "<<",
              "write_nonblock"
            ),
            "file-io"
          )(positional) ++
          byArgument(
            atom.call.nameExact(Operators.indexAccess).filter(c =>
                c.argument(1).code.matches("""(?:\(<tmp-\d+> = )?(?:::)?(?:__core\.)?Dir\)?""")
            ),
            "file-io"
          )(_.argument.filter(_.argumentIndex >= 2).l) ++
          whole(named(PathMethods.toSeq*).filter(isOnPath), "file-io") ++
          byArgument(called(Seq("send_file")), "file-io", "framework-output")(first) ++
          whole(called(Seq("send_data")), "file-io", "framework-output")

  /** `Pathname.new(name).read` and `Rails.root.join("uploads", name).read` */
  private def isOnPath(c: Call): Boolean =
    val receiver =
        if c.name == Operators.fieldAccess then Option(c.argument(1))
        else c.argument.find(_.argumentIndex == 0)
    def isPath(e: Expression): Boolean =
        e match
          case i: Identifier =>
              c.method.ast.isIdentifier.nameExact(i.name).argumentIndex(1).inCall
                  .nameExact(Operators.assignment).argument(2).code.exists(isPathCode)
          case other => isPathCode(other.code)
    receiver.exists(isPath)

  private def isPathCode(code: String): Boolean =
      code.length < 400 && PathExpression.findFirstIn(code).isDefined

  /** Objects are built from bytes that someone else wrote. */
  private def deserialisation: Iterator[Sink] =
      byArgument(
        onReceivers("Marshal", "load", "restore") ++
            onReceivers("YAML|Psych", "load", "unsafe_load", "load_stream", "parse") ++
            onReceivers("Oj", "load", "object_load") ++ onReceivers("JSON", "load", "restore"),
        "unsafe-deserialization"
      )(first)

  private def templates: Iterator[Sink] =
      byArgument(
        onReceivers(
          "ERB|(?:Erubis|Erubi|Erubi::Engine|Haml::Engine|Haml::Template|Slim::Template)(?:::\\w+)?",
          "new"
        ),
        "code-execution",
        "template-injection"
      )(first) ++
          byArgument(onReceivers("Liquid::Template", "parse"), "template-injection")(first) ++
          // `Tilt::ERBTemplate.new { text }`
          whole(onReceivers("Tilt::\\w+", "new"), "code-execution", "template-injection") ++
          // Sinatra renders a symbol's file, and a string itself
          byArgument(onSelf("erb", "erubi", "erubis", "haml", "slim"), "template-injection")(first)

  /** What a template puts out: ruby_ast_gen writes `<%= name %>` as `_ = name` and `<%== name %>`,
    * which escapes nothing, as `__ = name`. Rails since version 3 and Hanami escape the first,
    * Sinatra and ERB itself do not.
    */
  private def templateOutput: Iterator[Sink] =
    val oldRails = new OldRails(atom)
    def isEscaped(file: String) =
        HanamiTemplate.findFirstIn(file).isDefined ||
            file.contains("app/views/") && !oldRails.has(file)
    val escapes = called(Seq("set")).exists(c =>
        c.code.contains("escape_html") && !c.code.contains("false")
    )
    val (links, values) = atom.call.nameExact(Operators.assignment).filter { c =>
      lazy val file = c.method.filename
      c.argument.headOption.exists(target =>
          (target.code == "_" || target.code == "__") && isTemplate(file) &&
              (target.code == "__" || !escapes && !isEscaped(file))
      )
    }.filterNot(_.argumentOption(2).exists {
        case made: Call =>
            EscapingHelper.matches(made.name) ||
            // `f.error_messages` is written like the read of an attribute
            made.name == Operators.fieldAccess && made.code.endsWith(".error_messages")
        case _ => false
    }).toList.partition(_.argumentOption(2).exists {
        case made: Call => made.name == "link_to"
        case _          => false
    })
    byArgument(values.iterator, "framework-output")(_.argument.filter(_.argumentIndex == 2).l) ++
        // the address of a link is escaped
        byArgument(
          links.iterator.flatMap(_.argumentOption(2)).collect { case c: Call => c },
          "framework-output"
        )(first)
  end templateOutput

  /** The address of `link_to text, address` and of `link_to(address) { text }`, where it is a text
    * of the request. Escaping does not help against `javascript:`. A record, `link_to "Show",
    * @post`,
    *   stands for a page of the application.
    */
  private def linkAddress(c: Call): List[Expression] =
    val hasBlock = c.argument.exists(_.isInstanceOf[MethodRef])
    positional(c).filter(_.argumentIndex == (if hasBlock then 1 else 2)).filter(a =>
        RequestText.matches(a.code) || textsOfRequest(a.code.stripPrefix("self.")) ||
            valuesOf(a, a.code).exists(v => RequestText.matches(v.code))
    )

  /** The instance variables that are given a text of the request, `@back = params[:back]`. */
  private lazy val textsOfRequest: Set[String] =
      atom.call.nameExact(Operators.assignment).filter(a =>
          a.argumentOption(2).exists(v => RequestText.matches(v.code))
      ).argument(1).map(_.code.stripPrefix("self.")).filter(_.startsWith("@")).toSet

  /** What a page or a response is made of. */
  private def output: Iterator[Sink] =
      templateOutput ++
          whole(named("html_safe"), "framework-output") ++
          byArgument(onSelf("link_to"), "framework-output")(linkAddress) ++
          byArgument(
            onSelf("truncate", "simple_format", "highlight").filter(RubySanitizers.keepsMarkup),
            "framework-output"
          )(first) ++
          // `content_tag(:p, text, nil, false)` and `content_tag(:p, text, escape: false)`
          byArgument(onSelf("content_tag"), "framework-output")(c =>
              if RubySanitizers.keepsMarkup(c) || positional(c).drop(3).exists(_.code == "false")
              then positional(c).slice(1, 2)
              else Nil
          ) ++
          byArgument(onSelf("raw") ++ called(Seq("safe_concat")), "framework-output")(first) ++
          byArgument(
            called(Seq("render", "render_to_string")),
            "framework-output",
            "template-injection"
          )(
            // `html:` escapes a text that is not marked as safe, and a browser shows `plain:` as it is
            keywords(Set("inline", "body", "text", "js", "callback"))
          ) ++
          // a template file chosen by the request
          byArgument(onSelf("render", "render_to_string"), "file-io", "template-injection")(c =>
              keywords(Set("file", "template", "partial", "action"))(c) ++
                  first(c).filter(readsRequest)
          ) ++
          // `[status, headers, body]`, the response of a Rack application
          byArgument(
            RubyInputs(atom).rackApplications.iterator.flatMap(m =>
                m.ast.isCall.nameExact(Operators.arrayInitializer).filter(a =>
                    a.method == m && a.argument.size == 3
                )
            ),
            "framework-output"
          )(_.argument.filter(_.argumentIndex > 1).l) ++
          byArgument(onReceivers("Rack::Response", "new"), "framework-output")(first) ++
          // `headers "X-User" => name` of Sinatra
          whole(
            onSelf("headers").filter(_.argument.exists(_.argumentIndex != 0)),
            "framework-output"
          ) ++
          whole(onMade(CgiScript, "out", "print", "write"), "framework-output") ++
          byArgument(onSelf("mail") ++ onReceivers("Pony", "mail"), "mail")(
            keywords(MailFields)
          ) ++
          byArgument(called(Seq("redirect_to", "redirect_back", "redirect")), "framework-output")(
            first(_).filterNot(isPageOfOwn)
          ) ++
          // `head :found, location: url`
          byArgument(onSelf("head"), "framework-output")(
            keywords(Set("location"))(_).filterNot(isPageOfOwn)
          ) ++
          byArgument(called(Seq("redirect_back", "redirect_back_or_to")), "framework-output")(
            keywords(Set("fallback_location"))
          ) ++
          byArgument(
            called(Seq("set_header", "add_header", "write", "<<")).filter(onResponse),
            "framework-output"
          )(c => if c.name.endsWith("_header") then positional(c).slice(1, 2) else first(c)) ++
          byArgument(atom.call.nameExact(Operators.assignment), "framework-output")(c =>
              if c.argumentOption(1).exists(t => ResponseTarget.matches(t.code)) then
                c.argument.filter(_.argumentIndex == 2).l
              else Nil
          )

  /** An address that the application makes itself. */
  private def isPageOfOwn(e: Expression): Boolean =
      RouteHelper.matches(e.code) || isRecord(e) || isOwnAddress(e)

  /** `url_for(action: :show, id: id)` is an address of the application, unless it is told another
    * host.
    */
  private def isOwnAddress(e: Expression): Boolean = FixedOrigin.findPrefixOf(e.code).isDefined ||
      isMadeByRoutes(e)

  private def isMadeByRoutes(e: Expression): Boolean = e match
    case c: Call if c.name == "url_for" =>
        val options = c.argument.filter(_.argumentIndex != 0).l
        options.nonEmpty && options.forall(o =>
            o.argumentName.exists(n => n != "host" && n != "domain" && n != "only_path")
        )
    case _ => false

  /** `redirect_to @post` goes to the page of the record, and `redirect_to [:admin, @post]` too: the
    * application builds these addresses itself. A variable holds a record when each value it is
    * given in the file is found or made by a model.
    */
  private def isRecord(e: Expression): Boolean =
      e match
        case list: Call if list.name == Operators.arrayInitializer => true
        case _                                                     =>
            // an instance variable starts as nil
            val values = valuesOf(e, e.code).filterNot(_.code == "nil")
            values.nonEmpty && values.forall(madeByModel)

  private def madeByModel(value: Expression): Boolean =
    val called = value match
      case made: Block => made.astChildren.isCall.nameExact("initialize").nonEmpty
      case c: Call if c.name == Operators.fieldAccess =>
          c.argument(2).code.matches(RecordMakers)
      case c: Call => c.name.matches(RecordMakers) && !c.argument.exists(_.isInstanceOf[MethodRef])
      case _       => false
    called && !NoRecord.findFirstIn(value.code).isDefined

  /** `render @user` renders an object's own partial. Only a name taken from the request names any
    * file.
    */
  private def readsRequest(e: Expression): Boolean =
      e match
        case _: Identifier => true
        case _             => e.code.contains("params") || e.code.startsWith("\"")

  private def onResponse(c: Call): Boolean =
    val receiver = RubyReceiver.textOf(c)
    ResponseObject.matches(receiver) ||
    valuesOf(c, receiver).exists(v => ResponseObject.matches(v.code))

  /** An entity of the document can name a file or an address, once the parser is told to follow it.
    */
  private def xml: Iterator[Sink] =
      byArgument(
        onReceivers("Nokogiri", "XML", "HTML", "HTML4", "HTML5") ++
            onReceivers("Nokogiri::XML(?:::\\w+)?", "parse", "new") ++
            onReceivers("(?:LibXML::)?XML::\\w+", "string", "new", "file", "io"),
        "xxe"
      )(c => if followsEntities(c) then first(c) else Nil)

  private def followsEntities(c: Call): Boolean =
      EntityOption.findFirstIn(c.code).isDefined || c.argument.collectAll[MethodRef]
          .flatMap(_._refOut).collect { case m: Method => m }.exists(m =>
              EntityOption.findFirstIn(m.code).isDefined
          )

  private def directories: Iterator[Sink] =
      byArgument(
        onReceivers("Net::LDAP::Filter", "construct", "from_rfc2254", "from_rfc4515"),
        "ldap"
      )(first) ++ byArgument(
        called(Seq("search", "search_ext", "search2")).filter(c =>
            LdapName.matches(RubyReceiver.textOf(c)) || madeBy(LdapClient, c)
        ),
        "ldap"
      )(c => keywords(Set("filter"))(c) ++ positional(c).filter(_.argumentIndex == 3))

  /** Where a request goes. What it sends, as in `HTTParty.post(url, body: text)`, does not choose
    * that.
    */
  private def address(c: Call): List[Expression] =
    // `HTTP.request(:get, url)` and `Net::HTTP.get(host, path)`
    val named = c.name == "request" || c.code.contains("Net::HTTP") && c.name.startsWith("get")
    keywords(Set("url", "uri", "base_url", "base_uri", "host"))(c) ++
        (if named then positional(c) else first(c))

  def requests: Iterator[Sink] =
      byArgument(
        onReceivers("URI", "parse", "open", "join") ++ called(Seq("URI")) ++
            onReceivers(
              "Net::HTTP|Net::HTTPS",
              "new",
              "start",
              "get",
              "get_print",
              "get_response",
              "post",
              "post_form",
              "put"
            ) ++ onReceivers("Net::HTTP::\\w+", "new") ++
            onReceivers("Down|MiniMagick::Image|OpenURI", "download", "open", "open_uri") ++
            onReceivers(
              "HTTParty|RestClient|Faraday|HTTP|Excon|Typhoeus|HTTPX|Curl|Curl::Easy|HTTPClient",
              "new",
              "get",
              "post",
              "put",
              "patch",
              "delete",
              "head",
              "request",
              "perform",
              "http_get",
              "http_post"
            ) ++ onReceivers(
              "Typhoeus::Request|RestClient::Request",
              "new",
              "get",
              "post",
              "execute"
            ) ++
            onMade(
              HttpClient,
              "get",
              "post",
              "put",
              "patch",
              "delete",
              "head",
              "request",
              "get_response"
            ),
        "http-client"
      )(address) ++
          // `connection.get { |request| request.url address }` of Faraday
          byArgument(onMade(GivesRequest, "url"), "http-client")(first) ++ byArgument(
            onReceivers("TCPSocket|UDPSocket|TCPServer", "new", "open") ++ onReceivers(
              "Socket",
              "tcp"
            ),
            "network"
          )(first)

  /** A pattern written by someone else can take unbounded time to match. */
  private def patterns: Iterator[Sink] =
      byArgument(onReceivers("Regexp", "new", "compile"), "regex")(first) ++
          // `/^#{name}$/`
          byArgument(
            atom.call.nameExact(Operators.formatString).filter(_.typeFullName.endsWith("Regexp")),
            "regex"
          )(_.argument.l)

end RubySinks

object RubySinks:
  /** Helpers that escape what they are given, or whose result is the output of another template. */
  private val EscapingHelper =
      ("""\w*(?:text|password|hidden|file|search|email|url|telephone|number)_(?:field|area)(?:_tag)?|""" +
          """\w*select(?:_tag)?|(?:label|submit|check_box|radio_button|image|form|button)(?:_tag)?|""" +
          """form_for|button_to|error_messages\w*|url_for|\w+_(?:path|url)|\w*paginate|""" +
          """(?:javascript|stylesheet|csrf|number_to)_\w+|render|partial|erb|haml|slim""").r

  private val HanamiTemplate = """(?:^|/)(?:app|slices/\w+)/templates/""".r

  private def isTemplate(file: String): Boolean =
      file.endsWith(".erb") || file.endsWith(".rhtml")

  /** Marks the arguments a sink acts on, where it does not act on all of them. */
  val SinkArgument = "sink-argument"

  final case class Sink(call: Call, arguments: List[Expression], tags: Seq[String])

  /** Methods that give a list, and no query. */
  private val MakesList = Set(
    "map",
    "collect",
    "flat_map",
    "filter_map",
    "split",
    "lines",
    "chars",
    "scan",
    "keys",
    "values",
    "to_a",
    "sort",
    "sort_by",
    "each_slice",
    "zip",
    "compact",
    "flatten"
  )

  private val HashInitializer = "<operator>.hashInitializer"

  private val MethodObject = """^(?:Kernel\.)?method\(:(\w+)\)""".r

  private val Evaluators = Seq(
    "eval",
    "instance_eval",
    "class_eval",
    "module_eval",
    "instance_exec",
    "class_exec"
  )

  private val Statements = Seq(
    "find_by_sql",
    "count_by_sql",
    "execute",
    "execute_batch",
    "get_first_row",
    "get_first_value",
    "query",
    "prepare",
    "exec_params",
    "async_exec",
    "exec_query",
    "exec_update",
    "exec_delete",
    "exec_insert",
    "select_all",
    "select_one",
    "select_value",
    "select_values",
    "select_rows"
  )

  /** ActiveRecord's and Sequel's query methods take SQL as text in their first argument. Keywords
    * (`where(id: x)`) are bound as values.
    */
  private val QueryBuilders = Seq(
    "where",
    "rewhere",
    "not",
    "order",
    "reorder",
    "in_order_of",
    "group",
    "having",
    "joins",
    "left_outer_joins",
    "from",
    "select",
    "reselect",
    "pluck",
    "pick",
    "lock",
    "update_all",
    "delete_all",
    "delete_by",
    "destroy_all",
    "destroy_by",
    "exists?",
    "find_by",
    "find_by!",
    "calculate",
    "count",
    "sum",
    "average",
    "minimum",
    "maximum"
  )

  /** A text that names the site before anything is put in: `"/posts/#{id}"` and
    * `"https://example.com/#{path}"`. In `"/#{path}"` a path `/example.com` names another one.
    */
  private val FixedOrigin = """["'](?:/[\w.-]|https?://[\w.:-]+[/?])""".r

  /** The methods that took a statement in pieces before Rails 4. */
  private val Finders = Seq("find", "all", "first", "last", "count", "exists?", "paginate", "sum")
  private val SqlOptions =
      Set("conditions", "order", "group", "select", "having", "joins", "from", "limit")

  private val ConstantDb = """(?:\(<tmp-\d+> = )?(?:::)?(?:\w+::)*DB\)?""".r

  private val PathMethods = Set(
    "read",
    "binread",
    "readlines",
    "each_line",
    "open",
    "write",
    "binwrite",
    "delete",
    "unlink",
    "rmtree",
    "mkpath",
    "children",
    "entries",
    "glob"
  )
  private val PathExpression = """(?:\bPathname(?:\.new)?\(|\bRails\.root\b|\bPathname\.pwd\b)""".r

  private val RecordMakers =
      "new|build|create!?|find|find_by!?|find_by_\\w+|find_or_(?:create|initialize)_by!?|first!?|last!?|take!?"

  /** Objects that hold an address or a text. */
  private val NoRecord =
      """^(?:\(<tmp-\d+> = )*(?:::)?(?:Addressable|URI|String|StringIO|Pathname)\b""".r

  /** A route helper (`root_url`, `user_path(user)`) names a page of the application itself. */
  private val RouteHelper = """(?s)^(?:[\w.]*\.)?\w+_(?:path|url)\b.*""".r

  private val RequestText =
      """(?:"#\{)?(?:self\.)?(?:params|cookies|request)\b[^\s({"]*(?:\}")?""".r

  /** `self.system(x)` and `Kernel.send(:system, x)` */
  private val KernelByName =
      """self\.(?!\w+send)|(?:self|Kernel)\.(?:__send__|send)\(|Kernel\.public_send\(""".r
  private val GivesRequest = """(?:self\.)?@?\w+\.(?:get|post|put|patch|delete|head)\b""".r
  private val FtpClient    = """(?:::)?Net::(?:FTP|SFTP)\)?\.\w+""".r
  private val OpenedFile   = """(?:::)?File\)?\.(?:open|new)\b|open\(""".r
  private val LdapName     = """(?:self\.)?@?\w*ldap\w*""".r
  private val LdapClient   = """(?:::)?(?:Net::)?LDAP\b""".r

  /** Files, and lists and texts that are written out, which have methods named like a query's. */
  private val NoTable =
      """(?:::)?(?:File|Dir|FileTest|Pathname|Process|ENV)\b(?!::)|%[wWiI]|["'\[]""".r

  private val ArelPredicates = Set(
    "eq",
    "not_eq",
    "matches",
    "does_not_match",
    "in",
    "not_in",
    "gt",
    "gteq",
    "lt",
    "lteq",
    "between",
    "eq_any",
    "in_any",
    "matches_any"
  )

  private val DatabaseName = """(?:self\.)?@?(?:db|conn|connection|pg|database)""".r
  private val DatabaseClient =
      """(?:::)?(?:PG|PGconn|Mysql2?|SQLite3|TinyTds|Trilogy|DuckDB|OCI8|Sequel|ActiveRecord)\b""".r
  private val HttpClient =
      """(?:::)?(?:Faraday|HTTParty|RestClient|HTTP|Excon|Typhoeus|HTTPX|HTTPClient|Net::HTTPS?|Mechanize)\)?\.\w+""".r
  private val CgiScript = """CGI\.new\b""".r
  private val MailFields =
      Set("to", "cc", "bcc", "from", "reply_to", "subject", "body", "html_body")
  private val ResponseObject = """(?:self\.)?@?(?:response|res|resp)(?:\.stream|\.body)?""".r
  private val EntityOption   = "(?i)\\b(?:noent|dtdload)\\b".r

  /** `response.headers["X"] = v`, `headers["X"] = v` and `response.body = v` */
  private val ResponseTarget =
      """(?s)(?:self\.)?(?:self\.response_body|(?:response|res|resp)\.(?:headers|body|header)(?:\[.*\])?|(?:response|res|resp|headers)\[.*\])""".r

  private def isConstant(e: Expression): Boolean =
      e match
        case _: Literal => true
        case c: Call =>
            c.name == Operators.formatString && c.argument.forall {
                case part: Call => part.argument.forall(_.isInstanceOf[Literal])
                case part       => part.isInstanceOf[Literal]
            }
        case _ => false

  private def isWritten(c: Call): Boolean =
      c.argumentIndex == 1 && c.inCall.exists(_.name == Operators.assignment)
end RubySinks
