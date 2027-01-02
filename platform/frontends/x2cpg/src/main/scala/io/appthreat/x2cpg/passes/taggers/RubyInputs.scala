package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{ModifierTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** Where a Ruby program receives data from outside.
  *
  * Ruby frameworks hand over a request through methods of `self`: `params`, `cookies`, `session`
  * and `request` in a Rails controller, a Sinatra route or a Grape endpoint. ruby2atom writes such
  * a call without arguments as the field access `self.params`, and one followed by another call as
  * the call `params`. The object itself is no input: `self` holds the whole application.
  */
class RubyInputs(atom: Cpg):

  import RubyInputs.*

  /** The expressions that hold request data. */
  def requestData: Iterator[Call] =
      ownCalls(RequestMethods).filterNot(c => declares(c, nameOf(c))) ++ paramsOfRequestObjects ++
          atom.call.nameExact(Operators.indexAccess, "fetch").filter(isRequestVariableOfEnv) ++
          // the message that a mailbox of ActionMailbox processes
          ownCalls(Set("mail", "inbound_email")).filter(c =>
              heritage.getOrElse(classAround(c.method), Nil).exists(MailboxClass.matches)
          )

  /** The expressions that hold the arguments or the standard input of a program. A constant that a
    * call reads is its receiver, which ruby2atom holds in a temporary: `(<tmp-0> = ARGV).join("
    * ")`.
    */
  def programInput: Iterator[Expression] =
    val reads = ownCalls(InputReads).filterNot(c => declares(c, nameOf(c)))
    val constants = atom.typeRef.filter(t =>
        InputConstants.contains(t.code.stripPrefix("__core.").stripPrefix("::"))
    ).flatMap { constant =>
        constant.inCall.headOption match
          case Some(c) if c.name == Operators.assignment => c.argumentOption(1).toList
          // `ARGV[0]`, `ARGV.join(" ")`, and `ARGV.each { |file| ... }` for the block
          case Some(c) if c.argument.headOption.contains(constant) => c :: constant :: Nil
          // `App.new(ARGV)`
          case _ => constant :: Nil
    }
    val stdin = atom.call.nameExact(Operators.fieldAccess).filter(c =>
        fieldOf(c).exists(InputVariables.contains)
    ) ++ atom.call.nameExact("read", "readlines", "foreach", "open").filter(_.argument.exists(a =>
        a.argumentIndex == 1 && a.code.contains("/dev/stdin")
    ))
    reads ++ constants ++ stdin.filterNot(isWritten) ++ atom.call.nameExact("readline").filter(c =>
        LineEditor.findPrefixOf(c.code).isDefined
    ) ++ atom.call.nameExact("getpass") ++ connections ++ answers ++ parsedOptions
  end programInput

  /** What the user types at a prompt: `ask("Name?")` of Thor and HighLine, `prompt.ask(...)`. */
  private def answers: Iterator[Expression] =
      atom.call.nameExact("ask").filter(c =>
          !declares(c, "ask") && Prompt.matches(RubyReceiver.textOf(c))
      )

  /** `options` of a Thor command, `Slop.parse { ... }` and `Optimist.options { ... }`. */
  private def parsedOptions: Iterator[Expression] =
      ownCalls(Set("options")).filter(c =>
          heritage.getOrElse(classAround(c.method), Nil).exists(CommandClass.matches)
      ) ++ atom.call.nameExact("parse", "options").filter(c =>
          OptionParsers.findPrefixOf(c.code).isDefined
      ) ++ // `parser.parse!(into: options)` of OptionParser fills the hash
          atom.call.nameExact("parse", "parse!", "order", "order!", "permute", "permute!").argument
              .filter(_.argumentName.contains("into"))

  private def classAround(method: Method): String =
      method.astParentFullName.split("\\.<lambda>", 2).head

  /** What another program sends: the connection a server accepts, the one a client opens, and the
    * request that a CGI script reads.
    */
  private def connections: Iterator[Expression] =
      atom.call.filter { c =>
        val name = nameOf(c)
        SocketAccepts(name) && c._receiverIn.isEmpty && !c.argument.exists(a =>
            a.argumentIndex > 0 && c.name != Operators.fieldAccess
        ) && c.argument.headOption.exists(_.code != "self") ||
        (c.name == "initialize" || c.name == "open" || c.name == "tcp") &&
        ClientSocket.findPrefixOf(c.code).isDefined
      }.flatMap(c =>
          // a constructor leaves the connection in what it is called on
          if c.name == "initialize" then c.argument.filter(_.argumentIndex == 0) else Iterator(c)
      )

  /** What a command-line option is given: `v` in `opts.on("-f", "--file FILE") { |v| ... }`. */
  def optionParameters: Iterator[MethodParameterIn] =
      // `task :greet, [:name] do |task, args|` of Rake
      atom.call.nameExact("task").flatMap(blocksOf).flatMap(_.parameter.filter(_.index == 2)) ++
          // `c.action do |global, options, args|` of GLI, `c.action do |args, options|` of Commander
          atom.call.nameExact("action").flatMap(blocksOf).filter(_.parameter.name("args").nonEmpty)
              .flatMap(_.parameter.filter(_.index > 0)) ++ commandParameters ++
          atom.call.nameExact("on", "on_head", "on_tail").filter(_.argument.exists {
              case l: Literal => OptionSwitch.matches(l.code)
              case _          => false
          }).flatMap(blocksOf).flatMap(_.parameter.filter(_.index == 1))

  /** The arguments of a command of Thor: a public method of its class, outside of `no_commands {
    * ... }`.
    */
  private def commandParameters: Iterator[MethodParameterIn] =
      atom.method.isExternal(false).filter(m =>
          !m.name.startsWith("<") && m.name != "initialize" && m.name != "method_missing" &&
              !m._modifierViaAstOut.exists(o => NoCommand.contains(o.modifierType)) &&
              heritage.getOrElse(m.astParentFullName, Nil).exists(CommandClass.matches)
      ).flatMap(_.parameter.filter(_.index > 0))

  /** The parameters a framework passes request data to. */
  def requestParameters: Iterator[MethodParameterIn] =
      atom.method.isExternal(false).flatMap(m => requestParametersOf(m)) ++ receivers ++ captures

  /** The request in `server.mount_proc("/") { |req, res| ... }` and a message that a socket's block
    * receives.
    */
  private def receivers: Iterator[MethodParameterIn] =
      (atom.call.nameExact("mount_proc", "onmessage") ++ atom.call.nameExact("on").filter(c =>
          c.argument.isLiteral.code.headOption.contains(":message")
      )).flatMap(blocksOf).flatMap(_.parameter.filter(_.index == 1)) ++
          // `authenticate_with_http_basic { |user, password| ... }`
          atom.call.name("authenticate(?:_or_request)?_with_http_(?:basic|token)").flatMap(blocksOf)
              .flatMap(_.parameter.filter(_.index > 0))

  /** What a route of Roda takes from the path: `name` in `r.on("users", String) { |name| ... }`. A
    * number is no text.
    */
  private def captures: Iterator[MethodParameterIn] =
      rodaRoutes.iterator.flatMap { call =>
        val matchers = call.argument.filter(a => a.argumentIndex > 0 && !isBlock(a)).l
            .filterNot(a => a.code.startsWith("\"") || a.code.startsWith("'") || a.code == "true")
        blocksOf(call).flatMap(_.parameter.filter(p =>
            p.index > 0 && !matchers.lift(p.index - 1).exists(_.code.endsWith("Integer"))
        ))
      }

  private lazy val rodaRoutes: List[Call] =
      atom.call.name("on|is|root|get|post").filter(c =>
          RubyReceiver.textOf(c) == "r" && c.argument.exists(isBlock)
      ).l

  /** The methods and functions that answer a request on the protocol of Rack. */
  lazy val rackApplications: List[Method] =
      atom.method.isExternal(false).filter(m =>
          m.parameter.exists(p => p.index > 0 && p.name == "env") && answersRack(m)
      ).l

  /** The blocks that answer a route: `get '/users/:id' do |id|`. What they return is the response.
    */
  lazy val routeBlocks: List[Method] =
      (sinatraRoutes ++ rodaRoutes ++ ownBlocks("not_found", "error")).flatMap(blocksOf).l.distinct

  private def sinatraRoutes: Iterator[Call] = atom.call.name(RouteVerbs).filter(isRoute)

  /** What a route names of its path: `id` in `get '/users/:id' do |id|`. */
  def routeParameters: Iterator[MethodParameterIn] =
      (sinatraRoutes ++ ownBlocks("not_found", "error")).filterNot(rodaRoutes.contains)
          .flatMap(blocksOf).parameter.filterNot(_.name == "self")

  private def ownBlocks(names: String*): Iterator[Call] =
      atom.call.nameExact(names*).filter(c =>
          c.argument.find(_.argumentIndex == 0).forall(_.code == "self") &&
              c.argument.exists(isBlock)
      )

  /** The blocks passed to a call. */
  private def blocksOf(call: Call): Iterator[Method] =
      call.argument.flatMap {
          case t: TypeRef if t.typeFullName.endsWith(ProcSuffix) =>
              methodsByName.get(t.typeFullName.stripSuffix(ProcSuffix))
          case m: MethodRef => methodsByName.get(m.methodFullName)
          case _            => None
      }

  private lazy val methodsByName: Map[String, Method] =
      atom.method.isExternal(false).map(m => m.fullName -> m).toMap

  /** A verb called on `self`, an application or a router with a path, and a block. */
  private def isRoute(call: Call): Boolean =
      call.argument.exists(a => a.argumentIndex >= 1 && isBlock(a)) &&
          call.argument.exists {
              case l: Literal => l.argumentIndex == 1 && RoutePath.matches(l.code)
              case _          => false
          }

  private def isBlock(a: Expression): Boolean =
      a match
        case t: TypeRef   => t.typeFullName.endsWith(ProcSuffix)
        case _: MethodRef => true
        case _            => false

  private def requestParametersOf(method: Method): List[MethodParameterIn] =
    val params = method.parameter.filter(p => p.index > 0 || p.name != "self").l
    if params.isEmpty then Nil
    else
      def named(names: String*) = params.filter(p => names.contains(p.name))
      if answersRack(method) && !isOfFaraday(method) then
        named("env") ++ (if isAction(method) then named("params") else Nil)
      else if ServletEntry.matches(method.name) then params.take(1)
      else if inherits(method).exists(GraphQlClass.matches) && !method.name.startsWith("<") &&
        method.name != "initialize" && !GraphQlHooks.contains(method.name)
      then params
      else if inherits(method).exists(ChannelClass.matches) && !method.name.startsWith("<") then
        params
      else Nil

  /** The middleware of an HTTP client, whose `env` is the request it sends. */
  private def isOfFaraday(method: Method): Boolean =
      inherits(method).exists(_.contains("Faraday")) || method.fullName.contains(".Faraday.")

  private def answersRack(method: Method): Boolean =
      RackEntry.contains(method.name) || method.name.startsWith("<lambda>") &&
          method.parameter.count(_.index > 0) == 1 && readsRackEnv(method)

  /** A Hanami action, whose `call` is given the parameters. */
  private def isAction(method: Method): Boolean =
      inherits(method).exists(n => n.replace("::", ".").contains("Hanami.Action"))

  private def inherits(method: Method): Seq[String] =
      heritage.getOrElse(method.astParentFullName, Nil)

  private lazy val heritage: Map[String, Seq[String]] =
      atom.typeDecl.isExternal(false).map(t => t.fullName -> t.inheritsFromTypeFullName).toMap

  /** `env["PATH_INFO"]`, `Rack::Request.new(env)` or `app.call(env)`. A Rake task or a script may
    * call the name of an environment `env` as well.
    */
  private def readsRackEnv(lambda: Method): Boolean =
      lambda.ast.isIdentifier.nameExact("env").flatMap(_._argumentIn).exists {
          case c: Call =>
              c.name == "call" || c.name == "initialize" || c.name == Operators.indexAccess &&
              c.argument.isLiteral.code("(?:['\"][A-Z]|['\"]rack\\.).*").nonEmpty
          case _ => false
      }

  /** Calls of methods with one of these names on `self` and without arguments. */
  private def ownCalls(names: Set[String]): Iterator[Call] =
      atom.call.filter { c =>
          if c.name == Operators.fieldAccess then
            fieldOf(c).exists(names.contains) && c.argument(1).code == "self" &&
            c._receiverIn.isEmpty && !isWritten(c)
          else
            names.contains(c.name) &&
            c.argument.find(_.argumentIndex == 0).forall(_.code == "self")
      }

  /** `controller.params`, and `req.params` of a request a method is given. */
  private def paramsOfRequestObjects: Iterator[Call] =
      atom.call.nameExact(Operators.fieldAccess).filter(c =>
          fieldOf(c).contains("params") && !isWritten(c) &&
              RequestObjects.contains(c.argument(1).code.stripPrefix("self."))
      )

  /** `ENV["QUERY_STRING"]` and `ENV.fetch("QUERY_STRING")` of a CGI script. The rest of the
    * environment is configuration.
    */
  private def isRequestVariableOfEnv(c: Call): Boolean =
      c.argument.exists {
          case l: Literal => CgiVariable.matches(l.code)
          case _          => false
      } && c.argument.l.minBy(_.argumentIndex).code.matches(
        """(?:\(<tmp-\d+> = )?(?:__core\.)?(?:::)?ENV\)?"""
      )

  private lazy val typesWithMethod: Map[String, Set[String]] =
      (atom.method.isExternal(false)
          .filter(m => RequestMethods.contains(m.name) || InputReads.contains(m.name))
          .map(m => m.name -> m.astParentFullName) ++
          // `attribute :session` of CurrentAttributes, `belongs_to :session`
          atom.call.nameExact("attribute", "belongs_to", "has_one").flatMap(c =>
              c.argument.isLiteral.code.map(_.stripPrefix(":")).filter(RequestMethods.contains)
                  .map(_ -> c.method.astParentFullName)
          )).l
          .groupMap(_._1)(_._2).view.mapValues(_.toSet).toMap

  /** Whether the class a call is in has a method of that name of its own. */
  private def declares(c: Call, name: String): Boolean =
      typesWithMethod.get(name).exists { types =>
        val own = Option(c.method).map(_.fullName).getOrElse("")
        types.exists(t => t.nonEmpty && own.startsWith(s"$t."))
      }

  private def isWritten(c: Call): Boolean =
      c.argumentIndex == 1 && c.inCall.exists(_.name == Operators.assignment)
end RubyInputs

object RubyInputs:
  private val ProcSuffix = "&Proc"

  private val RequestMethods = Set("params", "cookies", "session", "request", "env")
  private val InputReads     = Set("gets", "readline", "readlines")
  private val InputConstants = Set("ARGV", "ARGF", "STDIN")
  private val InputVariables = Set("$stdin", "$*", "$<")
  private val LineEditor     = """^(?:\(<tmp-\d+> = )?(?:::)?(?:Readline|Reline)\)?\.""".r
  private val SocketAccepts  = Set("accept", "accept_nonblock")
  private val ClientSocket =
      """^(?:\(<tmp-\d+> = )?(?:::)?(?:TCPSocket|UNIXSocket|Socket|CGI)\)?\.(?:new|open|tcp)\b""".r
  private val RequestObjects = Set("controller", "context", "helpers", "request", "req", "r")

  private val RouteVerbs = "get|post|put|patch|delete|head|options|link|unlink"
  // `'/users/:id'`, `"*"`, `%r{/x}`, and Grape's `:status`
  private val RoutePath = """(?s)^(?:['"][/*].*|['"]{2}|%r.*|/.*|:\w+)$""".r
  private val RackEntry = Set("call", "_call", "call!")
  // a servlet of WEBrick, and a connection of EventMachine
  private val ServletEntry = "do_[A-Z]+|receive_(?:data|line|object|binary_data)".r
  private val ChannelClass = """(?:.*\W)?\w*Channel(?:(?:::|\.)Base)?""".r

  private val MailboxClass = """(?:.*\W)?(?:ActionMailbox\W+Base|ApplicationMailbox)""".r
  // mutations, resolvers and types of graphql-ruby, whose methods are given the arguments of a field
  private val GraphQlClass =
      """(?:.*\W)?(?:GraphQL\W.*|\w*(?:Mutation|Resolver|Subscription)|(?:Types\W+)?Base(?:Object|Interface))""".r
  private val GraphQlHooks = Set("ready?", "authorized?", "visible?", "accessible?")

  private val Prompt = "(?:self|@?prompt|@?cli|@?shell|@?highline|)".r
  private val NoCommand =
      Set(ModifierTypes.PRIVATE, ModifierTypes.PROTECTED, ModifierTypes.STATIC)
  private val CommandClass  = """(?:.*\W)?Thor(?:\W+Group)?""".r
  private val OptionParsers = """(?:\(<tmp-\d+> = )?(?:::)?(?:Slop|Optimist|Trollop)\)?\.""".r

  private val OptionSwitch = "['\"]--?\\w.*".r

  private val CgiVariable =
      "['\"](?:QUERY_STRING|REQUEST_URI|PATH_INFO|CONTENT_TYPE|HTTP_\\w+|REMOTE_USER)['\"]".r

  private def fieldOf(c: Call): Option[String] =
      c.argument.collectFirst { case f: FieldIdentifier => f.code }

  private def nameOf(c: Call): String =
      if c.name == Operators.fieldAccess then fieldOf(c).getOrElse("") else c.name
end RubyInputs
