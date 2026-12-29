package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import JsShapes.*

/** The packages a server application registers as middleware. A request passes through them when
  * the application runs, whether or not a value from outside reaches the registration.
  *
  * The tag `framework-middleware` goes on what names the package: the call in
  * `app.use(cookieParser('secret'))`, or the identifier in `app.use(helmet)`. The same node gets
  * the package's purls from the SBOM. A package that only configures a middleware, such as the log
  * stream given to a request logger, is tagged the same way where it is written into the
  * middleware's arguments.
  *
  * Only a known application or router registers middleware, so `Vue.use`, `i18n.use` and `chai.use`
  * do not. Middleware that the project writes itself is not tagged.
  */
object MiddlewareRecognizer extends JsFrameworkRecognizer:

  val name: String = "middleware"

  val MIDDLEWARE: String = "framework-middleware"

  private val ServerPackages = Seq(
    "express",
    "koa",
    "@koa",
    "koa-router",
    "fastify",
    "@nestjs",
    "connect",
    "polka",
    "restify",
    "router"
  )

  /** Exports of the server packages that make an application or a router. */
  private val Factories: Map[String, Set[String]] = Map(
    "express"      -> Set("Router"),
    "fastify"      -> Set("fastify", "Fastify"),
    "koa-router"   -> Set("Router"),
    "@koa/router"  -> Set("Router"),
    "restify"      -> Set("createServer"),
    "@nestjs/core" -> Set("NestFactory")
  )

  /** Packages whose default export makes an application or a router. */
  private val CalledModules =
      Set("express", "fastify", "koa", "koa-router", "@koa/router", "connect", "polka", "router")

  private val ApplicationTypes = Set(
    "Express",
    "Application",
    "Router",
    "IRouter",
    "Koa",
    "FastifyInstance",
    "INestApplication",
    "NestExpressApplication",
    "NestFastifyApplication"
  )

  /** What an application is called where it is a parameter without a type. */
  private val ApplicationNames = Set("app", "router", "server", "fastify")

  /** In a file of these, an `app` with a `use` method is a user interface. */
  private val UserInterfacePackages = Seq("vue", "react", "@angular/core", "svelte")

  private val RouteMethods = Set("get", "post", "put", "delete", "patch", "options", "head", "all")

  def applies(ctx: JsContext): Boolean = ctx.modules.uses(ServerPackages*)

  def run(ctx: JsContext): Unit =
    val registrations = ctx.cpg.call.name("use", "register", "apply").l ++
        ctx.cpg.call.nameExact(RouteMethods.toSeq*).l
    registrations.foreach { call =>
        registered(ctx, call).foreach(tagRegistration(ctx, _))
    }

  /** The arguments of `call` that it registers as middleware. */
  private def registered(ctx: JsContext, call: Call): List[Expression] =
    def arguments     = call.argument.argumentIndexGt(0).l.sortBy(_.argumentIndex)
    def onApplication = receiverOf(call).exists(isApplication(ctx, _, 4))
    callName(call) match
      // `consumer.apply(a, b)` in a Nest module's `configure`
      case "apply" =>
          if receiverOf(call).exists(isMiddlewareConsumer) then arguments else Nil
      case "register" => if onApplication then arguments.take(1) else Nil
      case "use"      => if onApplication then arguments else Nil
      // the path comes first, and a value read back (`app.get('view engine')`) is no route
      case _ => if arguments.size > 1 && onApplication then arguments.drop(1) else Nil

  private def isMiddlewareConsumer(receiver: Expression): Boolean =
      receiver match
        case id: Identifier =>
            id.method.parameter.nameExact(id.name).l.exists(p =>
                p.typeFullName.endsWith("MiddlewareConsumer") ||
                    p.code.contains("MiddlewareConsumer")
            )
        case _ => false

  private def isApplication(ctx: JsContext, value: Expression, depth: Int): Boolean =
      depth > 0 && (unwrap(value) match
        case id: Identifier =>
            isParameterApplication(ctx, id) || {
                // an imported application is assigned `require(...)` here
                JsShapes.importedValue(ctx, id).exists(isApplication(ctx, _, depth - 1)) || {
                    val assigned = JsIndexes.assignedValues(id.method, id.name)
                    if assigned.nonEmpty then assigned.exists(isApplication(ctx, _, depth - 1))
                    else
                      val origin = JsValues.origin(id)
                      origin.id() != id.id() && isApplication(ctx, origin, depth - 1)
                }
            }
        case c: Call if c.name == Operators.fieldAccess =>
            // `this.app`, assigned in the same file
            fieldBase(c).exists(_.code == "this") &&
            c.file.ast.isCall.nameExact(Operators.assignment)
                .filter(_.argumentOption(1).exists(_.code == c.code))
                .flatMap(_.argumentOption(2)).l.exists(isApplication(ctx, _, depth - 1))
        case c: Call if c.name == "<operator>.await" || c.name == Operators.cast =>
            c.argument.l.lastOption.exists(isApplication(ctx, _, depth - 1))
        case c: Call if !c.name.startsWith("<operator>") =>
            isFactory(ctx, c) ||
            // `app.use(a).use(b)` and `app.route('/x').get(c)` give the application back
            Set("use", "route", "register").contains(callName(c)) &&
            receiverOf(c).exists(isApplication(ctx, _, depth - 1))
        case b: Block =>
            constructed(ctx, b).exists(CalledModules.contains)
        case _ => false
      )

  private def isParameterApplication(ctx: JsContext, id: Identifier): Boolean =
    val file = id.method.filename
    id.refsTo.collectAll[Local].closureBindingId.isEmpty &&
    id.method.parameter.nameExact(id.name).l.exists { p =>
      val typeName = p.typeFullName.split(Array(':', '.', '/')).last
      ctx.modules.importsAny(file, ServerPackages) && ApplicationTypes.contains(typeName) ||
      ApplicationNames.contains(id.name) && !ctx.modules.importsAny(file, UserInterfacePackages)
    }

  /** `express()`, `require('express').Router()`, `NestFactory.create(AppModule)`. */
  private def isFactory(ctx: JsContext, call: Call): Boolean =
    val file = call.method.filename
    def required(e: Expression): Option[String] =
        unwrap(e) match
          case c: Call if c.name == "require" => c.argumentOption(1).flatMap(literalValue)
          case _                              => None
    def moduleOf(local: String): Option[String] =
        ctx.modules.resolve(file, local).filter(_.kind != ImportKind.Named).map(_.module)
    val calledModule = call.receiver.headOption.map(unwrap).flatMap {
        case id: Identifier => moduleOf(id.name)
        case c              => required(c)
    }
    calledModule.exists(CalledModules.contains) ||
    ctx.modules.resolve(file, call.name).exists(i =>
        i.kind == ImportKind.Named && Factories.get(i.module).exists(_.contains(i.imported))
    ) ||
    receiverOf(call).exists {
        case id: Identifier =>
            ctx.modules.resolve(file, id.name).exists { i =>
                // `express.Router()`, and `NestFactory.create()`
                if i.kind == ImportKind.Named then
                  i.imported == "NestFactory" && callName(call) == "create"
                else Factories.get(i.module).exists(_.contains(callName(call)))
            }
        case e => required(e).exists(m => Factories.get(m).exists(_.contains(callName(call))))
    }
  end isFactory

  /** The module of the constructor in `new Koa()`, which is a block around the constructor call. */
  private def constructed(ctx: JsContext, block: Block): Option[String] =
    val constructor = block.code.stripPrefix("new ").takeWhile(c =>
        c.isLetterOrDigit || c == '_' || c == '$'
    )
    Option.when(block.code.startsWith("new "))(constructor).flatMap(name =>
        ctx.modules.resolve(block.method.filename, name).map(_.module)
    )

  /** The elements of an array literal, or the value itself. */
  private def elements(value: Expression): List[Expression] =
      value match
        case b: Block if b.code.trim.startsWith("[") =>
            // `_tmp.push(element)` for each element
            b.astChildren.isCall.code("_tmp_\\d+[.]push\\((?s).*").l
                .flatMap(_.argument.argumentIndexGt(0).l)
        case c: Call if c.name == Operators.arrayInitializer => c.argument.l
        case id: Identifier =>
            JsIndexes.assignedValues(id.method, id.name) match
              case (b: Block) :: Nil if b.code.trim.startsWith("[") => elements(b)
              case _                                                => List(id)
        case other => List(other)

  /** Tags what `argument` names when a package made it, and the package objects handed to it as
    * options.
    */
  private def tagRegistration(ctx: JsContext, argument: Expression): Unit =
      elements(argument).foreach { element =>
        tagPackage(ctx, element)
        optionObjects(element).foreach(tagPackage(ctx, _))
      }

  private def tagPackage(ctx: JsContext, value: Expression): Unit =
      packageOfValue(ctx, value, 5).foreach { pkg =>
          ctx.tagger.tag(
            Iterator(value),
            (MIDDLEWARE +: ctx.project.bomPurls.getOrElse(pkg, Nil))*
          )
      }

  /** The variables given as properties of an options object to the call behind `value`, such as
    * `stream` in `requestLogger({ stream })`. A value that is computed there is a setting.
    */
  private def optionObjects(value: Expression): List[Identifier] =
    val call = value match
      case id: Identifier => JsValues.origin(id)
      case other          => unwrap(other)
    call match
      case c: Call if !c.name.startsWith("<operator>") =>
          c.argument.argumentIndexGt(0).l.flatMap {
              case b: Block if isObjectLiteral(b) =>
                  objectProperties(b).toList.flatMap(_.values).collect { case i: Identifier => i }
              case _ => Nil
          }
      case _ => Nil

  /** The npm package a value came out of, for a package the project depends on. */
  private def packageOfValue(ctx: JsContext, value: Expression, depth: Int): Option[String] =
    def dependency(pkg: String): Option[String] =
      val listed = ctx.project.dependencies
      Option.when(
        !JsModules.isNodeBuiltin(pkg) &&
            (listed.isEmpty && ctx.project.bomPurls.isEmpty ||
                listed.get(pkg).exists(!_.startsWith("workspace:")) ||
                ctx.project.bomPurls.contains(pkg))
      )(pkg)
    def bound(file: String, local: String): Option[String] =
        ctx.modules.resolve(file, local).flatMap(_.packageName).flatMap(dependency)
    if depth <= 0 then None
    else
      unwrap(value) match
        case id: Identifier =>
            bound(id.method.filename, id.name)
                // `import { upload } from './upload'`, made by a package in that module
                .orElse(JsShapes.importedValue(ctx, id).flatMap(packageOfValue(ctx, _, depth - 1)))
                .orElse {
                    val origin = JsValues.origin(id)
                    Option.when(origin.id() != id.id())(origin)
                        .flatMap(packageOfValue(ctx, _, depth - 1))
                }
        case c: Call if c.name == "require" =>
            c.argumentOption(1).flatMap(literalValue).flatMap(JsModules.packageOf)
                .flatMap(dependency)
        case c: Call if c.name == Operators.fieldAccess =>
            fieldBase(c).flatMap(packageOfValue(ctx, _, depth - 1))
        case c: Call if c.name.startsWith("<operator>") =>
            c.argument.l.iterator.map(packageOfValue(ctx, _, depth - 1)).collectFirst {
                case Some(p) => p
            }
        case c: Call =>
            receiverOf(c).flatMap(packageOfValue(ctx, _, depth - 1))
                .orElse(c.receiver.headOption.map(unwrap).flatMap {
                    case f: Call if f.name == Operators.fieldAccess => None
                    case callee => packageOfValue(ctx, callee, depth - 1)
                })
        case b: Block if b.code.startsWith("new ") =>
            val constructor = b.code.stripPrefix("new ").takeWhile(c =>
                c.isLetterOrDigit || c == '_' || c == '$'
            )
            bound(b.method.filename, constructor)
        case _ => None
    end if
  end packageOfValue
end MiddlewareRecognizer
