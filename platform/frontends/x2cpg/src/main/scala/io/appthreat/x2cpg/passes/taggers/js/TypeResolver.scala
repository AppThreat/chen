package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

import JsShapes.*

/** Where a type comes from. `Unknown` is a name nothing in the graph accounts for: it says neither
  * that the project declares the type nor that a package does, so it decides nothing.
  */
enum JsTypeOrigin:
  case Package(packageName: String)
  case Project
  case Unknown

/** A type a value is known to have: the name its declaration or export gives it, and where it comes
  * from.
  */
final case class JsTypeRef(name: String, origin: JsTypeOrigin):
  def pkg: Option[String] = origin match
    case JsTypeOrigin.Package(p) => Some(p)
    case _                       => None

  def isProject: Boolean = origin == JsTypeOrigin.Project

  def isUnknown: Boolean = origin == JsTypeOrigin.Unknown

  def is(typeName: String, pkgPrefix: String): Boolean =
      name == typeName && pkg.exists(p => p == pkgPrefix || p.startsWith(s"$pkgPrefix/"))

/** The declared type of a value: a member, a parameter, or a local holding an Angular injection. A
  * type name is read the way the compiler reads it in its file: a declaration of that file, else
  * what an import binds, following the project's re-exports and type aliases to what they name.
  */
final class JsTypeResolver(ctx: JsContext):
  import JsTypeResolver.*

  private val cpg = ctx.cpg

  private lazy val programs: Map[String, List[Method]] =
      cpg.method.nameExact(":program").l.groupBy(_.filename)

  // project files by their path without the extension; a source file wins over its declaration file
  private lazy val filesByStem: Map[String, String] =
      programs.keys.toList.sortBy(f => (if f.endsWith(".d.ts") then 0 else 1, f))
          .map(f => stemOf(f) -> f).toMap

  // every trailing path of a project file: `app/lib/store` also answers for `lib/store`
  private lazy val stemSuffixes: Set[String] =
      filesByStem.keySet.flatMap(stem =>
          stem.split('/').tails.filter(_.nonEmpty).map(
            _.mkString("/")
          )
      )

  /** What each file declares under a type name: None for a class, interface or enum, the text of
    * the right-hand side for a type alias. The frontend gives an alias a second declaration named
    * after the aliased type, whose code is the alias statement: it declares nothing.
    */
  private lazy val declarations: Map[String, Map[String, Option[String]]] =
      cpg.typeDecl.isExternal(false).l
          .flatMap(td => declarationOf(td.name, td.code).map(d => (td.filename, td.name, d)))
          .groupBy(_._1)
          .view.mapValues(_.groupMap(_._2)(_._3).view.mapValues(_.minBy(_.getOrElse(""))).toMap)
          .toMap

  private val exportsByFile = mutable.HashMap.empty[String, Exports]
  private val memberCache   = mutable.HashMap.empty[String, Map[String, JsTypeRef]]

  /** A type name as written in a file, possibly qualified by a namespace import. */
  def named(file: String, typeName: String): JsTypeRef = lookup(file, typeName, Set.empty)

  /** The type of a declared value: its annotation as written in the file, else the type the
    * frontend recorded for it.
    */
  def declared(file: String, name: String, typeFullName: String, code: String): JsTypeRef =
    val annotated = annotationOf(name, code).map(typeExpression(file, _, Set.empty))
    annotated.filterNot(_.isUnknown).getOrElse(recorded(file, typeFullName))

  private def recorded(file: String, typeFullName: String): JsTypeRef =
    val base = typeFullName.takeWhile(_ != '<').trim
    if base.isEmpty || base.contains("<returnValue>") || base.endsWith("[]") then unknown(base)
    else if base.contains("::program") then
      val declaringFile = base.substring(0, base.indexOf("::program"))
      val name          = simpleTypeName(base.stripSuffix(":<init>"))
      if programs.contains(declaringFile) then lookup(declaringFile, name, Set.empty)
      else unknown(name)
    else
      val (module, name) = JsModules.splitEntity(base)
      if name == base || module == base then named(file, base)
      else if module == "__ecma" then unknown(name)
      else ofModule(file, module, name)

  /** A type the frontend names `<module>:<name>`. It writes a project module's specifier without
    * the leading `./`, so a project file of that path comes before a package of that name.
    */
  private def ofModule(file: String, module: String, name: String): JsTypeRef =
    val relative = if module.startsWith(".") then module else s"./$module"
    // a package the file imports by this very specifier
    JsModules.packageOf(module).filter(_ => ctx.modules.importsModule(file, module)) match
      case Some(p) => JsTypeRef(name, JsTypeOrigin.Package(p))
      case None =>
          projectFile(JsModules.resolveRelative(file, relative)) match
            case Some(target) => exported(target, name, Set.empty)
            case None =>
                JsModules.packageOf(module)
                    .filterNot(p =>
                        ctx.modules.importsModule(file, relative) ||
                            !ctx.modules.packages.contains(p) && stemSuffixes.contains(module)
                    )
                    .fold(unknown(name))(p => JsTypeRef(name, JsTypeOrigin.Package(p)))

  private def lookup(file: String, typeName: String, seen: Set[(String, String)]): JsTypeRef =
      if seen.contains(file -> typeName) || seen.size >= MaxHops then unknown(typeName)
      else
        val visited = seen + (file -> typeName)
        val dot     = typeName.indexOf('.')
        if dot > 0 then
          val member = typeName.substring(dot + 1)
          ctx.modules.resolve(file, typeName.take(dot))
              .filter(i => i.kind != ImportKind.Named && i.kind != ImportKind.SideEffect)
              .fold(unknown(member))(i => ofSpecifier(file, i.module, member, visited))
        else
          declarations.get(file).flatMap(_.get(typeName)) match
            case Some(None)      => JsTypeRef(typeName, JsTypeOrigin.Project)
            case Some(Some(rhs)) => typeExpression(file, rhs, visited)
            case None =>
                ctx.modules.resolve(file, typeName) match
                  case Some(i) if i.kind != ImportKind.Namespace =>
                      val name = if i.kind == ImportKind.Default then "default" else i.imported
                      i.packageName match
                        case Some(p) => JsTypeRef(i.imported, JsTypeOrigin.Package(p))
                        case None    => ofSpecifier(file, i.module, name, visited)
                  case _ => unknown(typeName)

  /** The type a module, as `file` names it, exports as `name`. */
  private def ofSpecifier(
    file: String,
    specifier: String,
    name: String,
    seen: Set[(String, String)]
  ): JsTypeRef =
    val module = ctx.modules.specifierFor(file, specifier)
    JsModules.packageOf(module) match
      case Some(p) => JsTypeRef(name, JsTypeOrigin.Package(p))
      case None if module.startsWith(".") =>
          projectFile(JsModules.resolveRelative(file, module))
              .fold(unknown(name))(exported(_, name, seen))
      case None => unknown(name)

  private def exported(file: String, name: String, seen: Set[(String, String)]): JsTypeRef =
    val key = file -> s"export $name"
    if seen.contains(key) || seen.size >= MaxHops then unknown(name)
    else
      val visited = seen + key
      val exports = exportsOf(file)
      exports.named.get(name) match
        case Some(Export.Local(local))           => lookup(file, local, visited)
        case Some(Export.From(specifier, other)) => ofSpecifier(file, specifier, other, visited)
        case None if declarations.get(file).exists(_.contains(name)) =>
            lookup(file, name, visited)
        case None =>
            val found = throughStars(file, name, visited)
            found.find(_.isProject).getOrElse {
                // a package's own exports are not in the graph: only a sole package can be meant
                found.filterNot(_.isUnknown).distinct match
                  case List(one) => one
                  case _         => unknown(name)
            }
  end exported

  /** What the `export *` statements of a file can mean by `name`. Each barrel they lead through is
    * opened once, so barrels that export each other cost no more than their number.
    */
  private def throughStars(
    file: String,
    name: String,
    seen: Set[(String, String)]
  ): List[JsTypeRef] =
    val opened = mutable.HashSet(file)
    val found  = mutable.ListBuffer.empty[JsTypeRef]
    def open(barrel: String): Unit =
        exportsOf(barrel).stars.foreach { written =>
          val module = ctx.modules.specifierFor(barrel, written)
          JsModules.packageOf(module) match
            case Some(p) => found += JsTypeRef(name, JsTypeOrigin.Package(p))
            case None if module.startsWith(".") =>
                projectFile(JsModules.resolveRelative(barrel, module))
                    .filter(opened.add)
                    .foreach { target =>
                        if exportsOf(target).named.contains(name) ||
                          declarations.get(target).exists(_.contains(name))
                        then found += exported(target, name, seen)
                        else open(target)
                    }
            case None =>
        }
    open(file)
    found.toList
  end throughStars

  /** A type as written: a name, possibly with type arguments, `import('m').Name`, a nullable union
    * of one of these, or an object or function type the project spells out.
    */
  private def typeExpression(file: String, text: String, seen: Set[(String, String)]): JsTypeRef =
    val written = Comment.replaceAllIn(text, " ").trim.stripSuffix(";").trim
        .stripPrefix("|").trim
    topLevelSplit(written, '|').map(_.trim).filterNot(EmptyTypes.contains) match
      case List(one) =>
          one match
            case ImportType(specifier, name) => ofSpecifier(file, specifier, name, seen)
            case NamedType(name, arguments)
                if arguments == null || topLevelSplit(one, '&').size == 1 && one.endsWith(">") =>
                lookup(file, name, seen)
            case _ if one.startsWith("{") && one.endsWith("}") => project(one)
            case _ if FunctionType.findPrefixOf(one).isDefined => project(one)
            case _                                             => unknown(one)
      case _ => unknown(written)

  private def exportsOf(file: String): Exports =
      exportsByFile.getOrElseUpdate(
        file, {
            val named = mutable.LinkedHashMap.empty[String, Export]
            val stars = mutable.ListBuffer.empty[String]
            // what each statement requires, by the local it binds the module to
            val requires = mutable.HashMap.empty[Long, Map[String, String]]
            def requiredBeside(assignment: Call, local: String): Option[String] =
              val statement = assignment.astParent
              requires.getOrElseUpdate(statement.id(), requiredIn(statement)).get(local)
            programs.getOrElse(file, Nil).iterator.flatMap(_.ast.isCall)
                .nameExact(Operators.assignment).l
                .sortBy(a => (a.lineNumber.map(_.intValue).getOrElse(0), a.code))
                .foreach { a =>
                    for
                      target <- a.argumentOption(1).collect { case c: Call => c }
                      name   <- exportedName(target)
                      value  <- a.argumentOption(2)
                    do
                      value match
                        case id: Identifier =>
                            // `export * from 'm'` is `exports.m = _m` beside `_m = require('m')`
                            requiredBeside(a, id.name).filter(_ => id.name == s"_$name") match
                              case Some(specifier) => stars += specifier
                              case None => named.getOrElseUpdate(name, Export.Local(id.name))
                        case c: Call if c.name == Operators.fieldAccess =>
                            for
                              base      <- fieldBase(c).collect { case i: Identifier => i }
                              other     <- fieldName(c)
                              specifier <- requiredBeside(a, base.name)
                            do named.getOrElseUpdate(name, Export.From(specifier, other))
                        case _ =>
                }
            Exports(named.toMap, stars.toList.distinct.sorted)
        }
      )

  private def exportedName(target: Call): Option[String] =
      target.argumentOption(1) match
        case Some(base: Identifier) if base.name == "exports" =>
            if target.name == Operators.fieldAccess then fieldName(target)
            else if target.name == Operators.indexAccess then
              target.argumentOption(2).map(_.code.replaceAll("[\"']", ""))
            else None
        case _ => None

  private def requiredIn(statement: AstNode): Map[String, String] =
      statement.astChildren.collectAll[Call].nameExact(Operators.assignment).l.flatMap { a =>
          (a.argumentOption(1), a.argumentOption(2)) match
            case (Some(id: Identifier), Some(c: Call)) if c.name == "require" =>
                c.argumentOption(1).map(m => id.name -> m.code.replaceAll("^[\"'`]|[\"'`]$", ""))
            case _ => None
      }.toMap

  private def projectFile(path: String): Option[String] =
    val target = path.stripPrefix("./")
    if programs.contains(target) then Some(target)
    else
      val stem = target.replaceFirst("\\.[cm]?jsx?$", "")
      filesByStem.get(stem).orElse(filesByStem.get(s"$stem/index"))

  /** The type of each member of a class: a constructor parameter property, a field initialised by
    * `inject(X)`, or a declared field. A later source wins unless it knows nothing.
    */
  def memberTypes(td: TypeDecl): Map[String, JsTypeRef] =
      memberCache.getOrElseUpdate(
        td.fullName, {
            val file = td.filename
            val ctor = classMethods(td).filter(_.name == "<init>")
            val fromParams = ctor.flatMap(params).map(p =>
                p.name -> declared(file, p.name, p.typeFullName, p.code)
            )
            val fromInject = ctor.flatMap(m => Iterator(m).assignment.l).flatMap { a =>
                (a.argumentOption(1), a.argumentOption(2).map(JsShapes.unwrap)) match
                  case (Some(fa: Call), Some(init: Call)) if fa.code.startsWith("this.") =>
                      fieldName(fa).flatMap(f =>
                          AngularRecognizer.injected(ctx, this, init).map(f -> _)
                      )
                  case _ => None
            }
            val fromMembers = td.member.l.map(m =>
                m.name -> declared(file, m.name, m.typeFullName, m.code)
            )
            (fromMembers ++ fromParams ++ fromInject).foldLeft(Map.empty[String, JsTypeRef]) {
                case (types, (name, t)) =>
                    if t.isUnknown && types.contains(name) then types else types.updated(name, t)
            }
        }
      )

  /** Through temporaries, casts and non-null assertions: `inject(Router)!`, `(x as Router)`. */
  private def unwrapAll(expr: Expression): Expression =
      JsShapes.unwrap(expr) match
        case c: Call if c.name == Operators.cast || c.name == "<operator>.notNullAssert" =>
            c.argument.l.lastOption.map(unwrapAll).getOrElse(expr)
        case other => other

  /** The type of `this.m`, of a parameter, or of an injected value. */
  def typeOf(expr: Expression): Option[JsTypeRef] =
      unwrapAll(expr) match
        case fa: Call if fa.name == Operators.fieldAccess =>
            (fieldBase(fa), fieldName(fa)) match
              case (Some(base: Identifier), Some(field)) if base.name == "this" =>
                  enclosingTypeDecl(fa.method).flatMap(td => memberTypes(td).get(field))
              case _ => None
        // `this` is no value of a declared type: a member called on it may hold a package's function
        case id: Identifier if id.name != "this" =>
            val file = id.method.filename
            id.method.parameter.nameExact(id.name).headOption
                .map(p => declared(file, p.name, p.typeFullName, p.code))
                .orElse(JsValues.origin(id) match
                  case init: Call => AngularRecognizer.injected(ctx, this, init)
                  case _          => None
                )
        // `inject(ActivatedRoute).snapshot.queryParamMap`, read straight off the injection
        case c: Call => AngularRecognizer.injected(ctx, this, c)
        case _       => None
end JsTypeResolver

object JsTypeResolver:

  /** How many imports, re-exports and aliases a type name is followed through. */
  private val MaxHops = 16

  private enum Export:
    case Local(name: String)
    case From(specifier: String, name: String)

  private final case class Exports(named: Map[String, Export], stars: List[String])

  private val EmptyTypes   = Set("", "null", "undefined", "never")
  private val Comment      = """(?s)/\*.*?\*/|//[^\n]*""".r
  private val ImportType   = """(?s)import\(\s*['"]([^'"]+)['"]\s*\)\.([\w$]+)\s*(?:<.*>)?""".r
  private val NamedType    = """(?s)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(<.*>)?""".r
  private val FunctionType = """(?s)(?:new\s*)?(?:<[^(]*>\s*)?\([^()]*\)\s*=>""".r

  private def unknown(name: String): JsTypeRef = JsTypeRef(name, JsTypeOrigin.Unknown)

  private def project(name: String): JsTypeRef = JsTypeRef(name, JsTypeOrigin.Project)

  private def stemOf(file: String): String =
      file.replaceFirst("(\\.d)?\\.[cm]?[jt]sx?$", "")

  /** The index where the type text starting at `from` ends: the first of `stops` outside every
    * bracket. The `>` of an arrow closes nothing.
    */
  private def endOfType(text: String, from: Int, stops: String): Int =
    var depth = 0
    var i     = from
    while i < text.length do
      val ch    = text.charAt(i)
      val arrow = ch == '=' && i + 1 < text.length && text.charAt(i + 1) == '>'
      if arrow then i += 1
      else if depth == 0 && stops.indexOf(ch) >= 0 then return i
      else if "<([{".indexOf(ch) >= 0 then depth += 1
      else if ">)]}".indexOf(ch) >= 0 then depth -= 1
      i += 1
    text.length

  private def topLevelSplit(text: String, separator: Char): List[String] =
    val parts = mutable.ListBuffer.empty[String]
    var from  = 0
    while from <= text.length do
      val end = endOfType(text, from, separator.toString)
      parts += text.substring(from, end)
      from = end + 1
    parts.toList

  private val Declaring = """(?<![\w$.])(?:class|interface|enum)\s+([A-Za-z_$][\w$]*)""".r
  private val Aliasing  = """^(?:export\s+)?(?:declare\s+)?type\s+([A-Za-z_$][\w$]*)""".r

  /** The declaration a type declaration's code makes under `name`: Some(None) for a class,
    * interface or enum, Some(Some(rhs)) for `type name = rhs`, None for anything else.
    */
  private def declarationOf(name: String, code: String): Option[Option[String]] =
    val head = code.takeWhile(_ != '{')
    if Declaring.findAllMatchIn(head).exists(m =>
          m.group(1) == name && !head.substring(0, m.start).contains('=')
      )
    then Some(None)
    else
      Aliasing.findPrefixMatchOf(code).filter(_.group(1) == name).flatMap { m =>
        var i = m.end
        while i < code.length && code.charAt(i).isWhitespace do i += 1
        if i < code.length && code.charAt(i) == '<' then i = endOfType(code, i + 1, ">") + 1
        while i < code.length && code.charAt(i).isWhitespace do i += 1
        Option.when(i < code.length && code.charAt(i) == '=')(Some(code.substring(i + 1)))
      }

  /** The type annotation `code` gives the value called `name`: `private cache?: Cache` -> `Cache`.
    * A colon inside an initialiser or an object is not one.
    */
  private def annotationOf(name: String, code: String): Option[String] =
      if !code.contains(':') || !code.contains(name) then None else annotationIn(name, code)

  private def annotationIn(name: String, code: String): Option[String] =
    val quoted = java.util.regex.Pattern.quote(name)
    s"(?<![\\w$$.])$quoted\\s*[?!]?\\s*:".r.findFirstMatchIn(code).filter { m =>
      // decorators take object arguments: what counts is what stands outside parentheses
      var outside = code.substring(0, m.start)
      while Parentheses.findFirstIn(outside).isDefined do
        outside = Parentheses.replaceAllIn(outside, "")
      !outside.exists("={(".contains(_))
    }.map(m => code.substring(m.end, endOfType(code, m.end, "=;,)")).trim).filter(_.nonEmpty)

  private val Parentheses = """\([^()]*\)""".r
end JsTypeResolver
