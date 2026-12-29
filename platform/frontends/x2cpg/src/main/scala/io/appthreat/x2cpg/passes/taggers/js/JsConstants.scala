package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.annotation.tailrec

import JsShapes.*

/** Which values the code names itself: the constants a check can compare a value with, the lists a
  * value can be looked up in, and the patterns that admit a whole string.
  *
  * Every answer errs towards "not constant". A value wrongly taken for a constant hides a flow.
  */
object JsConstants:

  /** What of a value has to be constant. */
  enum Part:
    /** a single value, compared with `===` */
    case Value

    /** a collection whose elements (and, for a Map, values) are all constant */
    case Elements

    /** a collection whose keys are constant, whatever it maps them to */
    case Keys

  private val MaxDepth = 16

  private val Mutators = Set("push", "unshift", "splice", "add", "set", "fill", "copyWithin")

  /** What a subtree assigns to plain names, and the member paths it changes in place. */
  private final case class Writes(assigned: Map[String, List[Expression]], mutated: Set[String])

  def isConstantCollection(ctx: JsContext, e: Expression, part: Part): Boolean =
      collection(ctx, stripCasts(e), part, MaxDepth)

  /** Whether a plain name read in `method` stands for a value the code fixes. A `SCREAMING_CASE`
    * name that nothing in sight assigns (a global, an ambient declaration) is taken at its word.
    */
  def isConstantName(
    ctx: JsContext,
    name: String,
    method: Method,
    part: Part,
    depth: Int = MaxDepth
  ): Boolean =
      depth > 0 && (binding(ctx, name, method) match
        // a parameter is whatever the caller passes
        case Some(None) => false
        case Some(Some(scope)) =>
            val writes = writesIn(ctx, scope)
            (part == Part.Value || !writes.mutated.contains(name)) &&
            !(isModuleScope(scope) && part != Part.Value && changedByImporter(ctx, scope, name)) &&
            writes.assigned(name).forall(v => definition(ctx, v, part, depth - 1))
        case None =>
            isScreamingCase(name) || ctx.cpg.typeDecl.nameExact(name).code.l
                .exists(_.matches("(?s)^(export\\s+)?(declare\\s+)?(const\\s+)?enum\\b.*"))
      )

  /** The method that binds `name` as seen from `method`: `Some(None)` for a parameter, the scope
    * holding its assignments, or `None` where no enclosing method does either.
    */
  @tailrec
  private def binding(ctx: JsContext, name: String, method: Method): Option[Option[Method]] =
      if method.parameter.nameExact(name).nonEmpty then Some(None)
      else if JsIndexes.assignedValues(method, name).nonEmpty then Some(Some(method))
      else
        enclosing(method) match
          case Some(outer) => binding(ctx, name, outer)
          case None        => None

  private def enclosing(m: Method): Option[Method] =
      Iterator.iterate(m._astIn.nextOption())(_.flatMap(_._astIn.nextOption()))
          .takeWhile(_.isDefined).flatten.collectFirst { case outer: Method => outer }

  private def isModuleScope(m: Method): Boolean = m.name == ":program"

  private def writesIn(ctx: JsContext, scope: Method): Writes =
      ctx.memo(s"writes:${scope.id()}") {
          val calls       = scope.ast.isCall.l
          val assignments = calls.filter(c => isAssignment(c.name))
          val assigned = assignments.flatMap { a =>
              (a.argumentOption(1), a.argumentOption(2)) match
                case (Some(t: Identifier), Some(v)) => Some(t.name -> v)
                case _                              => None
          }.groupMap(_._1)(_._2)
          // `list.push(x)`, `list[0] = x`, `map.k = x`, `Object.assign(map, x)`
          val byMethod = calls.filter(c => Mutators.contains(callName(c)))
              .flatMap(c => receiverOf(c).flatMap(memberPath))
          val byWrite = assignments.flatMap(_.argumentOption(1)).collect {
              case t: Call
                  if t.name == Operators.fieldAccess || t.name == Operators.indexAccess =>
                  t.argumentOption(1).flatMap(memberPath)
          }.flatten
          val byHelper = calls.filter { c =>
              Set("assign", "defineProperty", "defineProperties", "set").contains(callName(c)) &&
              (c.code.startsWith("Object.") || c.code.startsWith("Reflect."))
          }.flatMap(_.argumentOption(1).flatMap(memberPath))
          Writes(assigned, (byMethod ++ byWrite ++ byHelper).map(_.mkString(".")).toSet)
      }

  /** Whether a file that imports `name` from the file of `program` changes it. */
  private def changedByImporter(ctx: JsContext, program: Method, name: String): Boolean =
      importers(ctx).getOrElse(program.id(), Nil).exists { imp =>
          programOf(ctx, imp.file).exists { importer =>
            val mutated = writesIn(ctx, importer).mutated
            (imp.imported == name && mutated.contains(imp.local)) ||
            mutated.contains(s"${imp.local}.$name")
          }
      }

  /** The imports of the project's own modules, by the module they name. */
  private def importers(ctx: JsContext): Map[Long, Seq[JsImport]] =
      ctx.memo("importers")(
        ctx.modules.imports.filter(_.module.startsWith("."))
            .flatMap(imp => moduleProgram(ctx, imp.file, imp.module).map(_.id() -> imp))
            .groupMap(_._1)(_._2)
      )

  private def programs(ctx: JsContext): Map[String, Method] =
      ctx.memo("programs")(
        ctx.cpg.method.nameExact(":program").l.map(m => m.filename -> m).toMap
      )

  private def programOf(ctx: JsContext, file: String): Option[Method] = programs(ctx).get(file)

  private def moduleProgram(ctx: JsContext, from: String, module: String): Option[Method] =
    val all  = programs(ctx)
    val path = JsModules.resolveRelative(from, module)
    JsModules.moduleFile(path, all.contains).flatMap(all.get)

  /** Whether the value `v`, assigned somewhere, keeps `part` constant. */
  private def definition(ctx: JsContext, v: Expression, part: Part, depth: Int): Boolean =
      importedName(ctx, v) match
        case Some((program, name)) => isConstantName(ctx, name, program, part, depth)
        case None =>
            if part == Part.Value then constant(ctx, stripCasts(v), depth)
            else collection(ctx, stripCasts(v), part, depth)

  /** `require("./lists").NAME`, which is also what `import { NAME } from "./lists"` lowers to: the
    * module of the project and the name it exports.
    */
  private def importedName(ctx: JsContext, v: Expression): Option[(Method, String)] =
      v match
        case fa: Call if fa.name == Operators.fieldAccess =>
            (fieldBase(fa), fieldName(fa)) match
              case (Some(require: Call), Some(name)) if require.name == "require" =>
                  require.argument.filter(_.argumentIndex == 1).headOption.flatMap(literalValue)
                      .filter(_.startsWith("."))
                      .flatMap(moduleProgram(ctx, require.method.filename, _))
                      .filter(p => writesIn(ctx, p).assigned.contains(name))
                      .map(_ -> name)
              case _ => None
        case _ => None

  /** A value the code spells out, or configuration: nothing a request can choose. */
  private def constant(ctx: JsContext, e: Expression, depth: Int): Boolean =
      depth > 0 && (e match
        case _: Literal => true
        case id: Identifier =>
            Set("undefined", "NaN", "Infinity").contains(id.name) ||
            isConstantName(ctx, id.name, id.method, Part.Value, depth - 1)
        case b: Block => collection(ctx, b, Part.Elements, depth - 1)
        case c: Call if c.name == Operators.fieldAccess =>
            val path  = memberPath(c)
            val owner = Set("location", "window", "self", "globalThis", "document")
            path.exists(p =>
                p.head == "process" ||
                    (Set("origin", "host", "hostname").contains(p.last) &&
                        p.init.forall(owner.contains))
            ) || c.code.startsWith("import.meta.env.") ||
            // a member of an enum, or of a constant object
            fieldBase(c).exists(b => collection(ctx, b, Part.Elements, depth - 1))
        case c: Call if c.name == Operators.cast => constant(ctx, stripCasts(c), depth - 1)
        case c: Call if c.name.startsWith("<operator>.") && c.name != Operators.indexAccess =>
            c.argument.forall(constant(ctx, _, depth - 1))
        case c: Call if c.name == "freeze" =>
            c.argument.filter(_.argumentIndex == 1).forall(constant(ctx, _, depth - 1))
        case _ => false
      )

  /** An array, Set, Map or object the code spells out, a name for one, or `Object.keys` and the
    * like over one.
    */
  private def collection(ctx: JsContext, e: Expression, part: Part, depth: Int): Boolean =
      depth > 0 && (e match
        case id: Identifier if !id.name.startsWith("_tmp_") =>
            isConstantName(ctx, id.name, id.method, part, depth - 1)
        case b: Block => literalCollection(ctx, b, part, depth - 1)
        case c: Call if c.name == Operators.cast =>
            collection(ctx, stripCasts(c), part, depth - 1)
        // a call of a static builtin has no receiver
        case c: Call if c.code.startsWith("Object.") =>
            val of = c.argument.filter(_.argumentIndex == 1).headOption.map(stripCasts)
            val wanted = callName(c) match
              case "freeze"             => Some(part)
              case "keys"               => Some(Part.Keys)
              case "values" | "entries" => Some(Part.Elements)
              case _                    => None
            wanted.exists(w => of.exists(collection(ctx, _, w, depth - 1)))
        case _ => false
      )

  private def literalCollection(ctx: JsContext, b: Block, part: Part, depth: Int): Boolean =
    val code                      = b.code.trim
    def all(es: List[Expression]) = es.forall(e => element(ctx, e, depth))
    if code.startsWith("[") then
      pushed(b).forall {
          case spread: Call if spread.name == "<operator>.spread" =>
              spread.argument.l.forall(collection(ctx, _, Part.Elements, depth - 1))
          case e => element(ctx, e, depth)
      }
    else if code.startsWith("{") then
      // a computed key (`[name]: 1`) is lowered like a written one, so only the code tells
      !code.matches("(?s).*\\[[^\\[\\]]*\\]\\s*:.*") && b.astChildren.isCall.l.forall { c =>
          c.name match
            case Operators.assignment =>
                part == Part.Keys || all(c.argument.filter(_.argumentIndex == 2).l)
            case "<operator>.spread" =>
                c.argument.filter(_.argumentIndex == 2).l
                    .forall(collection(ctx, _, part, depth - 1))
            case _ => false
      }
    else if code.matches("(?s)^new\\s+(Set|WeakSet|Map)\\b.*") then
      val contents = b.astChildren.isCall.nameExact("<operator>.new").l
          .flatMap(_.argument.filter(_.argumentIndex >= 1).l)
      if code.matches("(?s)^new\\s+Map\\b.*") then
        contents.forall {
            case entries: Block if entries.code.trim.startsWith("[") =>
                pushed(entries).forall {
                    case entry: Block if entry.code.trim.startsWith("[") =>
                        if part == Part.Keys then all(pushed(entry).take(1))
                        else all(pushed(entry))
                    case _ => false
                }
            case _ => false
        }
      else contents.forall(collection(ctx, _, Part.Elements, depth - 1))
    else false
    end if
  end literalCollection

  private def element(ctx: JsContext, e: Expression, depth: Int): Boolean =
      constant(ctx, stripCasts(e), depth - 1)

  /** The elements of an array literal, which is lowered to a `push` of each on a temporary. */
  private def pushed(array: Block): List[Expression] =
      array.astChildren.isCall.filterNot(_.name == Operators.assignment).l
          .flatMap(_.argument.filter(_.argumentIndex == 1).l)

  def isScreamingCase(name: String): Boolean =
      name.length > 1 && name.exists(_.isLetter) &&
          name.forall(ch => ch.isUpper || ch.isDigit || ch == '_')

  /** `x as T`, `x satisfies T`, `x!`: the value itself. */
  def stripCasts(e: Expression): Expression =
      e match
        case c: Call if c.name == Operators.cast =>
            c.argument.l.lastOption.map(stripCasts).getOrElse(e)
        case other => other

  /** A regular expression literal (`/^\w+$/i`) that admits only whole strings of a bounded form. */
  def isAnchoredPattern(literal: String): Boolean =
    val end = literal.lastIndexOf('/')
    literal.startsWith("/") && end > 0 &&
    anchored(literal.substring(1, end), literal.substring(end + 1))

  /** Whether a pattern matches a string only from its start to its end. Not so with the `m` flag,
    * where `^` and `$` stand for the ends of a line; with an alternative that lacks an anchor
    * (`^a|b$`); or with `.*` or `.+`, which let any text through.
    */
  def anchored(pattern: String, flags: String): Boolean =
    val alternatives = scala.collection.mutable.ListBuffer.empty[(Int, Int)]
    var from         = 0
    var depth        = 0
    var inClass      = false
    var escaped      = false
    var anyAt        = -1
    var unbounded    = false
    var lastDollar   = Set.empty[Int]
    pattern.indices.foreach { i =>
      val ch = pattern.charAt(i)
      if escaped then escaped = false
      else if ch == '\\' then escaped = true
      else if inClass then
        if ch == ']' then
          inClass = false
          val cls = pattern.substring(pattern.lastIndexOf('[', i), i + 1)
          if Set("[\\s\\S]", "[\\S\\s]", "[^]", "[\\d\\D]", "[\\w\\W]").contains(cls) then
            anyAt = i
      else
        ch match
          case '['                                  => inClass = true
          case '('                                  => depth += 1
          case ')'                                  => depth -= 1
          case '|' if depth == 0                    => alternatives += ((from, i)); from = i + 1
          case '.'                                  => anyAt = i
          case '$'                                  => lastDollar += i
          case '*' | '+' if anyAt == i - 1 && i > 0 => unbounded = true
          case '{'
              if anyAt == i - 1 && i > 0 && pattern.indexOf('}', i) > i &&
                  pattern.substring(i, pattern.indexOf('}', i)).endsWith(",") =>
              unbounded = true
          case _ =>
      end if
    }
    alternatives += ((from, pattern.length))
    !flags.contains('m') && !unbounded && alternatives.forall { (start, stop) =>
        stop > start && pattern.charAt(start) == '^' && lastDollar.contains(stop - 1)
    }
  end anchored
end JsConstants
