package io.appthreat.x2cpg.passes.taggers.js

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.util.concurrent.ConcurrentHashMap
import scala.collection.mutable

/** What a file exports under one name: a name of the file itself, or a name it passes on from a
  * module (`export { LRUCache as Lru } from 'lru-cache'`).
  */
enum JsExport:
  case Local(name: String)
  case From(specifier: String, name: String)

/** The exports of a file by name, and the modules it passes on whole (`export * from './m'`). */
final case class JsFileExports(named: Map[String, JsExport], stars: List[String])

/** The files of a project as modules: which file a path names, and what each file exports, read
  * from the `exports.x = ...` assignments an ESM export is lowered to. Safe to ask from parallel
  * tasks.
  */
final class JsExports(cpg: Cpg):

  private lazy val programs: Map[String, List[Method]] =
      cpg.method.nameExact(":program").l.groupBy(_.filename)

  // by path without the extension; a source file wins over its declaration file
  private lazy val filesByStem: Map[String, String] =
      files.toList.sortBy(f => (if f.endsWith(".d.ts") then 0 else 1, f))
          .map(f => JsExports.stemOf(f) -> f).toMap

  private val memo = new ConcurrentHashMap[String, JsFileExports]()

  /** The names of the files that have code. */
  def files: Set[String] = programs.keySet

  /** Every project path without its extension. */
  def stems: Set[String] = filesByStem.keySet

  /** The file a resolved module path names: the file itself, the path without its extension, or the
    * `index` file of a directory.
    */
  def fileOf(path: String): Option[String] =
    val target = path.stripPrefix("./")
    if programs.contains(target) then Some(target)
    else
      val stem = target.replaceFirst("\\.[cm]?jsx?$", "")
      filesByStem.get(stem).orElse(filesByStem.get(s"$stem/index"))

  def of(file: String): JsFileExports =
      memo.computeIfAbsent(file, f => read(programs.getOrElse(f, Nil)))

  private def read(program: List[Method]): JsFileExports =
    val named = mutable.HashMap.empty[String, JsExport]
    val stars = mutable.ListBuffer.empty[String]
    // two statements may bind different modules to one local, so each is read by itself
    val required = mutable.HashMap.empty[Long, Map[String, String]]
    def specifierBeside(assignment: Call, local: String): Option[String] =
      val statement = assignment.astParent
      required.getOrElseUpdate(statement.id(), requiredIn(statement)).get(local)
    val assignments = program.flatMap(_._callViaContainsOut)
        .filter(_.name == Operators.assignment)
        .sortBy(a =>
            (a.lineNumber.fold(0)(_.intValue), a.columnNumber.fold(0)(_.intValue), a.code)
        )
    for
      assignment <- assignments
      target     <- assignment.argumentOption(1).collect { case c: Call => c }
      name       <- JsExports.exportedName(target)
      value      <- assignment.argumentOption(2)
    do
      value match
        case id: Identifier =>
            // `export * from 'm'` is `exports.m = _m` beside `_m = require('m')`
            specifierBeside(assignment, id.name).filter(_ => id.name == s"_$name") match
              case Some(specifier) => stars += specifier
              case None            => named.update(name, JsExport.Local(id.name))
        case read: Call if read.name == Operators.fieldAccess =>
            for
              base      <- JsShapes.fieldBase(read).collect { case i: Identifier => i }
              imported  <- JsShapes.fieldName(read)
              specifier <- specifierBeside(assignment, base.name)
            do named.update(name, JsExport.From(specifier, imported))
        case _ =>
    end for
    JsFileExports(named.toMap, stars.toList.distinct.sorted)
  end read

  /** The modules a statement requires, by the local it binds each to. */
  private def requiredIn(statement: AstNode): Map[String, String] =
      statement.astChildren.collectAll[Call].nameExact(Operators.assignment).l.flatMap { a =>
          (a.argumentOption(1), a.argumentOption(2)) match
            case (Some(id: Identifier), Some(c: Call)) if c.name == "require" =>
                c.argumentOption(1).map(m => id.name -> JsExports.unquoted(m.code))
            case _ => None
      }.toMap
end JsExports

object JsExports:

  private def stemOf(file: String): String =
      file.replaceFirst("(\\.d)?\\.[cm]?[jt]sx?$", "")

  private def unquoted(code: String): String = code.replaceAll("^[\"'`]|[\"'`]$", "")

  private def exportedName(target: Call): Option[String] =
      target.argumentOption(1).filter(b => b.code == "exports" || b.code == "module.exports")
          .flatMap(_ =>
              if target.name == Operators.fieldAccess then JsShapes.fieldName(target)
              else if target.name == Operators.indexAccess then
                target.argumentOption(2).collect { case l: Literal => unquoted(l.code) }
              else None
          )
