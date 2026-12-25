package io.appthreat.jssrc2cpg.passes

import io.appthreat.x2cpg.passes.taggers.js.{JsModules, JsPathAliases}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.util.concurrent.ConcurrentHashMap
import scala.collection.mutable

/** What a type name written in a file stands for, when that is a type of an npm package: the name
  * can be imported from the package (`lru-cache:LRUCache`), re-exported by project modules (`export
  * { LRUCache as Lru } from 'lru-cache'`), or be a type alias of either (`type Cache = LRUCache<K,
  * V>`). Each step is read in the file that writes it, with that file's imports.
  *
  * Project classes and interfaces are no result: recovery finds them by their own rules.
  *
  * The tables are built once from the graph. The answers are safe to ask from parallel tasks.
  */
class ProjectTypeNames(cpg: Cpg):

  import ProjectTypeNames.*

  private lazy val fileNames: Set[String] = cpg.file.name.toSet

  private lazy val pathAliases = JsPathAliases(cpg)

  private lazy val modules: Map[String, Module] =
    val imports = cpg.imports.l
        .flatMap { i =>
            for
              file   <- i.call.method.filename.headOption
              entity <- i.importedEntity
              alias  <- i.importedAs
            yield (file, alias, entity)
        }
        .groupBy(_._1)
    // `class Foo` and `type Foo` are declarations of a file, the functions and methods are not
    // type names but share their namespace with none
    val declarations = cpg.typeDecl.isExternal(false).l
        .filterNot(_.name == ":program")
        .groupBy(_.filename)
    cpg.method.nameExact(":program").l
        .sortBy(_.fullName)
        .map { program =>
          val file = program.filename
          val assignments = program._callViaContainsOut.nameExact(Operators.assignment).l
              .sortBy(c => (c.lineNumber.map(_.intValue), c.columnNumber.map(_.intValue)))
          val requires = assignments.flatMap { a =>
              a.argument.l match
                case List(target: Identifier, source: Call) if source.name == "require" =>
                    source.argument.isLiteral.code.headOption
                        .map(spec => target.name -> spec.drop(1).dropRight(1))
                case _ => None
          }.toMap
          val exports    = mutable.LinkedHashMap.empty[String, Export]
          val exportAlls = mutable.ListBuffer.empty[String]
          assignments.foreach { a =>
              a.argument.l match
                case List(target: Call, source: Expression) =>
                    exportedName(target).foreach { name =>
                        source match
                          case i: Identifier =>
                              requires.get(i.name) match
                                // `export * from './m'` is `exports.m = _m`
                                case Some(spec) if i.name == s"_$name" => exportAlls += spec
                                case Some(_)                           =>
                                case None => exports.update(name, Export.Local(i.name))
                          case c: Call if c.name == Operators.fieldAccess =>
                              c.argument.l match
                                case List(base: Identifier, member: FieldIdentifier) =>
                                    requires.get(base.name).foreach(spec =>
                                        exports.update(
                                          name,
                                          Export.From(spec, member.canonicalName)
                                        )
                                    )
                                case _ =>
                          case _ =>
                    }
                case _ =>
          }
          val bindings = imports.getOrElse(file, Nil).map((_, alias, entity) => alias -> entity)
              .sorted.toMap
          val declared = declarations.getOrElse(file, Nil).sortBy(_.fullName)
              .map(td => td.name -> aliasTarget(td)).toMap
          file -> Module(bindings, declared, exports.toMap, exportAlls.toList.distinct.sorted)
        }
        .toMap
  end modules

  private val resolved = new ConcurrentHashMap[(String, String), Option[String]]()

  /** The `package:Name` that `name`, written as a type in `file`, stands for. */
  def packageTypeOf(file: String, name: String): Option[String] =
    val key = (file, name)
    Option(resolved.get(key)).getOrElse {
        val result = lookup(file, name, mutable.HashSet.empty)
        resolved.put(key, result)
        result
    }

  private def lookup(
    file: String,
    name: String,
    seen: mutable.HashSet[(String, String)]
  ): Option[String] =
      if !seen.add(file -> name) then None
      else
        modules.get(file).flatMap { module =>
            module.declared.get(name) match
              case Some(target) => target.flatMap(lookup(file, _, seen))
              case None =>
                  module.imports.get(name).flatMap { entity =>
                    val specifier = ImportSpecifiers.modulePathOf(entity)
                    val imported  = entity.drop(specifier.length).stripPrefix(":")
                    // an entity without a bound name is a whole module (`require("x")`)
                    if imported.isEmpty then None
                    else fromModule(file, specifier, imported, seen)
                  }
        }

  /** What `name` of the module `specifier`, as written in `file`, stands for. */
  private def fromModule(
    file: String,
    specifier: String,
    name: String,
    seen: mutable.HashSet[(String, String)]
  ): Option[String] =
      projectFile(file, specifier) match
        case Some(target) => exported(target, name, seen)
        case None =>
            if name == "default" || pathAliases.resolve(file, specifier).isDefined then None
            else
              JavaScriptTypeRecovery.externalPackageOf(specifier).map(_ => s"$specifier:$name")

  /** What the export `name` of the project file `file` stands for. */
  private def exported(
    file: String,
    name: String,
    seen: mutable.HashSet[(String, String)]
  ): Option[String] =
      modules.get(file).flatMap { module =>
          module.exports.get(name) match
            case Some(Export.From(specifier, imported)) =>
                fromModule(file, specifier, imported, seen)
            case Some(Export.Local(local))              => lookup(file, local, seen)
            case None if module.declared.contains(name) => lookup(file, name, seen)
            case None                                   =>
                // the sources of `export * from` name different things, or the same one
                module.exportAlls.flatMap(projectFile(file, _)).flatMap(
                  exported(_, name, seen)
                ).distinct match
                  case List(single) => Some(single)
                  case _            => None
      }

  private val projectFiles = new ConcurrentHashMap[(String, String), Option[String]]()

  /** The project file a relative or aliased module specifier of `from` names. */
  private def projectFile(from: String, specifier: String): Option[String] =
    val key = (from, specifier)
    Option(projectFiles.get(key)).getOrElse {
        val path =
            if specifier.startsWith(".") then
              val directory = from.substring(0, math.max(from.lastIndexOf('/'), 0))
              normalise(s"$directory/$specifier")
            else pathAliases.resolve(from, specifier)
        val result = path.flatMap(candidates(_).find(fileNames.contains))
        projectFiles.put(key, result)
        result
    }
end ProjectTypeNames

object ProjectTypeNames:

  private enum Export:
    case Local(name: String)
    case From(specifier: String, name: String)

  private case class Module(
    imports: Map[String, String],
    /** The declared types: the name an alias stands for, None for a class or interface. */
    declared: Map[String, Option[String]],
    exports: Map[String, Export],
    exportAlls: List[String]
  )

  private val AliasCode = "(?s)^(export\\s+)?(declare\\s+)?(opaque\\s+)?type\\s.*"

  private val Extensions =
      List(".ts", ".tsx", ".js", ".jsx", ".d.ts", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte")

  private val ScriptExtension = "\\.[cm]?jsx?$"

  private def aliasTarget(td: TypeDecl): Option[String] =
      if td.code.matches(AliasCode) then td.aliasTypeFullName else None

  private def exportedName(target: Call): Option[String] =
      target.argument.l match
        case List(base: Expression, key: Expression)
            if base.code == "exports" || base.code == "module.exports" =>
            key match
              case f: FieldIdentifier => Some(f.canonicalName)
              case l: Literal         => Some(l.code.drop(1).dropRight(1))
              case _                  => None
        case _ => None

  private def normalise(path: String): Option[String] =
    val parts = mutable.ListBuffer.empty[String]
    val ok = path.split('/').forall {
        case "" | "." => true
        case ".."     => parts.nonEmpty && { parts.dropRightInPlace(1); true }
        case part =>
            parts += part
            true
    }
    Option.when(ok)(parts.mkString("/"))

  private def candidates(path: String): List[String] =
    val stripped = path.replaceFirst(ScriptExtension, "")
    val bases    = List(path, stripped).distinct
    path :: bases.flatMap(base => Extensions.map(base + _)) :::
        Extensions.map(extension => s"$path/index$extension")
end ProjectTypeNames
