package io.appthreat.jssrc2cpg.passes

import io.appthreat.x2cpg.passes.taggers.js.{JsExport, JsExports, JsModules, JsPathAliases}
import io.shiftleft.codepropertygraph.Cpg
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

  private val moduleExports = JsExports(cpg)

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
    moduleExports.files.iterator.map { file =>
      val bindings = imports.getOrElse(file, Nil).map((_, alias, entity) => alias -> entity)
          .sorted.toMap
      val declared = declarations.getOrElse(file, Nil).sortBy(_.fullName)
          .map(td => td.name -> aliasTarget(td)).toMap
      file -> Module(bindings, declared)
    }.toMap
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
      // barrels may export each other
      if !seen.add(file -> s"export $name") then None
      else
        val exports = moduleExports.of(file)
        exports.named.get(name) match
          case Some(JsExport.From(specifier, imported)) =>
              fromModule(file, specifier, imported, seen)
          case Some(JsExport.Local(local)) => lookup(file, local, seen)
          case None if modules.get(file).exists(_.declared.contains(name)) =>
              lookup(file, name, seen)
          case None =>
              // the sources of `export * from` name different things, or the same one
              exports.stars.flatMap(projectFile(file, _)).flatMap(exported(_, name, seen))
                  .distinct match
                case List(single) => Some(single)
                case _            => None

  /** The project file a relative or aliased module specifier of `from` names. */
  private def projectFile(from: String, specifier: String): Option[String] =
    val path =
        if specifier.startsWith(".") then Some(JsModules.resolveRelative(from, specifier))
        else pathAliases.resolve(from, specifier)
    path.flatMap(moduleExports.fileOf)
end ProjectTypeNames

object ProjectTypeNames:

  private case class Module(
    imports: Map[String, String],
    /** The declared types: the name an alias stands for, None for a class or interface. */
    declared: Map[String, Option[String]]
  )

  private val AliasCode = "(?s)^(export\\s+)?(declare\\s+)?(opaque\\s+)?type\\s.*"

  private def aliasTarget(td: TypeDecl): Option[String] =
      if td.code.matches(AliasCode) then td.aliasTypeFullName else None
