package io.appthreat.x2cpg.passes.frontend

import io.appthreat.x2cpg.passes.base.TypeDeclStubCreator
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, PropertyNames}
import io.shiftleft.passes.ForkJoinParallelCpgPass
import io.shiftleft.semanticcpg.language.*

import java.util.regex.Pattern

/** Using some basic heuristics, will try to resolve type full names from types found within the
  * CPG. Requires ImportPass as a pre-requisite.
  */
abstract class XInheritanceFullNamePass(cpg: Cpg) extends ForkJoinParallelCpgPass[TypeDecl](cpg):

  protected val pathSep: Char       = '.'
  protected val fileModuleSep: Char = ':'
  protected val moduleName: String
  protected val fileExt: String

  private val relativePathPattern = Pattern.compile("^[.]+/?.*")

  override def generateParts(): Array[TypeDecl] =
      cpg.typeDecl
          .filterNot(t => inheritsNothingOfInterest(t.inheritsFromTypeFullName))
          .toArray

  override def runOnPart(builder: DiffGraphBuilder, source: TypeDecl): Unit =
    val resolvedTypeDecls = resolveInheritedTypeFullName(source, builder)
    if resolvedTypeDecls.nonEmpty then
      val fullNames = resolvedTypeDecls.map(_.fullName)
      builder.setNodeProperty(source, PropertyNames.INHERITS_FROM_TYPE_FULL_NAME, fullNames)
      cpg.typ.fullNameExact(fullNames*).foreach(tgt =>
          builder.addEdge(source, tgt, EdgeTypes.INHERITS_FROM)
      )

  protected def inheritsNothingOfInterest(inheritedTypes: Seq[String]): Boolean =
      inheritedTypes == Seq("ANY") || inheritedTypes == Seq("object") || inheritedTypes.isEmpty

  private def extractTypeDeclFromNode(node: AstNode): Option[String] = node match
    case x: Call if x.isCallForImportOut.nonEmpty =>
        x.isCallForImportOut.importedEntity.map {
            case imp if relativePathPattern.matcher(imp).matches() =>
                imp.split(pathSep).toList match
                  case head :: next =>
                      (ImportStringHandling.normalisePath(head) +: next).mkString(
                        pathSep.toString
                      )
                  case Nil =>
                      ImportStringHandling.normalisePath(imp)
            case imp => imp
        }.headOption
    case x: TypeDecl => Option(x.fullName)
    case _           => None

  /** The qualified names a type declaration's file brings into scope: its imports and its own type
    * declarations.
    */
  protected def qualifiedNamesInScope(td: TypeDecl): List[String] =
    val callsOfInterest     = td.file.method.flatMap(_._callViaContainsOut)
    val typeDeclsOfInterest = td.file.typeDecl
    (callsOfInterest ++ typeDeclsOfInterest)
        .flatMap(extractTypeDeclFromNode)
        .filterNot(_.endsWith(moduleName))
        .l

  /** Stubs for inherited types that are imported from outside the CPG. */
  protected def externalTypeStubs(
    td: TypeDecl,
    inherited: Seq[String],
    qualifiedNames: List[String],
    builder: DiffGraphBuilder
  ): Seq[TypeDeclBase] =
      qualifiedNames
          .flatMap { qn =>
              inherited.find(t => ImportStringHandling.namesIntersect(qn, t, pathSep)) match
                case Some(path) => Option((qn, path))
                case None       => None
          }
          .map { case (qualifiedName, inheritedNames) =>
              xTypeFullName(qualifiedName, inheritedNames)
          }
          .map { case (name, fullName) => createTypeStub(name, fullName, builder) }

  protected def resolveInheritedTypeFullName(
    td: TypeDecl,
    builder: DiffGraphBuilder
  ): Seq[TypeDeclBase] =
    val qualifiedNamesInScope = this.qualifiedNamesInScope(td)
    val matchersInScope = qualifiedNamesInScope.map {
        case x if x.contains(pathSep) =>
            val splitName = x.split(pathSep)
            splitName.last
        case x => x
    }.distinct
    val validTypeDecls = cpg.typeDecl.nameExact(matchersInScope*).toList
    val filteredTypes =
        validTypeDecls.filter(vt => td.inheritsFromTypeFullName.contains(vt.name))
    if filteredTypes.isEmpty then
      // Usually in the case of inheriting external types
      externalTypeStubs(td, td.inheritsFromTypeFullName, qualifiedNamesInScope, builder)
    else
      filteredTypes
  end resolveInheritedTypeFullName

  protected def createTypeStub(
    name: String,
    fullName: String,
    builder: DiffGraphBuilder
  ): TypeDeclBase =
      cpg.typeDecl.fullNameExact(fullName).headOption match
        case Some(typeDecl) => typeDecl
        case None =>
            val typeDecl = TypeDeclStubCreator.createTypeDeclStub(name, fullName)
            builder.addNode(typeDecl)
            typeDecl

  /** Converts types in the form `foo.bar.Baz` to `foo/bar.js::program:Baz` and will result in a
    * tuple of name and full name.
    */
  protected def xTypeFullName(importedType: String, importedPath: String): (String, String) =
    val combinedPath = ImportStringHandling.combinedPath(importedType, importedPath, pathSep)
    combinedPath.split(pathSep).lastOption match
      case Some(tName) =>
          (
            tName,
            combinedPath
                .stripSuffix(s"$pathSep$tName")
                // file names in the graph use `/` on every platform
                .replace(pathSep, '/') +
                Seq(s"$fileExt$fileModuleSep$moduleName", tName).mkString(pathSep.toString)
          )
      case None => (combinedPath, combinedPath)
end XInheritanceFullNamePass

object ImportStringHandling:
  /** A relative import path without its `.`, `..` and empty segments, keeping the `..` segments
    * that lead out of the start: `./a//b/` is `a/b`, `a/../b` is `b`, `../..` stays. A specifier is
    * no file system path and may hold characters that one rejects, so only `/` is read.
    */
  def normalisePath(path: String): String =
      path.split('/').foldLeft(List.empty[String]) {
          case (kept, "" | ".")                       => kept
          case (last :: before, "..") if last != ".." => before
          case (kept, segment)                        => segment :: kept
      }.reverse.mkString("/")

  def namesIntersect(a: String, b: String, pathSep: Char = '.'): Boolean =
    val (as, bs, intersect) = splitAndIntersect(a, b, pathSep)
    intersect.nonEmpty && (as.endsWith(intersect) || bs.endsWith(intersect))

  private def splitAndIntersect(
    a: String,
    b: String,
    pathSep: Char = '.'
  ): (Seq[String], Seq[String], Seq[String]) =
    val as = a.split(pathSep).toIndexedSeq
    val bs = b.split(pathSep).toIndexedSeq
    (as, bs, as.intersect(bs))

  def combinedPath(importedType: String, importedPath: String, pathSep: Char = '.'): String =
    val (a, b) =
        if importedType.length > importedPath.length then
          (importedType, importedPath)
        else
          (importedPath, importedType)
    val (as, bs, intersect) = splitAndIntersect(a, b, pathSep)

    if a == importedPath then bs.diff(intersect).concat(as).mkString(pathSep.toString)
    else as.diff(intersect).concat(bs).mkString(pathSep.toString)
end ImportStringHandling
