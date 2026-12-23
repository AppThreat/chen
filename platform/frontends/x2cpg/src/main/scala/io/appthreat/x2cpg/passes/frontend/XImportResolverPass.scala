package io.appthreat.x2cpg.passes.frontend

import io.appthreat.x2cpg.passes.frontend.ImportsPass.ResolvedImport
import io.appthreat.x2cpg.passes.frontend.ImportsPass.ResolvedImport.*
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{Call, Import, Tag}
import io.shiftleft.passes.ConcurrentWriterCpgPass
import io.shiftleft.semanticcpg.language.*
import org.slf4j.{Logger, LoggerFactory}

import java.io.File as JFile

abstract class XImportResolverPass(cpg: Cpg) extends ConcurrentWriterCpgPass[Import](cpg):

  protected val logger: Logger   = LoggerFactory.getLogger(this.getClass)
  protected val codeRoot: String = cpg.metaData.root.headOption.getOrElse(JFile.separator)

  override def generateParts(): Array[Import] = cpg.imports.toArray

  override def runOnPart(builder: DiffGraphBuilder, part: Import): Unit = for
    call <- part.call
    fileName = call.file.name.headOption.getOrElse("<unknown>").stripPrefix(codeRoot)
    importedAs     <- part.importedAs
    importedEntity <- part.importedEntity
  do
    optionalResolveImport(fileName, call, importedEntity, importedAs, builder)

  /** Resolve a single import.
    *
    * '''`importedEntity` format contract.''' Implementations must cope with both shapes the
    * frontends emit:
    *   - the '''bare specifier''', produced by `require(...)`-style imports and by side-effect-only
    *     ESM imports (e.g. `require('vue')` / `import 'vue'` → `"vue"`, `require('./bar')` →
    *     `"./bar"`); and
    *   - the '''`"<package>:<name>"`''' shape, produced by ESM imports with specifiers (e.g.
    *     `import Vue from 'vue'` → `"vue:Vue"`, `import { useRoute } from 'vue-router'` →
    *     `"vue-router:useRoute"`, `import * as Vue from 'vue'` → `"vue:Vue"`, scoped `import { ref
    *     } from '@vue/composition-api'` → `"@vue/composition-api:ref"`).
    *
    * To recover just the package/module, strip the ESM name suffix at the first colon whose tail is
    * an identifier (letters of any script, `_` and `$`); a colon whose tail continues with a
    * separator belongs to the path, as in a `file:///abs/x.js` URL or a `C:/dir/x.js` drive path.
    * The query (`?…`) and the fragment (`#…`) that loaders read after the path are no part of it,
    * while a leading `#` names a subpath of the package's own `imports` field. jssrc2cpg keeps this
    * reading in `ImportSpecifiers.modulePathOf`; other frontends write it inline. Relative
    * specifiers begin with `.` / `./`.
    */
  protected def optionalResolveImport(
    fileName: String,
    importCall: Call,
    importedEntity: String,
    importedAs: String,
    diffGraph: DiffGraphBuilder
  ): Unit

  protected def resolvedImportToTag(
    x: ResolvedImport,
    importCall: Call,
    diffGraph: DiffGraphBuilder
  ): Unit =
      importCall.start.newTagNodePair(x.label, x.serialize).store()(using diffGraph)
end XImportResolverPass

object ImportsPass:

  sealed trait ResolvedImport:
    def label: String

    def serialize: String

  implicit class TagToResolvedImportExt(traversal: Iterator[Tag]):
    def toResolvedImport: Iterator[ResolvedImport] =
        traversal.flatMap(ResolvedImport.tagToResolvedImport)

  object ResolvedImport:

    val RESOLVED_METHOD    = "RESOLVED_METHOD"
    val RESOLVED_TYPE_DECL = "RESOLVED_TYPE_DECL"
    val RESOLVED_MEMBER    = "RESOLVED_MEMBER"
    val UNKNOWN_METHOD     = "UNKNOWN_METHOD"
    val UNKNOWN_TYPE_DECL  = "UNKNOWN_TYPE_DECL"
    val UNKNOWN_IMPORT     = "UNKNOWN_IMPORT"

    val OPT_FULL_NAME = "FULL_NAME"
    val OPT_ALIAS     = "ALIAS"
    val OPT_RECEIVER  = "RECEIVER"
    val OPT_BASE_PATH = "BASE_PATH"
    val OPT_NAME      = "NAME"

    /** The import a tag records, or None for another tag or a value of another shape. */
    def tagToResolvedImport(tag: Tag): Option[ResolvedImport] =
        tag.name match
          case RESOLVED_METHOD =>
              methodOptions(tag.value).map(ResolvedMethod(_, _, _))
          case RESOLVED_TYPE_DECL => Some(ResolvedTypeDecl(tag.value))
          case RESOLVED_MEMBER =>
              keyedValues(tag.value, OPT_BASE_PATH, OPT_NAME).map(ResolvedMember(_, _))
          case UNKNOWN_METHOD =>
              methodOptions(tag.value).map(UnknownMethod(_, _, _))
          case UNKNOWN_TYPE_DECL => Some(UnknownTypeDecl(tag.value))
          case UNKNOWN_IMPORT    => Some(UnknownImport(tag.value))
          case _                 => None

    /** The two values of `<first>,<value>,<second>,<value>`. A value may hold commas, as an import
      * specifier can, so the text is split at the last `,<second>,` and nowhere else.
      */
    private def keyedValues(x: String, first: String, second: String): Option[(String, String)] =
      val start     = s"$first,"
      val separator = s",$second,"
      val at        = x.lastIndexOf(separator)
      Option.when(x.startsWith(start) && at >= start.length)(
        (x.substring(start.length, at), x.substring(at + separator.length))
      )

    /** Full name, alias and receiver of a method import. */
    private def methodOptions(x: String): Option[(String, String, Option[String])] =
        keyedValues(x, OPT_FULL_NAME, OPT_ALIAS).map { (fullName, rest) =>
          val separator = s",$OPT_RECEIVER,"
          rest.indexOf(separator) match
            case -1 => (fullName, rest, None)
            case at => (fullName, rest.take(at), Some(rest.substring(at + separator.length)))
        }
  end ResolvedImport

  case class ResolvedMethod(
    fullName: String,
    alias: String,
    receiver: Option[String] = None,
    override val label: String = RESOLVED_METHOD
  ) extends ResolvedImport:
    override def serialize: String =
        s"$OPT_FULL_NAME,$fullName,$OPT_ALIAS,$alias" + receiver.map(r =>
            s",$OPT_RECEIVER,$r"
        ).getOrElse("")

  case class ResolvedTypeDecl(fullName: String, override val label: String = RESOLVED_TYPE_DECL)
      extends ResolvedImport:
    override def serialize: String = fullName

  case class ResolvedMember(
    basePath: String,
    memberName: String,
    override val label: String = RESOLVED_MEMBER
  ) extends ResolvedImport:
    override def serialize: String = s"$OPT_BASE_PATH,$basePath,$OPT_NAME,$memberName"

  case class UnknownMethod(
    fullName: String,
    alias: String,
    receiver: Option[String] = None,
    override val label: String = UNKNOWN_METHOD
  ) extends ResolvedImport:
    override def serialize: String =
        s"$OPT_FULL_NAME,$fullName,$OPT_ALIAS,$alias" + receiver.map(r =>
            s",$OPT_RECEIVER,$r"
        ).getOrElse("")

  case class UnknownTypeDecl(fullName: String, override val label: String = UNKNOWN_TYPE_DECL)
      extends ResolvedImport:
    override def serialize: String = fullName

  case class UnknownImport(path: String, override val label: String = UNKNOWN_IMPORT)
      extends ResolvedImport:
    override def serialize: String = path
end ImportsPass
