package io.appthreat.php2atom.testfixtures

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.nio.file.{Files, Paths}
import scala.jdk.CollectionConverters.*
import scala.util.Using
import scala.util.matching.Regex

/** The graph of the PHP project in `src/test/resources/safetynet/bookshop`, a small WordPress
  * plugin, and the text the snapshots use for its nodes. The text never contains a node id.
  */
class BookshopFixture extends PhpCode2CpgFixture(runOssDataflow = true):

  protected def bookshop(): Cpg =
    val folder = Paths.get(getClass.getClassLoader.getResource("safetynet/bookshop").toURI)
    val files = Using.resource(Files.walk(folder))(_.iterator.asScala.toList)
        .filter(Files.isRegularFile(_))
        .map(file => folder.relativize(file).toString.replace('\\', '/') -> Files.readString(file))
        .sortBy(_._1)
    val (firstName, firstCode) = files.head
    files.tail.foldLeft(code(firstCode, firstName)) { case (cpg, (name, content)) =>
        cpg.moreCode(content, name)
    }

  /** Text on one line, and without the carriage returns of a checkout on Windows. */
  protected def oneLine(text: String): String =
      text.replace("\r", "").replace("\\n", "\\\\n").replace("\n", "\\n")

  /** A name with the paths of PHP files in it as they are on Linux, but the namespaces kept. */
  protected def portable(name: String): String =
      BookshopFixture.WindowsPath.replaceAllIn(
        name,
        path => Regex.quoteReplacement(path.matched.replace('\\', '/'))
      )

  protected def place(node: AstNode): String =
    val file = portable(node.file.name.headOption.getOrElse("<no file>"))
    s"$file:${node.lineNumber.fold("-")(_.toString)}"

  /** `file:line:LABEL:code`, with the full name for a method and for what belongs to a method that
    * the project only calls, since many of those have neither a file nor code of their own.
    */
  protected def describe(node: AstNode): String =
    val name = node match
      case m: Method                                 => s" of ${m.fullName}"
      case p: MethodParameterIn if isStub(p.method)  => s" of ${p.method.fullName}"
      case p: MethodParameterOut if isStub(p.method) => s" of ${p.method.fullName}"
      case r: MethodReturn                           => s" of ${r.method.fullName}"
      case _                                         => ""
    s"${place(node)}:${node.label}:${oneLine(node.code)}${portable(name)}"

  /** Every tagged node with its tags and their values. */
  protected def tagLines(cpg: Cpg): List[String] =
      cpg.all.collectAll[AstNode].filter(_.tag.nonEmpty).map { node =>
        val tags = node.tag.map(t => if t.value.isEmpty then t.name else s"${t.name}=${t.value}")
        s"${describe(node)} {${tags.l.sorted.mkString(", ")}}"
      }.l.sorted

  private def isStub(method: Method): Boolean = method.isExternal
end BookshopFixture

object BookshopFixture:
  private val WindowsPath = """(?:[\w.-]+\\)+[\w.-]+\.php\b""".r
