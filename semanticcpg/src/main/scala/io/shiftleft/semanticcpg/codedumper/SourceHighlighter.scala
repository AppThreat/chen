package io.shiftleft.semanticcpg.codedumper

import better.files.File
import io.shiftleft.codepropertygraph.generated.Languages
import io.shiftleft.semanticcpg.utils.CommandLookup
import org.slf4j.{Logger, LoggerFactory}

import scala.util.Try

/** language must be one of io.shiftleft.codepropertygraph.generated.Languages TODO: generate enums
  * instead of Strings for the languages
  */
case class Source(code: String, language: String)

object SourceHighlighter:
  private val logger: Logger = LoggerFactory.getLogger(SourceHighlighter.getClass)

  def highlight(source: Source): Option[String] =
    val langFlag = source.language match
      case Languages.C | Languages.NEWC | Languages.GHIDRA => "-sC"
      case Languages.JAVA | Languages.JAVASRC              => "-sJava"
      case Languages.JSSRC | Languages.JAVASCRIPT          => "-sJavascript"
      case Languages.PYTHON | Languages.PYTHONSRC          => "-sPython"
      case other => throw new RuntimeException(
            s"Attempting to call highlighter on unsupported language: $other"
          )

    val tmpSrcFile = File.newTemporaryFile("dump")
    tmpSrcFile.writeText(source.code)
    try
      // The highlighter is resolved by absolute path from the PATH directories: a bare name is
      // looked up in the working directory first, which on Windows can be the scanned project.
      Try {
          CommandLookup.find("source-highlight-esc.sh") match
            case Some(script) =>
                scala.sys.process.Process(
                  Seq(script, tmpSrcFile.path.toString, langFlag)
                ).!!.trim
            case None => throw new RuntimeException(
                  "source-highlight-esc.sh was not found in the PATH directories"
                )
      }.toOption.orElse(Some(source.code))
    catch
      case exception: Exception =>
          logger.debug(
            "syntax highlighting not working. Is `source-highlight` installed?",
            exception
          )
          Some(source.code)
    finally
      tmpSrcFile.delete()
    end try
  end highlight
end SourceHighlighter
