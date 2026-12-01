package io.shiftleft.semanticcpg.language.dotextension

import better.files.File
import io.shiftleft.semanticcpg.utils.CommandLookup

import scala.util.{Failure, Success, Try}

trait ImageViewer:
  def view(pathStr: String): Try[String]

object Shared:

  def plotAndDisplay(dotStrings: List[String], viewer: ImageViewer): Unit =
      dotStrings.foreach { dotString =>
          File.usingTemporaryFile("semanticcpg") { dotFile =>
              File.usingTemporaryFile("semanticcpg") { svgFile =>
                dotFile.write(dotString)
                createSvgFile(dotFile, svgFile).toOption.foreach(_ =>
                    viewer.view(svgFile.path.toAbsolutePath.toString)
                )
              }
          }
      }

  private def createSvgFile(in: File, out: File): Try[String] =
      // Graphviz is resolved by absolute path from the PATH directories: a bare name is looked up
      // in the working directory first, which on Windows can be the scanned project.
      CommandLookup.find("dot") match
        case Some(dot) =>
            Try(
              scala.sys.process.Process(Seq(
                dot,
                "-Tsvg",
                in.path.toAbsolutePath.toString,
                "-o",
                out.path.toAbsolutePath.toString
              )).!!
            ) match
              case Success(v) => Success(v)
              case Failure(exc) =>
                  System.err.println("Executing `dot` failed: is `graphviz` installed?")
                  System.err.println(exc)
                  Failure(exc)
        case None =>
            val message = "dot was not found in the PATH directories: is `graphviz` installed?"
            System.err.println(message)
            Failure(new RuntimeException(message))
end Shared
