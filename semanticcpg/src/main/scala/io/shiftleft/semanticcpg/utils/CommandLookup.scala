package io.shiftleft.semanticcpg.utils

import java.nio.file.{Files, Path, Paths}
import scala.util.Try

/** Finds a host tool by name before it is started, so the operating system never searches for it.
  *
  * semanticcpg sits below x2cpg, which carries the full [[io.appthreat.x2cpg.utils.ExecutableLookup]]
  * with the same rule; this is the small subset the REPL helpers here need. The tool is looked up
  * in the absolute directories of the `PATH` only: a relative entry (or an empty one, which POSIX
  * reads as the working directory) depends on where the process was started, which can be the
  * project being scanned, and is skipped.
  */
object CommandLookup:

  /** The host's `PATH`, or the variable spelled in another case (`Path` on Windows). */
  private def currentPath(): String =
      sys.env.get("PATH").orElse(sys.env.collectFirst {
          case (k, v) if k.equalsIgnoreCase("PATH") => v
      }).getOrElse("")

  /** The absolute path of the tool `name` in the absolute `PATH` directories, or `None`. */
  def find(name: String, pathEnvironment: String = currentPath()): Option[String] =
      pathEnvironment.split(java.io.File.pathSeparator).toSeq
          .filter(_.nonEmpty)
          .flatMap(d => Try(Paths.get(d)).toOption)
          .filter(_.isAbsolute)
          .map(_.normalize.resolve(name))
          .find(p => Files.isRegularFile(p) && Files.isExecutable(p))
          .map(_.toString)
end CommandLookup
