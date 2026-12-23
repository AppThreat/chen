package io.appthreat.php2atom.utils

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import scala.util.{Try, Using}

/** Which files of the input hold PHP. PHP runs a file whatever it is called, so the extension alone
  * does not decide. Extensions are compared lower-cased.
  *
  *   - `.php`, `.phtml`, `.pht`, `.php3`, `.php4`, `.php5`, `.php7`, `.php8` and `.phps` are PHP by
  *     name.
  *   - `.inc`, `.ctp` and Drupal's `.module`, `.install`, `.theme`, `.profile` and `.engine` are
  *     PHP only when an open tag (`<?php` or `<?=`) appears in the first 64 KB: other languages use
  *     these names too, `.inc` in C projects in particular.
  *   - A file with no dot in its name is PHP when it is a script: after an optional byte order
  *     mark, it starts with a `#!` line that names php, or, after optional whitespace, with an open
  *     tag. A tag further in, as in a README that shows a sample, does not count.
  *
  * No file below a `.git`, `.svn` or `.hg` directory is read to decide this, and a file that cannot
  * be read is not PHP.
  */
object PhpSourceFiles:

  private val ExtensionsByName: Set[String] =
      Set(".php", ".phtml", ".pht", ".php3", ".php4", ".php5", ".php7", ".php8", ".phps")

  private val ExtensionsNeedingOpenTag: Set[String] =
      Set(".inc", ".ctp", ".module", ".install", ".theme", ".profile", ".engine")

  private val VersionControlDirs: Set[String] = Set(".git", ".svn", ".hg")

  /** How far into a file an open tag is looked for. */
  private val SniffBytes = 64 * 1024

  private val OpenTag = "(?i)<\\?php|<\\?=".r

  /** An interpreter or `env` argument of a `#!` line that is PHP: `php`, `php8.3`, `php-cgi`. */
  private val PhpCommand = "php(-?[0-9][0-9.]*)?(-cgi)?".r

  private val Utf8Bom = "\u00ef\u00bb\u00bf"

  /** Whether `file`, found in the input rooted at `inputRoot`, holds PHP. */
  def isPhpSource(file: Path, inputRoot: Path): Boolean =
    val name = Option(file.getFileName).map(_.toString).getOrElse("")
    name.lastIndexOf('.') match
      case -1 => mayRead(file, inputRoot) && head(file).exists(isScript)
      case dot =>
          val extension = name.substring(dot).toLowerCase
          ExtensionsByName.contains(extension) ||
          (ExtensionsNeedingOpenTag.contains(extension) && mayRead(file, inputRoot) &&
              head(file).exists(OpenTag.findFirstIn(_).isDefined))

  private def mayRead(file: Path, inputRoot: Path): Boolean =
    val directories = Try(inputRoot.relativize(file)).toOption.flatMap(p => Option(p.getParent))
    !directories.exists { dirs =>
        (0 until dirs.getNameCount).exists(i =>
            VersionControlDirs.contains(dirs.getName(i).toString)
        )
    }

  /** The first [[SniffBytes]] of a regular file, one character per byte. Anything else, such as a
    * named pipe that would block the read, has none.
    */
  private def head(file: Path): Option[String] =
      Try {
          Option.when(Files.isRegularFile(file)) {
              Using.resource(Files.newInputStream(file)) { stream =>
                  new String(stream.readNBytes(SniffBytes), StandardCharsets.ISO_8859_1)
              }
          }
      }.toOption.flatten

  private def isScript(content: String): Boolean =
    val text = content.stripPrefix(Utf8Bom)
    if text.startsWith("#!") then
      text.drop(2).takeWhile(c => c != '\n' && c != '\r')
          .split("[\\s=]+")
          .exists(word => PhpCommand.matches(word.substring(word.lastIndexOf('/') + 1)))
    else OpenTag.findPrefixOf(text.stripLeading).isDefined
end PhpSourceFiles
