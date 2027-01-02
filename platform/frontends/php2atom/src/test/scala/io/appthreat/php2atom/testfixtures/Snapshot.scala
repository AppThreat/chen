package io.appthreat.php2atom.testfixtures

import org.scalatest.Assertions.fail

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths}
import scala.io.{Codec, Source}
import scala.util.Using

/** A committed text file, `src/test/resources/safetynet/<name>`, that says what a test is expected
  * to print. The comparison is by line, and a line that is expected twice has to be there twice. A
  * line and the indented ones below it, such as a flow and its elements, are compared as one entry.
  *
  * A mismatch fails the test and lists the lost and the added entries. After a change that is meant
  * to change the output, write the files again and review their diff:
  *
  * {{{
  * sbt '; set php2atom / Test / javaOptions += "-Dchen.test.snapshots=write"; php2atom/testOnly io.appthreat.php2atom.safetynet.*'
  * sbt 'session clear'
  * }}}
  *
  * The tests run in a forked JVM, so the property has to be set through `javaOptions`. The sbt
  * server keeps that setting until `session clear`. A run that writes a snapshot fails, so that it
  * is never taken for a run that checked one.
  */
object Snapshot:

  private val WriteProperty = "chen.test.snapshots"
  private val Folder        = "safetynet"
  private val MaxShown      = 40

  def check(name: String, actual: Seq[String]): Unit =
      if sys.props.get(WriteProperty).contains("write") then
        val file = resourceFolder.resolve(name)
        Files.write(file, actual.mkString("", "\n", "\n").getBytes(StandardCharsets.UTF_8))
        fail(s"Wrote $file. Review its diff and run again without -D$WriteProperty.")
      else
        val expected = entries(read(name))
        val found    = entries(actual)
        val lost     = expected.diff(found)
        val added    = found.diff(expected)
        if lost.nonEmpty || added.nonEmpty then
          fail(
            s"$name does not match: ${lost.size} entries lost (-), ${added.size} added (+).\n" +
                (shown("- ", lost) ++ shown("+ ", added) ++ detail(lost, added)).mkString("\n") +
                "\nThe comment of Snapshot.scala says how to accept an intended change."
          )
        if expected != found then fail(s"$name has the expected entries in another order.")

  private def entries(lines: Seq[String]): Seq[List[String]] =
      lines.foldLeft(List.empty[List[String]]) {
          case (last :: before, line) if line.startsWith("  ") => (line :: last) :: before
          case (before, line)                                  => List(line) :: before
      }.map(_.reverse).reverse

  /** The first line of each entry. */
  private def shown(sign: String, entries: Seq[List[String]]): Seq[String] =
      entries.take(MaxShown).map(sign + _.head) ++
          Option.when(entries.sizeIs > MaxShown)(s"$sign... and ${entries.size - MaxShown} more")

  /** The indented lines of the first lost entry, beside those of an added one that starts with the
    * same line if there is one: a flow that takes another way between the same ends.
    */
  private def detail(lost: Seq[List[String]], added: Seq[List[String]]): Seq[String] =
    val (longLost, longAdded) = (lost.filter(_.sizeIs > 1), added.filter(_.sizeIs > 1))
    val first = longLost.find(l => longAdded.exists(_.head == l.head))
        .orElse(longLost.headOption)
    val other = first.fold(longAdded.headOption)(l => longAdded.find(_.head == l.head))
    first.toList.flatMap(_.map("- " + _)).prependedAll(Option.when(first.nonEmpty)("In full:")) ++
        other.toList.flatMap(_.map("+ " + _))

  private def read(name: String): Seq[String] =
      Option(getClass.getClassLoader.getResource(s"$Folder/$name")) match
        case None => fail(s"The snapshot $Folder/$name is missing.")
        case Some(url) =>
            Using.resource(Source.fromURL(url)(using Codec.UTF8))(_.getLines().toList)

  /** The folder in the source tree, from the project's own folder or from the root of the build. */
  private def resourceFolder: Path =
      List("", "platform/frontends/php2atom/")
          .map(base => Paths.get(s"${base}src/test/resources/$Folder").toAbsolutePath)
          .find(Files.isDirectory(_))
          .getOrElse(fail(s"No resource folder $Folder below ${Paths.get("").toAbsolutePath}"))
end Snapshot
