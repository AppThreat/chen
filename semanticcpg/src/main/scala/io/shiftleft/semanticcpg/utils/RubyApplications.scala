package io.shiftleft.semanticcpg.utils

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** The Rails applications of a repository, by their directories. One that holds the applications of
  * a course or of a book has an `Article` and an `ArticlesController` in each. These share names
  * and nothing else: a call, an instance variable or the session of one does not lead to another.
  *
  * An engine is part of the application around it, and so is a library anywhere in the repository.
  */
class RubyApplications(files: Iterable[String]):

  import RubyApplications.*

  def this(cpg: Cpg) = this(cpg.file.name.toSet)

  private val roots: Set[String] =
      files.iterator.flatMap(f => InApplication.findFirstMatchIn(f).map(m => f.take(m.start(1))))
          .toSet

  private val rootOfFile = mutable.HashMap.empty[String, Option[String]]

  /** The outermost application the file is in, with the separator at its end. */
  def rootOf(file: String): Option[String] =
      rootOfFile.getOrElseUpdate(
        file,
        roots.filter(file.startsWith).minByOption(_.length)
      )

  /** Whether the two files belong to different applications. */
  def areSeparate(a: String, b: String): Boolean =
      a != b && roots.sizeIs > 1 &&
          rootOf(a).exists(one => rootOf(b).exists(other => one != other))
end RubyApplications

object RubyApplications:
  private val InApplication =
      """(?:^|[/\\])(app[/\\](?:controllers|models|views)[/\\]|config[/\\](?:routes|application|environment)\.rb$)""".r
