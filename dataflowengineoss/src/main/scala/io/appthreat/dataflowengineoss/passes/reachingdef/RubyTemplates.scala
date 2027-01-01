package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** The ERB templates of a Ruby program and the code that renders them. A template runs in an object
  * that has the instance variables of the controller, and the locals it is given by `render`.
  */
private[reachingdef] class RubyTemplates(cpg: Cpg, ancestors: String => Set[String]):

  import RubyTemplates.*

  private lazy val files: List[String] = cpg.file.name.filter(isTemplate).l

  /** Whether the program has templates, or helpers for some of another kind. */
  lazy val exist: Boolean = files.nonEmpty || cpg.file.name.exists(_.contains(Helpers))

  /** Whether the variable of a class, in one file, is the one that a template reads or writes.
    *
    * In Rails `app/views/posts/show.html.erb` belongs to `PostsController`, which has the variables
    * that its parents set, and `PostsHelper` reads the same. A directory no controller is named
    * after, such as `layouts`, belongs to all of them. Without `app/views` any code of the program
    * may render the template.
    */
  def isSharedWith(template: String, className: String, file: String): Boolean =
      file.startsWith(rootOf(template)) && {
          if isTemplate(file) then directoryOf(file) == directoryOf(template)
          else if !template.contains(RailsViews) then true
          else
            belongTogether(directoryOf(template).split('/').last, className)
      }

  /** Whether a helper, whose methods run in the template, has the variables of a controller. */
  def isHelperOf(helper: String, file: String, className: String, other: String): Boolean =
      helper.endsWith("Helper") && !className.endsWith("Helper") &&
          file.split(Helpers).head == other.split("app/controllers/").head &&
          belongTogether(rendererOf(helper).getOrElse(""), className)

  private def belongTogether(directory: String, className: String): Boolean =
      rendererOf(className).exists(name =>
          directory.isEmpty || !renderers(directory) || name == directory ||
              parentsOfRenderers.getOrElse(directory, Set.empty)(className)
      )

  private lazy val typeNames: Set[String] =
      cpg.typeDecl.isExternal(false).name.filter(n =>
          !n.endsWith("Helper") && rendererOf(n).isDefined
      ).toSet

  private lazy val renderers: Set[String] = typeNames.flatMap(rendererOf)

  private lazy val parentsOfRenderers: Map[String, Set[String]] =
      typeNames.groupMapReduce(t => rendererOf(t).get)(ancestors)(_ ++ _)

  /** The locals that `render partial: "form", locals: {name: v}` and the like give to a template:
    * the value, and the name it has in each file that may be meant.
    */
  def locals: Iterator[(Expression, String, String)] =
      if files.isEmpty then Iterator.empty
      else
        cpg.call.nameExact(RenderCalls*).flatMap { call =>
          val named = call.argument.flatMap(a => a.argumentName.map(_ -> a)).toMap
          val target = (TargetKeys.flatMap(named.get) ++ call.argument.filter(a =>
              a.argumentIndex == 1 && a.argumentName.isEmpty
          )).collectFirst { case l: Literal => l.code.stripPrefix(":").filterNot(Quotes) }
          target.iterator.flatMap { name =>
            val given_ = named.get("locals").map(entriesOf).getOrElse(Nil) ++
                named.removedAll(RenderOptions).toList ++
                // `render partial: "post", object: p`, or a collection, one by one
                Seq("object", "collection").flatMap(named.get).map(v =>
                    named.get("as").map(_.code.stripPrefix(":").filterNot(Quotes))
                        .getOrElse(name.split('/').last) -> v
                )
            if given_.isEmpty then Nil
            else
              for
                file           <- filesFor(name, call.method.filename)
                (local, value) <- given_
              yield (value, local, file)
          }
        }

  /** The values of `{name: v}`, which is written `<tmp>[:name] = v`. */
  private def entriesOf(hash: Expression): List[(String, Expression)] =
      hash.ast.isCall.nameExact(Operators.assignment).flatMap { a =>
          for
            entry <-
                a.argumentOption(1).collect { case c: Call if c.name == Operators.indexAccess => c }
            key   <- entry.argumentOption(2)
            value <- a.argumentOption(2)
          yield key.code.stripPrefix(":").filterNot(Quotes) -> value
      }.l

  private def filesFor(name: String, caller: String): List[String] =
    val directory = name.lastIndexOf('/') match
      case -1 => ""
      case i  => name.take(i)
    val base = name.split('/').last
    val named = files.filter { file =>
      val fileName = file.split('/').last.stripPrefix("_")
      fileName.takeWhile(_ != '.') == base.stripPrefix("_") && caller.startsWith(rootOf(file)) &&
      s"/${directoryOf(file)}".endsWith(if directory.isEmpty then "" else s"/$directory")
    }
    // `render "form"` means the one next to it
    val near = named.filter(file =>
        directory.isEmpty && (if isTemplate(caller) then directoryOf(caller) == directoryOf(file)
                              else
                                rendererOf(caller.split('/').last.stripSuffix(".rb"))
                                    .contains(directoryOf(file).split('/').last)
        )
    )
    if near.nonEmpty then near else named
end RubyTemplates

private[reachingdef] object RubyTemplates:
  private val RailsViews  = "app/views/"
  private val Helpers     = "app/helpers/"
  private val Quotes      = Set('"', '\'')
  private val RenderCalls = Seq("render", "render_to_string", "erb", "erubi", "partial")
  private val TargetKeys  = Seq("partial", "template", "action")
  private val RenderOptions = Set(
    "partial",
    "template",
    "action",
    "locals",
    "layout",
    "status",
    "object",
    "collection",
    "as",
    "formats",
    "content_type",
    "json",
    "xml",
    "plain",
    "html",
    "inline",
    "views"
  )

  def isTemplate(file: String): Boolean = file.endsWith(".erb") || file.endsWith(".rhtml")

  /** The directory of the application: a repository may hold several. */
  private def rootOf(template: String): String =
      Seq(RailsViews, "views/").map(template.lastIndexOf(_)).find(_ >= 0) match
        case Some(at) => template.take(at)
        case None     => template.take(template.lastIndexOf('/') + 1)

  private def directoryOf(template: String): String =
      template.drop(template.lastIndexOf("views/") + "views/".length) match
        case path if path.contains('/') => path.take(path.lastIndexOf('/'))
        case _                          => ""

  /** Where Rails puts an underscore: `api_keys` for `APIKeys`. */
  private val WordStart = "(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"

  /** `blog_posts` for `BlogPostsController`, `BlogPostsHelper` and `blog_posts_controller`, and
    * `user_mailer` for `UserMailer`. What all templates share has an empty name.
    */
  private def rendererOf(className: String): Option[String] =
    val name = className.split("[.:]").last.replaceAll(WordStart, "_").toLowerCase
    if name.startsWith("application_") then Some("")
    else if name.endsWith("_controller") || name.endsWith("_helper") then
      Some(name.take(name.lastIndexOf('_')))
    else Option.when(name.endsWith("mailer"))(name)
end RubyTemplates
