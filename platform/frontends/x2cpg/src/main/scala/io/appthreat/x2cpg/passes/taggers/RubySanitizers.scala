package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.util.matching.Regex

/** The calls of a Ruby program that make a value safe for one kind of sink, each with the tag of
  * that sink. Text escaped for a shell is still dangerous in HTML or SQL.
  */
class RubySanitizers(atom: Cpg):

  import RubySanitizers.*

  private val oldRails = new OldRails(atom)

  def all: Iterator[(Call, String)] =
      atom.call.filterNot(isOfProject).flatMap { call =>
        val isAccess = call.name == Operators.fieldAccess
        val name =
            if isAccess then
              call.argumentOption(2).collect { case f: FieldIdentifier => f.code }.getOrElse("")
            else call.name
        OnAnything.get(name).map(call -> _) ++
            Option.when(
              OfView.contains(name) && !isAccess && RubyReceiver.textOf(call, name).isEmpty &&
                  !keepsMarkup(call) &&
                  !(SafeSinceRails3.contains(name) && oldRails.has(call.method.filename))
            )(call -> Output) ++
            OnConstant.getOrElse(name, Nil).collect {
                case (receiver, category) if receiver.matches(RubyReceiver.textOf(call, name)) =>
                    call -> category
            }
      }

  private def isOfProject(call: Call): Boolean =
      call._callOut.exists {
          case m: Method => !m.isExternal
          case _         => false
      }
end RubySanitizers

/** What a call is called on, as it is written. */
private[taggers] object RubyReceiver:
  private val Temporary = """^(?:\(<tmp-\d+> = )+""".r

  def withoutTemporary(code: String): String =
      if code.startsWith("(<tmp-") then
        Temporary.replaceFirstIn(code, "").stripSuffix("&").stripSuffix(")")
      else code

  /** `CGI` in `CGI.escape(x)`, which is also written `(<tmp-0> = CGI).escape(x)`. */
  def textOf(call: Call, name: String): String =
    val end = call.code.indexOf(s".$name")
    if end < 0 then ""
    else
      withoutTemporary(call.code.take(end)).stripSuffix("&").stripPrefix("::").stripPrefix(
        "__core."
      )

  def textOf(call: Call): String = textOf(call, call.name)

/** The applications of a program that run on Rails 1 or 2, whose views escape nothing by
  * themselves. Only these set `RAILS_GEM_VERSION` in their `config/environment.rb`.
  */
private[taggers] class OldRails(atom: Cpg):
  private val roots = atom.call.nameExact(Operators.assignment).filter(c =>
      c.argumentOption(1).exists(_.code.endsWith("RAILS_GEM_VERSION")) &&
          c.argumentOption(2).exists(v => OldRails.Version.matches(v.code))
  ).map(c => OldRails.above("config", c.method.filename)).toSet

  def has(file: String): Boolean = roots.contains(OldRails.above("app", file))

private object OldRails:
  // `'2.3.5'` and `'>= 2.1.0'`
  private val Version = "['\"][~>=\\s]*[12]\\..*".r

  /** The folder that `app/views/a.erb` or `config/environment.rb` is in */
  private def above(folder: String, file: String): String = s"/$file".split(s"/$folder/").head

object RubySanitizers:

  /** Helpers of a view that escape a text or leave only harmless tags in it, unless told not to. */
  private val OfView = Set("debug", "truncate", "simple_format", "highlight", "json_escape")

  /** These leave the tags of a text in Rails 2. */
  private val SafeSinceRails3 = Set("truncate", "simple_format", "highlight")

  /** `truncate(text, escape: false)` */
  private[taggers] def keepsMarkup(call: Call): Boolean = call.argument.exists(a =>
      a.code == "false" && a.argumentName.exists(n => n == "escape" || n == "sanitize")
  )

  private val Shell   = "shell-exec"
  private val Output  = "framework-output"
  private val Sql     = "sql"
  private val Pattern = "regex"
  private val File    = "file-io"

  /** What writes each character that could end a URL part or start a tag as `%xx`. */
  private val Encoders = "CGI|ERB::Util|URI|Rack::Utils|Addressable::URI".r

  /** `connection.quote(x)` and `client.escape(x)`, but not a method of a constant. */
  private val Database = """(?s)(?:[a-z_@].*|.*\b(?:connection|conn|client|db))""".r

  /** Methods whose name says what they do, on any receiver and as helpers of a view. */
  private val OnAnything = Map(
    "shellescape"                 -> Shell,
    "shelljoin"                   -> Shell,
    "h"                           -> Output,
    "html_escape"                 -> Output,
    "html_escape_once"            -> Output,
    "escape_once"                 -> Output,
    "escape_html"                 -> Output,
    "escapeHTML"                  -> Output,
    "sanitize"                    -> Output,
    "strip_tags"                  -> Output,
    "strip_links"                 -> Output,
    "escape_javascript"           -> Output,
    "url_encode"                  -> Output,
    "sanitize_sql"                -> Sql,
    "sanitize_sql_array"          -> Sql,
    "sanitize_sql_for_conditions" -> Sql,
    "sanitize_sql_for_order"      -> Sql,
    "sanitize_sql_for_assignment" -> Sql,
    "quote_string"                -> Sql,
    "quote_column_name"           -> Sql,
    "quote_table_name"            -> Sql,
    "escape_string"               -> Sql,
    "escape_literal"              -> Sql
  )

  /** Methods with a common name, by the constant they are called on. */
  private val OnConstant: Map[String, List[(Regex, String)]] = Map(
    "escape" -> List(
      "Shellwords".r -> Shell,
      "Regexp".r     -> Pattern,
      Encoders       -> Output,
      Database       -> Sql
    ),
    "join"     -> List("Shellwords".r -> Shell),
    "quote"    -> List("Regexp".r -> Pattern, Database -> Sql),
    "basename" -> List("File".r -> File)
  )
end RubySanitizers
