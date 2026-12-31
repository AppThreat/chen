package io.appthreat.x2cpg.passes.taggers

import java.util.regex.Pattern
import scala.collection.mutable

/** Answers "which of these constant paths does this Ruby code name" in one scan of the code,
  * however many paths there are.
  *
  * A path matches where the code writes all of its names: `Rack::Attack` matches `Rack::Attack`,
  * `::Rack::Attack.new` and `Rack::Attack::Store`, but neither `My::Rack::Attack` nor
  * `Rack::Attacker`, `Rack::Attack_v2` or `:Rack`. The first letter of each name is compared as
  * written and the rest without case, because a Ruby constant starts with a capital and a gem's
  * name does not tell the case of the rest (`JSON`, `BCrypt`).
  *
  * The longest path that matches at a place in the code is the only one that counts there:
  * `Rack::Attack.throttle` names `Rack::Attack` and not `Rack` when both are paths of the index,
  * while `Rack::Attack.new(Rack::Utils)` names both.
  *
  * @param entries
  *   (path, id) pairs; [[matching]] returns the ids of the matching paths in ascending order.
  */
final class RubyConstantIndex(entries: Seq[(List[String], Int)]):
  import RubyConstantIndex.*

  private val byPath  = mutable.HashMap.empty[String, mutable.ArrayBuffer[Int]]
  private val unusual = mutable.ArrayBuffer.empty[(Pattern, Int)]

  entries.foreach { (path, id) =>
      if path.nonEmpty && path.forall(name => name.nonEmpty && name.forall(isWordChar)) then
        byPath.getOrElseUpdate(path.map(comparable).mkString("::"), mutable.ArrayBuffer.empty) += id
      // No constant has another character in its name, but a gem can (`http_parser.rb`)
      else if path.exists(_.nonEmpty) then unusual += (patternOf(path) -> id)
  }

  private val maxDepth: Int =
      byPath.keysIterator.map(_.sliding(2).count(_ == "::") + 1).maxOption.getOrElse(0)

  def matching(code: String): IndexedSeq[Int] =
    if code == null then return IndexedSeq.empty
    val found = mutable.TreeSet.empty[Int]
    if byPath.nonEmpty then
      var i = 0
      while i < code.length do
        if !isWordChar(code.charAt(i)) then i += 1
        else if startsPath(code, i) then i = matchAt(code, i, found)
        else i = endOfWord(code, i)
    unusual.foreach { (pattern, id) => if pattern.matcher(code).find() then found += id }
    found.toIndexedSeq

  /** Adds the ids of the longest path that matches at `start`, and returns the end of the names
    * chained there.
    */
  private def matchAt(code: String, start: Int, found: mutable.TreeSet[Int]): Int =
    val path    = new StringBuilder
    var longest = Option.empty[mutable.ArrayBuffer[Int]]
    var depth   = 0
    var from    = start
    var end     = start
    while from >= 0 do
      end = endOfWord(code, from)
      depth += 1
      if depth <= maxDepth then
        if depth > 1 then path.append("::")
        path.append(comparable(code.substring(from, end)))
        byPath.get(path.toString).foreach(ids => longest = Some(ids))
      from =
          if code.startsWith("::", end) && end + 2 < code.length &&
            isWordChar(code.charAt(end + 2))
          then end + 2
          else -1
    longest.foreach(found ++= _)
    end
  end matchAt
end RubyConstantIndex

object RubyConstantIndex:

  // An underscore belongs to a name: `HTTP_PROXY` and `mod_mail` do not name `HTTP` and `mail`
  private def isWordChar(c: Char): Boolean =
      (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'

  private def endOfWord(code: String, start: Int): Int =
    var end = start
    while end < code.length && isWordChar(code.charAt(end)) do end += 1
    end

  /** Whether the word at `i` is the first name of a path: one that follows `::` is only when the
    * `::` itself follows no name, and one that follows a single `:` is a symbol.
    */
  private def startsPath(code: String, i: Int): Boolean =
      if i == 0 || code.charAt(i - 1) != ':' then true
      else
        i >= 2 && code.charAt(i - 2) == ':' &&
        (i == 2 || !(isWordChar(code.charAt(i - 3)) || code.charAt(i - 3) == ':'))

  private def comparable(name: String): String =
    val out = new StringBuilder(name.length)
    out.append(name.charAt(0))
    var i = 1
    while i < name.length do
      val c = name.charAt(i)
      out.append(if c >= 'A' && c <= 'Z' then (c + 32).toChar else c)
      i += 1
    out.toString

  private def patternOf(path: List[String]): Pattern =
    val names = path.map { name =>
        if name.isEmpty then name
        else Pattern.quote(name.take(1)) + s"(?i:${Pattern.quote(name.drop(1))})"
    }
    Pattern.compile(
      s"(?<![A-Za-z0-9_:])(?:::)?${names.mkString("::")}(?![A-Za-z0-9_])"
    )
end RubyConstantIndex
