package io.appthreat.x2cpg.passes.taggers.js

import scala.collection.mutable

/** The parts of Angular template syntax the Angular recognizer pairs components by: the tags of a
  * template with their attributes, and component and directive selectors.
  *
  * Tags are read the way an HTML tokenizer reads them: a quote opens a quoted value only after `=`,
  * a tag ends at the first `>` outside such a value, and comments, `<script>` and `<style>` text
  * hold no tags.
  */
object AngularTemplates:

  /** An attribute as written on a tag: its name and its value, if it has one. */
  final case class Attr(name: String, value: Option[String])

  final case class Tag(name: String, attrs: List[Attr]):

    /** The names Angular matches a selector's attributes against: plain attributes, property and
      * two-way bindings, event bindings and structural directives, each by the name it binds.
      * `[attr.x]`, `[class.x]` and `[style.x]` bind something else and match nothing.
      */
    lazy val matchNames: Set[String] = attrs.flatMap(a => boundName(a.name)).toSet

    /** The static classes of the tag. */
    lazy val classes: Set[String] =
        attrs.filter(_.name.equalsIgnoreCase("class")).flatMap(_.value.toList)
            .flatMap(_.trim.split("\\s+")).filter(_.nonEmpty).toSet

    def staticValue(name: String): Option[String] =
        attrs.find(a => a.name == name).flatMap(_.value)

    /** Property and two-way bindings: (bound input name, bound expression text). */
    lazy val bindings: List[(String, String)] = attrs.flatMap { a =>
      val n = a.name
      val bound =
          if n.startsWith("[(") && n.endsWith(")]") then Some(n.drop(2).dropRight(2))
          else if n.startsWith("[") && n.endsWith("]") then Some(n.drop(1).dropRight(1))
          else if n.startsWith("bindon-") then Some(n.stripPrefix("bindon-"))
          else if n.startsWith("bind-") then Some(n.stripPrefix("bind-"))
          else None
      bound.filter(isPlainName).flatMap(b => a.value.map(b -> _))
    }
  end Tag

  private def isPlainName(n: String): Boolean = n.nonEmpty && n.matches("[\\w$-]+")

  private def boundName(raw: String): Option[String] =
    val n =
        if raw.startsWith("[(") && raw.endsWith(")]") then raw.drop(2).dropRight(2)
        else if raw.startsWith("[") && raw.endsWith("]") then raw.drop(1).dropRight(1)
        else if raw.startsWith("(") && raw.endsWith(")") then raw.drop(1).dropRight(1)
        else if raw.startsWith("*") then raw.drop(1)
        else if raw.startsWith("bindon-") then raw.stripPrefix("bindon-")
        else if raw.startsWith("bind-") then raw.stripPrefix("bind-")
        else if raw.startsWith("on-") then raw.stripPrefix("on-")
        else raw
    Option.when(isPlainName(n))(n)

  /** The tags of a template text, in source order. */
  def tags(text: String): List[Tag] =
    val out                                   = List.newBuilder[Tag]
    val n                                     = text.length
    var i                                     = 0
    def startsAt(at: Int, s: String): Boolean = text.regionMatches(true, at, s, 0, s.length)
    def skipTo(at: Int, end: String): Int =
      val k = text.indexOf(end, at)
      if k < 0 then n else k + end.length
    while i < n do
      val lt = text.indexOf('<', i)
      if lt < 0 || lt + 1 >= n then i = n
      else if startsAt(lt, "<!--") then i = skipTo(lt + 4, "-->")
      else if text.charAt(lt + 1) == '!' || text.charAt(lt + 1) == '?' then
        i = skipTo(lt + 2, ">")
      else if !text.charAt(lt + 1).isLetter then i = lt + 1
      else
        var j = lt + 1
        while j < n && (text.charAt(j).isLetterOrDigit || text.charAt(j) == '-' ||
              text.charAt(j) == '_' || text.charAt(j) == ':')
        do j += 1
        val name          = text.substring(lt + 1, j)
        val (attrs, next) = readAttrs(text, j)
        out += Tag(name, attrs)
        i = next
        val lower = name.toLowerCase
        if lower == "script" || lower == "style" || lower == "textarea" || lower == "title" then
          // raw text: no tags until the matching end tag
          val close = ("(?i)</" + java.util.regex.Pattern.quote(lower) + "[\\s/>]").r
          i = close.findFirstMatchIn(text.substring(i)).map(m => i + m.start).getOrElse(n)
    end while
    out.result()
  end tags

  /** The attributes from `from` up to the end of the tag, and the index after its `>`. */
  private def readAttrs(text: String, from: Int): (List[Attr], Int) =
    val n                = text.length
    val attrs            = List.newBuilder[Attr]
    var i                = from
    var done             = false
    def isSpace(c: Char) = c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
    while !done && i < n do
      val c = text.charAt(i)
      if c == '>' then
        i += 1; done = true
      else if isSpace(c) || c == '/' then i += 1
      else
        val start = i
        // an attribute name runs to a space, `/`, `>` or `=`; quotes in it are part of it
        i += 1
        while i < n && !isSpace(text.charAt(i)) && text.charAt(i) != '/' &&
          text.charAt(i) != '>' && text.charAt(i) != '='
        do i += 1
        val name = text.substring(start, i)
        var k    = i
        while k < n && isSpace(text.charAt(k)) do k += 1
        if k < n && text.charAt(k) == '=' then
          k += 1
          while k < n && isSpace(text.charAt(k)) do k += 1
          if k < n && (text.charAt(k) == '"' || text.charAt(k) == '\'') then
            val q   = text.charAt(k)
            val end = text.indexOf(q, k + 1)
            val e   = if end < 0 then n else end
            attrs += Attr(name, Some(text.substring(k + 1, e)))
            i = math.min(n, e + 1)
          else
            var e = k
            while e < n && !isSpace(text.charAt(e)) && text.charAt(e) != '>' do e += 1
            attrs += Attr(name, Some(text.substring(k, e)))
            i = e
        else attrs += Attr(name, None)
      end if
    end while
    (attrs.result(), i)
  end readAttrs

  /** A compound selector: an element name, required attributes (with a value when the selector
    * gives one), required classes, and the selectors that must not match (`:not(...)`).
    */
  final case class Sel(
    element: Option[String],
    attrs: List[(String, Option[String])],
    classes: List[String],
    nots: List[Sel]
  ):
    def isEmpty: Boolean = element.isEmpty && attrs.isEmpty && classes.isEmpty

    def matches(tag: Tag): Boolean =
        element.forall(_.equalsIgnoreCase(tag.name)) &&
            attrs.forall { (name, value) =>
                tag.matchNames.contains(name) &&
                value.forall(v => tag.staticValue(name).contains(v))
            } &&
            classes.forall(tag.classes.contains) &&
            !nots.exists(_.matches(tag))

  /** The compound selectors of a selector list (`app-x, [appX]:not(.off)`). */
  def selectors(selector: String): List[Sel] =
      splitTopLevel(selector, ',').map(_.trim).filter(_.nonEmpty).flatMap(compound)

  private def splitTopLevel(s: String, sep: Char): List[String] =
    val parts = List.newBuilder[String]
    var depth = 0
    val cur   = new StringBuilder
    s.foreach { c =>
      if c == '(' || c == '[' then depth += 1
      else if (c == ')' || c == ']') && depth > 0 then depth -= 1
      if c == sep && depth == 0 then
        parts += cur.toString; cur.clear()
      else cur += c
    }
    parts += cur.toString
    parts.result()

  private def compound(s: String): Option[Sel] =
    var element = Option.empty[String]
    val attrs   = mutable.ListBuffer.empty[(String, Option[String])]
    val classes = mutable.ListBuffer.empty[String]
    val nots    = mutable.ListBuffer.empty[Sel]
    val n       = s.length
    var i       = 0
    def name(from: Int): Int =
      var j = from
      while j < n && (s.charAt(j).isLetterOrDigit || "-_$".contains(s.charAt(j))) do j += 1
      j
    var ok = true
    while ok && i < n do
      val c = s.charAt(i)
      if c.isLetter && element.isEmpty && attrs.isEmpty && classes.isEmpty then
        val j = name(i); element = Some(s.substring(i, j)); i = j
      else if c == '.' then
        val j = name(i + 1); classes += s.substring(i + 1, j); i = j
      else if c == '[' then
        val end  = s.indexOf(']', i)
        val body = if end < 0 then s.substring(i + 1) else s.substring(i + 1, end)
        val eq   = body.indexOf('=')
        if eq < 0 then attrs += body.trim -> None
        else
          val v = body.substring(eq + 1).trim.stripPrefix("\"").stripSuffix("\"")
              .stripPrefix("'").stripSuffix("'")
          attrs += body.substring(0, eq).trim -> Some(v)
        i = if end < 0 then n else end + 1
      else if s.startsWith(":not(", i) then
        // the matching close paren
        var depth = 1
        var j     = i + 5
        while j < n && depth > 0 do
          if s.charAt(j) == '(' then depth += 1
          else if s.charAt(j) == ')' then depth -= 1
          j += 1
        nots ++= selectors(s.substring(i + 5, math.max(i + 5, j - 1)))
        i = j
      else if c.isWhitespace || c == '*' then i += 1
      else ok = false // a combinator or pseudo-class Angular does not support: no match
    val sel = Sel(element, attrs.toList, classes.toList, nots.toList)
    Option.when(ok && !(sel.isEmpty && nots.isEmpty))(sel)
  end compound

  /** The text of a JavaScript string or template literal starting at `from` (at its quote), escapes
    * resolved; None when `from` is not at a quote.
    */
  def stringLiteral(code: String, from: Int): Option[String] =
      if from >= code.length then None
      else
        val q = code.charAt(from)
        if q != '\'' && q != '"' && q != '`' then None
        else
          val out = new StringBuilder
          var i   = from + 1
          var end = false
          while !end && i < code.length do
            val c = code.charAt(i)
            if c == '\\' && i + 1 < code.length then
              code.charAt(i + 1) match
                case 'n'   => out += '\n'
                case 't'   => out += '\t'
                case 'r'   => out += '\r'
                case '\n'  => ()
                case other => out += other
              i += 2
            else if c == q then end = true
            else
              out += c; i += 1
          Some(out.toString)

  /** The interpolated expressions of a template literal binding (`` `<b>${note}</b>` ``), or the
    * binding itself when it is not one.
    */
  def boundExpressions(expr: String): List[String] =
    val t = expr.trim
    if t.length >= 2 && t.head == '`' && t.last == '`' then
      val out = List.newBuilder[String]
      var i   = 0
      while i < t.length do
        val k = t.indexOf("${", i)
        if k < 0 then i = t.length
        else
          var depth = 1
          var j     = k + 2
          while j < t.length && depth > 0 do
            if t.charAt(j) == '{' then depth += 1
            else if t.charAt(j) == '}' then depth -= 1
            j += 1
          out += t.substring(k + 2, math.max(k + 2, j - 1))
          i = j
      out.result()
    else List(expr)
end AngularTemplates
