package io.appthreat.php2atom.parser

import ujson.{Arr, Obj, Str, Value}

import scala.collection.mutable

/** The classes that doc comments name where the code declares no type: `@var` above a property,
  * `@param` and `@return` above a function.
  *
  * They are written into the parser's output as declared types, by the name they stand for in their
  * file. A type that may be something else than one class, such as `array` or `A|B`, is left out.
  */
object DocTypes:

  /** The namespace that names are written in, and the names its `use` statements give to classes.
    */
  private case class Names(namespace: String, aliases: Map[String, String]):
    def resolve(written: String): String =
      val name          = written.stripPrefix("namespace\\")
      val (first, rest) = name.span(_ != '\\')
      if written.startsWith("\\") then written.drop(1)
      else
        aliases.get(first.toLowerCase).filter(_ => name == written).map(_ + rest)
            .getOrElse(if namespace.isEmpty then name else s"$namespace\\$name")

  private val MaxDepth = 400

  /** Types of a doc comment that an object of one class may have beside it. */
  private val Scalars = Set(
    "null",
    "void",
    "false",
    "true",
    "bool",
    "boolean",
    "int",
    "integer",
    "float",
    "double",
    "string"
  )

  private val NoClass = Set(
    "array",
    "object",
    "mixed",
    "callable",
    "callback",
    "iterable",
    "resource",
    "never",
    "scalar",
    "number",
    "numeric",
    "self",
    "static",
    "parent",
    "this",
    "type",
    "unknown",
    "unknown_type"
  )

  private val ClassName = """\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*""".r

  /** The name of a template parameter, by the usual way to write one: `T`, `TValue`. */
  private val Template = """T(?:[A-Z]\w*)?""".r

  private val Var    = """@var\s+([^\s*]+)""".r
  private val Return = """@return\s+([^\s*]+)""".r
  private val Param  = """@param\s+([^\s*]+)\s+&?(?:\.\.\.)?\$(\w+)""".r

  /** Adds the types to the statements of one file, as the parser printed them. */
  def addTo(statements: Arr): Unit = addToStatements(statements, "")

  private def addToStatements(stmts: Value, namespace: String): Unit =
      stmts.arrOpt.foreach { all =>
        val names = Names(namespace, all.iterator.flatMap(aliasesOf).toMap)
        all.foreach {
            case stmt: Obj if typeOf(stmt).contains("Stmt_Namespace") =>
                addToStatements(stmt("stmts"), stmt.obj.get("name").flatMap(nameOf).getOrElse(""))
            case stmt => addBelow(stmt, names, 0)
        }
      }

  private def addBelow(value: Value, names: Names, depth: Int): Unit =
      if depth < MaxDepth then
        value match
          case Arr(items) => items.foreach(addBelow(_, names, depth + 1))
          case Obj(fields) =>
              typeOf(value) match
                case Some("Stmt_Property") =>
                    docOf(fields).flatMap(Var.findFirstMatchIn).foreach(m =>
                        declare(fields, "type", m.group(1), names)
                    )
                case Some("Stmt_ClassMethod" | "Stmt_Function") =>
                    docOf(fields).foreach(addToFunction(fields, _, names))
                case _ => ()
              fields.foreach((key, field) =>
                  if key != "attributes" then addBelow(field, names, depth + 1)
              )
          case _ => ()

  private def addToFunction(
    function: mutable.Map[String, Value],
    doc: String,
    names: Names
  ): Unit =
    Return.findFirstMatchIn(doc).foreach(m => declare(function, "returnType", m.group(1), names))
    lazy val documented = Param.findAllMatchIn(doc).map(m => m.group(2) -> m.group(1)).toMap
    function.get("params").flatMap(_.arrOpt).foreach(_.foreach {
        case Obj(param) if !param.get("variadic").flatMap(_.boolOpt).contains(true) =>
            for
              variable <- param.get("var").flatMap(_.objOpt)
              name     <- variable.get("name").flatMap(_.strOpt)
              written  <- documented.get(name)
            do declare(param, "type", written, names)
        case _ => ()
    })

  private def declare(
    fields: mutable.Map[String, Value],
    key: String,
    written: String,
    names: Names
  ): Unit =
      if fields.get(key).forall(_.isNull) then
        classIn(written).foreach { name =>
            fields(key) = Obj(
              "nodeType"   -> Str("Name_FullyQualified"),
              "attributes" -> fields.get("attributes").flatMap(positionOf).getOrElse(Obj()),
              "name"       -> Str(names.resolve(name))
            )
        }

  /** The one class that the type allows, beside no value or a plain one. */
  private def classIn(written: String): Option[String] =
      written.stripPrefix("?").split('|').toList
          .filterNot(t => Scalars.contains(t.toLowerCase)) match
        case name :: Nil
            if ClassName.matches(name) && !NoClass.contains(name.toLowerCase) &&
                !Template.matches(name) => Some(name)
        case _ => None

  private def positionOf(attributes: Value): Option[Value] =
      attributes.objOpt.map(all => Obj.from(all.filter((key, _) => key != "comments")))

  private def docOf(fields: mutable.Map[String, Value]): Option[String] =
      for
        attributes <- fields.get("attributes").flatMap(_.objOpt)
        comments   <- attributes.get("comments").flatMap(_.arrOpt)
        doc        <- comments.reverseIterator.find(typeOf(_).contains("Comment_Doc"))
        text       <- doc.obj.get("text").flatMap(_.strOpt)
      yield text

  private def typeOf(value: Value): Option[String] =
      value.objOpt.flatMap(_.get("nodeType")).flatMap(_.strOpt)

  private def nameOf(value: Value): Option[String] =
      value.objOpt.flatMap(fields =>
          fields.get("parts").flatMap(_.arrOpt).map(_.flatMap(_.strOpt).mkString("\\"))
              .orElse(fields.get("name").flatMap(_.strOpt))
      )

  /** The names that a `use` statement gives to classes, in lower case, with what they stand for. */
  private def aliasesOf(stmt: Value): List[(String, String)] =
      typeOf(stmt) match
        case Some(kind @ ("Stmt_Use" | "Stmt_GroupUse")) =>
            val prefix = stmt.obj.get("prefix").flatMap(nameOf).fold("")(_ + "\\")
            stmt.obj.get("uses").flatMap(_.arrOpt).toList.flatten.flatMap { use =>
                use.obj.get("name").flatMap(nameOf).map { name =>
                  val alias = use.obj.get("alias").flatMap(nameOf)
                      .getOrElse(name.split('\\').last)
                  alias.toLowerCase -> (prefix + name)
                }
            }
        case _ => Nil
end DocTypes
