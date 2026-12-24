package io.appthreat.php2atom.utils

import io.appthreat.php2atom.parser.Domain.*
import io.shiftleft.codepropertygraph.generated.Operators

import scala.collection.mutable

/** The static types of a function body's variables, recovered from declarations alone.
  *
  * A variable has a type when PHP declares it: a parameter with a single class type, or a local
  * whose every write is a plain `= new Foo` of the same class. Any other write (another class or
  * value, a `foreach`, `list()`, `catch`, `global`, `static`, `unset` or `++` target, a `use (&$x)`
  * of a closure) leaves the variable untyped. A body that can write variables by name (`$$v`,
  * `extract()`, `eval`, `include`) types none, except that including Composer's autoloader, named
  * by a path that ends in the literal `vendor/autoload.php`, writes none of them.
  */
object VariableTypes:

  /** The class names a type writes when it is exactly one class (`Foo`, `?Foo`, `Foo|null`), else
    * none: a union or intersection of classes holds no single static type.
    */
  def singleClass(typ: Option[PhpNameExpr]): Option[String] =
      typ.flatMap { t =>
          t.members match
            case single :: Nil
                if !t.name.contains("&") && onlyNullAlternative(t.name, single.name) =>
                Some(single.name)
            case _ => None
      }

  private def onlyNullAlternative(rendered: String, cls: String): Boolean =
      rendered == cls || rendered == s"?$cls" ||
          rendered.split('|').toList.map(_.trim).sorted == List(cls, "null").sorted

  /** What a function body writes: how often each variable, and whether names can be written
    * dynamically.
    */
  final class Writes(
    val counts: Map[String, Int],
    val onlyNew: Map[String, String],
    val dynamic: Boolean
  ):
    def written(name: String): Boolean = counts.getOrElse(name, 0) > 0

  def writesOf(stmts: Seq[PhpNode]): Writes =
    val counts = scala.collection.mutable.HashMap.empty[String, Int]
    // per variable, the class of each plain `= new Foo` written to it
    val news    = scala.collection.mutable.HashMap.empty[String, List[String]]
    var dynamic = false

    def write(name: String): Unit = counts.update(name, counts.getOrElse(name, 0) + 1)

    def targets(expr: PhpExpr): Unit = expr match
      case PhpVariable(PhpNameExpr(name, _, _), _) => write(name)
      case PhpVariable(_, _)                       => dynamic = true
      case PhpListExpr(items, _)                   => items.flatten.foreach(i => targets(i.value))
      case PhpArrayExpr(items, _)                  => items.flatten.foreach(i => targets(i.value))
      case _                                       => ()

    def walk(value: Any): Unit = value match
      case assign: PhpAssignment =>
          targets(assign.target)
          assign.target match
            case PhpVariable(PhpNameExpr(name, _, _), _)
                if assign.assignOp == Operators.assignment && !assign.isRefAssign =>
                assign.source match
                  case PhpNewExpr(PhpNameExpr(cls, _, _), _, _) if !special(cls) =>
                      news.update(name, cls :: news.getOrElse(name, Nil))
                  case _ => ()
            case _ => ()
          walk(assign.target)
          walk(assign.source)
      case unary: PhpUnaryOp if IncDec.contains(unary.operator) =>
          targets(unary.expr)
          walk(unary.expr)
      case foreach: PhpForeachStmt =>
          foreach.keyVar.foreach(targets)
          targets(foreach.valueVar)
          foreach.productIterator.foreach(walk)
      case catchStmt: PhpCatchStmt =>
          catchStmt.variable.foreach(targets)
          catchStmt.stmts.foreach(walk)
      case global: PhpGlobalStmt =>
          global.vars.foreach(targets)
      case unset: PhpUnsetStmt =>
          unset.vars.foreach(targets)
          unset.vars.foreach(walk)
      case static: PhpStaticStmt =>
          static.vars.foreach { v =>
            targets(v.variable)
            v.defaultValue.foreach(walk)
          }
      case closure: PhpClosureExpr =>
          // the body is its own scope; only a by-reference capture writes the enclosing variable
          closure.uses.filter(_.byRef).foreach(u => targets(u.variable))
      case _: PhpMethodDecl | _: PhpClassLikeStmt => ()
      case PhpVariable(_: PhpNameExpr, _)         => ()
      case PhpVariable(inner, _) =>
          dynamic = true
          walk(inner)
      case include: PhpIncludeExpr =>
          if !isComposerAutoload(include.expr) then dynamic = true
          walk(include.expr)
      case _: PhpEvalExpr => dynamic = true
      case call: PhpCallExpr =>
          call.methodName match
            case PhpNameExpr(name, _, _) if call.target.isEmpty && DynamicWriters.contains(name) =>
                dynamic = true
            case _ => ()
          call.productIterator.foreach(walk)
      case nameExpr: PhpNameExpr => ()
      // Before Product, which a List is too: its tail is a field, so that each element would go one
      // call deeper and a long array would overflow the stack
      case it: Iterable[?] => it.foreach(walk)
      case p: Product      => p.productIterator.foreach(walk)
      case _               => ()

    stmts.foreach(walk)
    val only = news.toMap.collect {
        case (name, classes @ (cls :: _))
            if classes.size == counts.getOrElse(name, 0) && classes.forall(_ == cls) =>
            name -> cls
    }
    Writes(counts.toMap, only, dynamic)
  end writesOf

  /** The classes an expression names in the shapes a constant expression can hold (a parameter's
    * default value), as (name node, kind, member): `Foo::BAR` and `Foo::class` (kind `ref`, with
    * the member) and `new Foo` (kind `new`), each with the name node's own position.
    */
  def classReferencesIn(expr: PhpNode): List[(PhpNameExpr, String, String)] =
    val found = mutable.ListBuffer.empty[(PhpNameExpr, String, String)]
    def walk(value: Any): Unit = value match
      case PhpClassConstFetchExpr(name: PhpNameExpr, member, _) =>
          found += ((name, "ref", member.map(_.name).getOrElse("")))
      case PhpNewExpr(name: PhpNameExpr, args, _) =>
          found += ((name, "new", ""))
          args.foreach(walk)
      case _: PhpClosureExpr | _: PhpNameExpr => ()
      // Before Product, which a List is too: its tail is a field, so that each element would go one
      // call deeper and a long array would overflow the stack
      case it: Iterable[?] => it.foreach(walk)
      case p: Product      => p.productIterator.foreach(walk)
      case _               => ()
    walk(expr)
    found.toList

  /** Whether an include path ends in the literal `vendor/autoload.php`: a literal itself, or a
    * concatenation whose last operand is one (`__DIR__ . '/vendor/autoload.php'`).
    */
  private def isComposerAutoload(path: PhpExpr): Boolean = path match
    case literal: PhpString =>
        // the value is held with its quotes
        val written = literal.value.stripPrefix("\"").stripSuffix("\"")
        written == ComposerAutoload || written.endsWith(s"/$ComposerAutoload")
    case PhpBinaryOp(PhpOperators.concatOp, _, last, _) => isComposerAutoload(last)
    case _                                              => false

  private val ComposerAutoload = "vendor/autoload.php"

  private val IncDec =
      Set(
        Operators.postIncrement,
        Operators.postDecrement,
        Operators.preIncrement,
        Operators.preDecrement
      )

  private val DynamicWriters = Set("extract", "parse_str", "eval")

  def special(cls: String): Boolean = SpecialNames.contains(cls.toLowerCase)

  private val SpecialNames = Set("self", "static", "parent")
end VariableTypes
