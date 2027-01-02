package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** The members of `Point = Struct.new(:x, :y)`, of `Data.define(:x, :y)`, and of classes that
  * inherit from one. `Point.new(1, text).x` is not the text.
  */
private[queryengine] object RubyStructs:

  /** The members in the order of the arguments, and whether those have to be named. */
  private case class Members(names: List[String], areNamed: Boolean)

  private val membersByGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Map[(String, String), Members]]()
  )

  private val AnyFile = "*"

  private def membersOf(constructor: Call): Option[Members] =
      New.findPrefixMatchOf(constructor.code).map(_.group(1).split("::").last)
          .filterNot(_ =>
              constructor._callOut.exists {
                  case m: Method => m.code.startsWith("def ")
                  case _         => false
              }
          ).flatMap { name =>
            val known = membersByGraph.computeIfAbsent(constructor.graph, membersIn)
            known.get((constructor.method.filename, name))
                .orElse(known.get((AnyFile, name)))
          }

  private def membersIn(graph: overflowdb.Graph): Map[(String, String), Members] =
    val cpg = new Cpg(graph)
    val assigned = cpg.call.nameExact(Operators.assignment).flatMap(a =>
        for
          name  <- a.argumentOption(1).flatMap(t => Constant.findFirstMatchIn(t.code))
          value <- a.argumentOption(2)
          // a class is assigned to its name as well
          if !value.isInstanceOf[TypeRef]
        yield (a.method.filename, name.group(1)) -> declaredBy(codeOf(value))
    )
    val inherited =
        cpg.typeDecl.isExternal(false).filterNot(_.name.endsWith("<class>")).flatMap(t =>
            t.inheritsFromTypeFullName.filter(Declaration.findPrefixOf(_).isDefined)
                .map(parent => (t.filename, t.name) -> declaredBy(parent))
        )
    val all = (assigned ++ inherited).toList
    // what a class has is not known when another one of the same name has other members
    def only(declared: List[((String, String), Option[Members])]) =
        declared.groupMap(_._1)(_._2).collect { case (name, Some(members) :: Nil) =>
            name -> members
        }
    only(all) ++ only(all.map { case ((_, name), members) => (AnyFile, name) -> members })
  end membersIn

  private def codeOf(value: Expression): String = value match
    case block: Block =>
        block.astChildren.isCall.nameExact("initialize").code.headOption.getOrElse("")
    // `(<tmp-0> = Data).define(:x)`
    case other => other.code.replaceAll("^\\(<tmp-\\d+> = ([\\w:]+)\\)", "$1")

  private def declaredBy(code: String): Option[Members] =
      Declaration.findPrefixMatchOf(code).flatMap { m =>
        val arguments       = m.group(2).split(",").map(_.trim).filter(_.nonEmpty).toList
        val (names, others) = arguments.partition(Member.matches)
        Option.when(names.nonEmpty && others.forall(_.startsWith("keyword_init:")))(
          Members(names.map(_.stripPrefix(":")), others.exists(_.endsWith("true")))
        )
      }

  /** `x` in `point.x`, where `point` was made from such a class in the same method. */
  def memberRead(access: Call, point: AstNode): Option[String] =
      for
        (receiver, name) <- access.name match
          case Operators.fieldAccess =>
              access.argumentOption(1).zip(access.argumentOption(2).collect {
                  case f: FieldIdentifier => f.code
              })
          case name => access.argumentOption(0).map(_ -> name)
        if access.argument.forall(_.argumentIndex < (if access.name == name then 1 else 3))
        made    <- constructorOf(receiver)
        members <- membersOf(made) if members.names.contains(name)
      yield name

  private def constructorOf(receiver: Expression): Option[Call] =
    def made(value: Expression): Option[Call] = value match
      case block: Block => block.astChildren.isCall.nameExact("initialize").headOption
      case _            => None
    receiver match
      case call: Call if call.name == Operators.assignment => call.argumentOption(2).flatMap(made)
      case variable: Identifier if !variable.name.startsWith("<tmp-") =>
          variable.method.ast.isCall.nameExact(Operators.assignment).filter(
            _.argumentOption(1).exists(_.code == variable.name)
          ).argument(2).l match
            case single :: Nil => made(single)
            case _             => None
      case _ => None

  /** Whether an argument of `Point.new(...)` is known to be another member than `name`. */
  def isOther(argument: Expression, constructor: Call, name: String): Boolean =
      constructor.name == "initialize" && argument.argumentIndex > 0 &&
          membersOf(constructor).exists { members =>
              argument.argumentName match
                case Some(own) => members.names.contains(own) && own != name
                case None =>
                    !members.areNamed && !constructor.argument.exists(a =>
                        a.code.startsWith("*") || a.argumentName.isDefined
                    ) && members.names.lift(argument.argumentIndex - 1).exists(_ != name)
          }

  private val New         = """(?:\w+::)*([A-Z]\w*)\.new\b""".r
  private val Constant    = """(?:^|\.|::)([A-Z]\w*)$""".r
  private val Declaration = """^(?:::)?(Struct\.new|Data\.define)\(([^()]*)\)""".r
  private val Member      = """:\w+""".r
end RubyStructs
