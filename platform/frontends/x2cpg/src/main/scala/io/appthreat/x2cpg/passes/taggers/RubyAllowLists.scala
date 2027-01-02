package io.appthreat.x2cpg.passes.taggers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{ControlStructureTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** The reads of a value in a Ruby program that only run when the value was found in a list that is
  * written in the program: `x` in `system(x)` of
  * {{{
  *   return unless %w[ls ps].include?(x)
  *   system(x)
  * }}}
  *
  * A read counts only where the check must have passed: in the branch it guards, or after a
  * statement that leaves the method when it fails. It does not count once the variable is assigned
  * or changed again. A text is no list, `"ls ps".include?("s p")` being true, and neither is one
  * whose elements are computed.
  */
class RubyAllowLists(atom: Cpg):

  import RubyAllowLists.*

  def checkedReads: List[Expression] =
    val inBranches = atom.controlStructure.controlStructureTypeExact(ControlStructureTypes.IF)
        .flatMap { branch =>
            branch.condition.headOption.toList.flatMap { condition =>
                readsGuardedBy(condition, branch.whenTrue.l, branch.whenFalse.l, branch)
            }
        }
    val inChoices = atom.call.nameExact(Operators.conditional).flatMap { choice =>
        choice.argumentOption(1).toList.flatMap(
          readsGuardedBy(
            _,
            choice.argumentOption(2).toList,
            choice.argumentOption(3).toList,
            choice
          )
        )
    }
    // `ok?(x) && system(x)`, `ok?(x) or return`
    val inOperators =
        atom.call.nameExact(Operators.logicalAnd, Operators.logicalOr).flatMap { both =>
            both.argumentOption(1).zip(both.argumentOption(2)).toList.flatMap { (first, second) =>
                if both.name == Operators.logicalAnd then
                  readsGuardedBy(first, second :: Nil, Nil, both)
                else readsGuardedBy(first, Nil, second :: Nil, both)
            }
        }
    (inBranches ++ inChoices ++ inOperators).toList.distinctBy(_.id())
  end checkedReads

  /** The calls that return nothing but elements of such a list: `x.presence_in(LIST)`, `xs & LIST`
    * and `xs.select { |x| LIST.include?(x) }`.
    */
  def chosenValues: List[Call] =
    val picked = atom.call.nameExact("presence_in").filter(_.argumentOption(1).exists(isList(_)))
    val shared = atom.call.nameExact(Operators.and, "&").filter(_.argument.exists(isList(_)))
    val selected = atom.call.nameExact("select", "filter", "find_all", "find", "detect").filter {
        call =>
            !isHash(receiverOf(call)) &&
            call.argument.collectAll[MethodRef].flatMap(_._refOut).collectAll[Method].exists {
                block =>
                    // of `|key, value|` only one is looked up
                    block.parameter.filter(_.index > 0).name.l match
                      case List(element) =>
                          returnedIfListed(block, holds = true).contains(element)
                      case _ => false
            }
    }
    (picked ++ shared ++ selected).toList.distinctBy(_.id())

  /** Whether it is known to be a hash, of which `select { |key| ... }` looks the keys up. */
  private def isHash(receiver: Option[Expression]): Boolean = receiver.exists {
      case i: Identifier =>
          i.method.ast.isCall.nameExact(Operators.assignment).exists(a =>
              a.argumentOption(1).flatMap(nameOf).contains(i.name) &&
                  a.argumentOption(2).exists(isHashLiteral)
          )
      case e => isHashLiteral(e) || e.code.stripPrefix("self.") == "params"
  }

  /** `{ "a" => x }`, which the frontend writes as a block that fills a temporary. */
  private def isHashLiteral(e: Expression): Boolean = e match
    case b: Block => b.astChildren.isCall.headOption.exists(
          _.argumentOption(2).exists(isHashLiteral)
        )
    case c: Call => c.name == "<operator>.hashInitializer"
    case _       => false

  /** What is in a list whenever the method returns something that holds, or does not hold. */
  private def returnedIfListed(method: Method, holds: Boolean): Set[String] =
      method.methodReturn.toReturn.l match
        case List(single) =>
            single.astChildren.headOption.map(listedWhen(_, holds)).getOrElse(Set.empty)
        case _ => Set.empty

  private def readsGuardedBy(
    condition: AstNode,
    whenTrue: List[AstNode],
    whenFalse: List[AstNode],
    statement: AstNode
  ): List[Expression] =
    // `if ok?(x) && (x = gets)`
    def isKept(value: String) =
        !condition.ast.exists(changes(_, value.takeWhile(_ != '[')))
    val listed    = listedWhen(condition, holds = true).filter(isKept)
    val notListed = listedWhen(condition, holds = false).filter(isKept)
    if listed.isEmpty && notListed.isEmpty then Nil
    else
      lazy val after = statementsAfter(statement)
      listed.toList.flatMap(value =>
          reads(value, whenTrue.flatMap(statementsOf)) ++
              (if whenFalse.exists(b => leaves(b) || resets(b, value)) then reads(value, after)
               else Nil)
      ) ++ notListed.toList.flatMap(value =>
          reads(value, whenFalse.flatMap(statementsOf)) ++
              (if whenTrue.exists(b => leaves(b) || resets(b, value)) then reads(value, after)
               else Nil)
      )
  end readsGuardedBy

  /** The values that must be in a list when the condition holds, or when it does not. */
  private def listedWhen(condition: AstNode, holds: Boolean, calls: Int = 1): Set[String] =
      condition match
        case c: Call if c.name == Operators.logicalNot || c.name == Operators.not =>
            c.argumentOption(1).map(listedWhen(_, !holds, calls)).getOrElse(Set.empty)
        case c: Call if c.name == Operators.logicalAnd || c.name == Operators.logicalOr =>
            val parts = c.argument.l.map(listedWhen(_, holds, calls))
            if (c.name == Operators.logicalAnd) == holds then parts.flatten.toSet
            else parts.reduceOption(_.intersect(_)).getOrElse(Set.empty)
        case c: Call if holds && c.name == Operators.equals || !holds && c.name == NotEquals =>
            c.argument.l match
              case List(text: Literal, value) if isText(text) => valueOf(value).toSet
              case List(value, text: Literal) if isText(text) => valueOf(value).toSet
              case _                                          => Set.empty
        case c: Call if holds && Contains(c.name) || !holds && c.name == "exclude?" =>
            c.argumentOption(1).flatMap(valueOf).filter(_ => receiverOf(c).exists(isList(_))).toSet
        case c: Call if holds && c.name == "in?" =>
            c.argumentOption(0).flatMap(valueOf).filter(_ =>
                c.argumentOption(1).exists(isList(_))
            ).toSet
        // `allowed?(x)`, a method of the program that looks the value up
        case c: Call if calls > 0 && !c.name.startsWith("<operator>.logical") =>
            c._callOut.collectAll[Method].filterNot(_.isExternal).l match
              case List(method) =>
                  method.methodReturn.toReturn.l match
                    case List(single) =>
                        single.astChildren.headOption.toList.flatMap(listedWhen(
                          _,
                          holds,
                          calls - 1
                        ))
                            .flatMap(valueOutside(_, method, c)).toSet
                    case _ => Set.empty
              case _ => Set.empty
        case _ => Set.empty

  /** What the caller calls a value of the method: an argument, or the same element of `params`. */
  private def valueOutside(value: String, method: Method, call: Call): Option[String] =
      if value.startsWith("params[") || value.startsWith("@") then Some(value)
      else
        method.parameter.nameExact(value).filter(_.index > 0).headOption.flatMap(p =>
            call.argumentOption(p.index).filter(_.argumentName.isEmpty).flatMap(valueOf)
        )

  /** The name of a value that stays the same until it is assigned: a variable, an instance variable
    * or an element of `params`. Its text or symbol is in the list when the value is.
    */
  private def valueOf(e: Expression): Option[String] = e match
    case i: Identifier if i.name.startsWith("<tmp-") =>
        // the subject of a `case`
        i.method.ast.isCall.nameExact(Operators.assignment).filter(
          _.argumentOption(1).exists(_.code == i.name)
        ).l match
          case List(subject) => subject.argumentOption(2).filter(_ != i).flatMap(valueOf)
          case _             => None
    case c: Call if c.name == Operators.fieldAccess && SameText(fieldOf(c)) =>
        c.argumentOption(1).flatMap(valueOf)
    case _ => nameOf(e)

  private def nameOf(e: AstNode): Option[String] = e match
    case i: Identifier if i.name != "self" && !i.name.startsWith("<tmp-") => Some(i.name)
    case p: MethodParameterIn                                             => Some(p.name)
    case c: Call if c.name == Operators.fieldAccess && fieldOf(c).startsWith("@") =>
        Some(fieldOf(c))
    case c: Call if c.name == Operators.indexAccess && ElementOfParams.matches(c.code) =>
        Some(c.code.replaceAll("""\[(?::|["'])(\w+)["']?\]""", "[$1]"))
    case _ => None

  /** The reads of the value in the statements up to the one that may change it. */
  private def reads(value: String, statements: List[AstNode]): List[Expression] =
    val root = value.takeWhile(_ != '[')
    val functions =
        statements.headOption.toList.flatMap(s => methodOf(s).toList.flatMap(functionsIn))
    if functions.exists(f => f.ast.exists(changes(_, root))) then Nil
    else
      // another method of the object may assign an instance variable
      def callsOwn(s: AstNode) = value.startsWith("@") && s.ast.isCall.exists(_._callOut.exists {
          case m: Method => !m.isExternal
          case _         => false
      })
      val (same, rest) = statements.span(s => !s.ast.exists(changes(_, root)) && !callsOwn(s))
      // the arguments of the first such call are read before it runs
      val last = rest.headOption.filterNot(_.ast.exists(changes(_, root))).toList
      val direct = (same ++ last).flatMap(_.ast.collectAll[Expression]
          .filter(nameOf(_).contains(value)))
      val inFunctions =
          if rest.nonEmpty then Nil
          else
            same.flatMap(functionsIn).filterNot(f =>
                f.parameter.name.exists(_ == root) || f.local.name.exists(_ == s"$root;")
            ).flatMap(_.ast.collectAll[Expression].filter(nameOf(_).contains(value)))
      direct ++ inFunctions
  end reads

  private def methodOf(node: AstNode): Option[Method] =
      node.inAst.collectAll[Method].headOption

  /** The blocks and lambdas written in the node, and those in them. */
  private def functionsIn(node: AstNode): List[Method] =
    val seen = mutable.LinkedHashMap.empty[Long, Method]
    def add(n: AstNode): Unit =
        n.ast.collectAll[MethodRef].flatMap(_._refOut).collectAll[Method].foreach { m =>
            if !seen.contains(m.id()) then
              seen(m.id()) = m
              add(m)
        }
    add(node)
    seen.values.toList

  private def changes(node: AstNode, root: String): Boolean = node match
    case c: Call if Assignments.contains(c.name) =>
        c.argumentOption(1).exists(target =>
            nameOf(target).exists(n => n == root || n.startsWith(s"$root[")) ||
                target.code.startsWith(s"$root[")
        )
    case c: Call if Changes(c.name) || c.name.endsWith("!") =>
        c.argumentOption(0).exists(r => nameOf(r).exists(_.takeWhile(_ != '[') == root))
    // a call without arguments
    case c: Call
        if c.name == Operators.fieldAccess && (fieldOf(c).endsWith("!") ||
            fieldOf(c) == "clear") =>
        c.argumentOption(1).exists(r => nameOf(r).exists(_.takeWhile(_ != '[') == root))
    case _ => false

  /** Whether nothing after the node runs: it returns, raises or ends the turn of a loop. */
  private def leaves(node: AstNode): Boolean = node match
    case _: Return => true
    case b: Block  => b.astChildren.lastOption.exists(leaves)
    case c: ControlStructure =>
        Leaving(c.controlStructureType) ||
        c.controlStructureType == ControlStructureTypes.IF &&
        c.whenTrue.exists(leaves) && c.whenFalse.exists(leaves)
    case c: Call if c.name == Operators.logicalAnd =>
        // `redirect_to root_path and return`
        c.argumentOption(1).collect { case first: Call => first }.exists(r => Responds(r.name)) &&
        c.argumentOption(2).exists(leaves)
    case c: Call => Aborts(c.name)
    case _       => false

  /** Whether the branch ends with a fixed value for the variable: `x = "id"`. */
  private def resets(branch: AstNode, value: String): Boolean = branch match
    case b: Block => b.astChildren.lastOption.exists(resets(_, value))
    case c: Call if c.name == Operators.assignment =>
        c.argumentOption(1).flatMap(nameOf).contains(value) &&
        c.argumentOption(2).exists(_.isInstanceOf[Literal])
    case _ => false

  private def statementsOf(node: AstNode): List[AstNode] = node match
    case b: Block => b.astChildren.l
    case other    => other :: Nil

  private def statementsAfter(statement: AstNode): List[AstNode] =
      statement.astParent match
        case b: Block => b.astChildren.dropWhile(_ != statement).drop(1).l
        case _        => Nil

  private def receiverOf(call: Call): Option[Expression] =
      call._receiverOut.collectFirst {
          case access: Call if access.name == Operators.fieldAccess => access
      }.flatMap(_.argumentOption(1)).orElse(call.argumentOption(0)).map(held)

  /** `SORTS` in `(<tmp-0> = SORTS).include?` */
  private def held(e: Expression): Expression = e match
    case c: Call if c.name == Operators.assignment && c.code.startsWith("<tmp-") =>
        c.argumentOption(2).getOrElse(c)
    case _ => e

  /** Whether the expression is a list that the program itself writes down. */
  private def isList(e: Expression, depth: Int = MaxDepth): Boolean =
      depth > 0 && (e match
        case c: Call if c.name == Operators.arrayInitializer =>
            c.argument.nonEmpty && c.argument.forall(isFixed)
        case c: Call if c.name == Operators.fieldAccess && ConstantName.matches(fieldOf(c)) =>
            isListConstant(fieldOf(c), depth)
        case t: TypeRef => isListConstant(t.code.split("::").last, depth)
        case c: Call if c.name == Operators.fieldAccess && Columns(fieldOf(c)) => true
        case c: Call if c.name == Operators.fieldAccess && SameList(fieldOf(c)) =>
            c.argumentOption(1).map(held).exists(isList(_, depth - 1))
        // `LIST.map(&:to_s)`
        case c: Call if c.name == "map" && c.argument(1).code.startsWith(":to_") =>
            receiverOf(c).exists(isList(_, depth - 1))
        // `Set["a", "b"]`, `Set.new(%w[a b])`
        case c: Call if c.name == Operators.indexAccess && c.argumentOption(1).exists(isSet) =>
            c.argument.drop(1).nonEmpty && c.argument.drop(1).forall(isFixed)
        case b: Block if b.ast.isCall.nameExact("initialize").exists(c => isSet(c)) =>
            b.ast.isCall.nameExact("initialize").argument(1).exists(isList(_, depth - 1))
        case i: Identifier => isListVariable(i, depth)
        case c: Call       => isOwnList(c, depth)
        case _             => false
      )

  private def isSet(e: Expression): Boolean = e.code.stripPrefix("self.").startsWith("Set")

  /** `when /a/` compares as well, and lets other texts pass. */
  private def isText(literal: Literal): Boolean =
      !literal.code.startsWith("/") && !literal.code.startsWith("%r") &&
          !literal.code.contains("..")

  private def isFixed(e: Expression): Boolean = e match
    case _: Literal | _: TypeRef => true
    case c: Call => c.name == Operators.fieldAccess && ConstantName.matches(fieldOf(c)) ||
        c.name == "<operator>.association" && c.argumentOption(1).exists(isFixed)
    case _ => false

  private lazy val constants: Map[String, List[Expression]] =
      atom.call.nameExact(Operators.assignment).flatMap { a =>
          a.argumentOption(1).map(_.code.stripPrefix("self.")).filter(ConstantName.matches)
              .zip(a.argumentOption(2))
      }.toList.groupMap(_._1)(_._2)

  /** The constants to which the program adds elements, as by `LIST << x` and `LIST[k] = x`. */
  private lazy val grown: Set[String] =
    def constantOf(e: Expression): Option[String] = e match
      case t: TypeRef => Some(t.code.split("::").last)
      case c: Call if c.name == Operators.fieldAccess =>
          Some(fieldOf(c)).filter(ConstantName.matches)
      case c: Call if c.name == Operators.assignment => c.argumentOption(2).flatMap(constantOf)
      case _                                         => None
    val changed = atom.call.filter(c => Changes(c.name)).flatMap(c =>
        receiverOf(c).orElse(c.argumentOption(1))
    )
    val written = atom.call.nameExact(Operators.assignment).flatMap(_.argumentOption(1))
        .collect { case c: Call if c.name == Operators.indexAccess => c }
        .flatMap(_.argumentOption(1))
    (changed ++ written).flatMap(constantOf).toSet

  private def isListConstant(name: String, depth: Int): Boolean =
      constants.getOrElse(name, Nil) match
        case Nil                       => false
        case _ if grown.contains(name) => false
        case values                    => values.forall(v => isList(v, depth - 1) || isFixedHash(v))

  /** `{ "name" => "users.name" }`, which is written in the program with all that it holds. */
  private def isFixedHash(value: Expression): Boolean = value match
    // `{ "a" => "b" }.freeze`
    case c: Call if c.name == Operators.fieldAccess && fieldOf(c) == "freeze" =>
        c.argumentOption(1).map(held).exists(isFixedHash)
    case _ =>
        isHashLiteral(value) && !value.ast.exists {
            case i: Identifier => i.name != "self" && !i.name.startsWith("<tmp-")
            case c: Call => !Builds(c.name) && !isFixed(c) &&
                !(c.name == Operators.indexAccess && c.code.startsWith("<tmp-"))
            case _ => false
        }

  /** A local variable that only ever holds such a list. */
  private def isListVariable(variable: Identifier, depth: Int): Boolean =
    val method = variable.method
    val values = method.ast.isCall.nameExact(Operators.assignment)
        .filter(_.argumentOption(1).exists(t => nameOf(t).contains(variable.name)))
        .flatMap(_.argumentOption(2)).l
    values.nonEmpty && values.forall(v => isList(v, depth - 1) || isFixedHash(v)) &&
    !(method :: functionsIn(method)).exists(_.ast.exists {
        case c: Call if c.name == Operators.assignment =>
            c.argumentOption(1).exists(_.code.startsWith(s"${variable.name}["))
        case node => !isAssignment(node) && changes(node, variable.name)
    })

  private def isAssignment(node: AstNode): Boolean = node match
    case c: Call => c.name == Operators.assignment
    case _       => false

  /** `sortable_columns`, a method of the program that returns such a list. */
  private def isOwnList(call: Call, depth: Int): Boolean =
      call._callOut.collectAll[Method].filterNot(_.isExternal).l match
        case List(method) =>
            val returned =
                method.methodReturn.toReturn.flatMap(_.astChildren).collectAll[Expression].l
            returned.nonEmpty && returned.forall(isList(_, depth - 1))
        case _ => false

  private def fieldOf(access: Call): String =
      access.argumentOption(2).collect { case f: FieldIdentifier => f.code }.getOrElse("")
end RubyAllowLists

object RubyAllowLists:
  private val MaxDepth = 6

  private val Builds =
      Set(Operators.assignment, Operators.arrayInitializer, "<operator>.hashInitializer")

  private val NotEquals    = "<operator>.notEquals"
  private val ConstantName = """[A-Z]\w*""".r

  /** `params[:sort]` and `params[:user][:name]` */
  private val ElementOfParams = """params(?:\[(?::\w+|"\w+"|'\w+')\])+""".r

  private val Contains = Set("include?", "member?", "key?", "has_key?", "value?", "has_value?")
  private val SameText = Set("to_s", "to_sym")

  /** Names that the database gives to the columns of a table. */
  private val Columns  = Set("column_names", "attribute_names")
  private val SameList = Set("freeze", "keys", "values", "to_a", "to_set", "sort", "uniq")

  private val Assignments = Operators.assignment :: List(
    "Plus",
    "Or",
    "And",
    "Minus",
    "Multiplication"
  ).map(Operators.assignment + _)

  private val Changes =
      Set("<<", "<operator>.shiftLeft", "replace", "concat", "insert", "prepend", "push", "append")

  private val Leaving  = Set(ControlStructureTypes.THROW, ControlStructureTypes.BREAK)
  private val Aborts   = Set("raise", "fail", "abort", "exit", "halt", "throw")
  private val Responds = Set("redirect_to", "render", "head")
end RubyAllowLists
