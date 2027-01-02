package io.appthreat.x2cpg.passes.callgraph

import io.appthreat.x2cpg.passes.callgraph.RubyBlockLinker.*
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, Operators}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, RubyBlocks}

import scala.collection.mutable

/** Links the calls of blocks, procs and lambdas to their code. Ruby hands a block to a method
  * beside its arguments, where `yield x`, which the frontend writes as `<proc-param-0>.call(x)`, or
  * `block.call(x)` runs it. A lambda can also be kept in a variable, an instance variable, a
  * constant or a hash, or be given as an argument or returned.
  *
  * The pass works out which functions each variable can hold, from assignments, from the calls that
  * hand them on and from what methods return, until nothing changes. It then links
  *   - each `f.call(x)` to the functions `f` can hold;
  *   - a call outside the project that is given one in a variable, as `xs.each(&f)` is, to that
  *     function. The call is tagged [[RubyBlocks.GivenBlockTag]]: what the function receives is not
  *     at the same place among the arguments of the call.
  *
  * Runs after the other callee linkers, whose edges tell which methods a block is handed to.
  */
class RubyBlockLinker(cpg: Cpg) extends CpgPass(cpg):

  /** What can hold a function: a variable by its declaration, a field by its name, a method by what
    * it returns.
    */
  private val held = mutable.HashMap.empty[Holder, mutable.LinkedHashSet[Held]]

  private lazy val localsByBinding: Map[String, List[Local]] =
      cpg.local.filter(_.closureBindingId.isDefined).l.groupBy(_.closureBindingId.get)

  /** A variable that a block uses is a copy there of the variable of the method around it. */
  private lazy val outerOf: Map[Long, Declaration] =
      cpg.all.collect { case binding: ClosureBinding => binding }.flatMap { binding =>
          binding._refOut.collect { case d: Declaration => d }.flatMap(d =>
              binding.closureBindingId.toList.flatMap(id => localsByBinding.getOrElse(id, Nil))
                  .map(_.id() -> d)
          )
      }.toMap

  private def variable(declaration: Declaration): Holder =
    val outermost = Iterator.iterate(Option(declaration))(_.flatMap(d => outerOf.get(d.id())))
        .takeWhile(_.isDefined).take(32).flatten.toList.last
    Variable(outermost.id())

  private def holderOf(e: Expression): Option[Holder] = e match
    case i: Identifier => i._refOut.collectFirst { case d: Declaration => variable(d) }
    case c: Call if c.name == Operators.fieldAccess =>
        c.argumentOption(2).collect { case f: FieldIdentifier => Field(f.canonicalName) }
    case _ => None

  /** A call without arguments, `f.to_proc`, is written as a field access. */
  private def called(call: Call): String =
      if call.name != Operators.fieldAccess then call.name
      else
        call.argumentOption(2).collect { case f: FieldIdentifier => f.code }.getOrElse("")

  private def calleesOf(call: Call): List[Method] =
      call._callOut.collect { case m: Method if !m.isExternal => m }.toList

  /** The functions that `e` can be when it is called. */
  private def functionsIn(e: Expression): Set[Method] =
      heldBy(e).filterNot(_.isElement).map(_.function)

  private def heldBy(e: Expression): Set[Held] = e match
    case ref: MethodRef => ref._refOut.collect { case m: Method => Held(m, false) }.toSet
    case block: Block =>
        val children = block.astChildren.collectAll[Expression].l
        // `Proc.new { ... }` allocates an object and hands the block to its constructor, as does
        // `Fiber.new { ... }`, which `resume` runs
        children.collectFirst {
            case c: Call if c.name == "initialize" && MadeOfBlock.findPrefixOf(c.code).isDefined =>
                c.argument.collectAll[MethodRef].flatMap(heldBy).toSet
        }.getOrElse(children.lastOption.toSet.flatMap(heldBy))
    case call: Call if call.name == Operators.assignment =>
        call.argumentOption(2).toSet.flatMap(heldBy)
    case call: Call if call.name == Operators.conditional || call.name == Operators.logicalOr =>
        call.argument.filter(_.argumentIndex > (if call.name == Operators.conditional then 1
                                                else 0))
            .flatMap(heldBy).toSet
    case call: Call if call.name == Operators.arrayInitializer =>
        call.argument.flatMap(heldBy).filterNot(_.isElement).map(_.copy(isElement = true)).toSet
    case call: Call if MakesProc(call.name) && call.argument.exists(_.isInstanceOf[MethodRef]) =>
        call.argument.collectAll[MethodRef].flatMap(heldBy).toSet
    // the elements of a hash or an array are not told apart
    case call: Call if call.name == Operators.indexAccess =>
        call.argumentOption(1).toSet.flatMap(heldBy).filter(_.isElement).map(_.copy(isElement =
            false
        ))
    case call: Call if ReadsElement(called(call)) && calleesOf(call).isEmpty =>
        receiverOf(call).toSet.flatMap(elementsIn)
    case call: Call if GivesSame(called(call)) =>
        call.argument.find(_.argumentIndex <= 1).toSet.flatMap(heldBy)
    // `handlers ||= []`
    case branches: ControlStructure =>
        branches.astChildren.collectAll[Block].flatMap(
          _.astChildren.collectAll[Expression].lastOption
        )
            .flatMap(heldBy).toSet
    case e =>
        val returned = e match
          // `make.(x)` of `make = ->(x) { ->(y) { x + y } }`
          case call: Call if ProcCalls.contains(call.name) =>
              call.argumentOption(0).toList.flatMap(functionsIn).flatMap(f =>
                  held.getOrElse(Returned(f.id()), Nil)
              )
          case call: Call => calleesOf(call).flatMap(m => held.getOrElse(Returned(m.id()), Nil))
          case _          => Nil
        holderOf(e).toList.flatMap(held.getOrElse(_, Nil)).toSet ++ returned

  private def receiverOf(call: Call): Option[Expression] =
      call.argumentOption(if call.name == Operators.fieldAccess then 1 else 0)

  /** The functions in a list or hash, also in the one that `handlers[:name]` is. */
  private def elementsIn(e: Expression): Set[Held] = e match
    case call: Call if call.name == Operators.indexAccess =>
        call.argumentOption(1).toSet.flatMap(elementsIn)
    case i: Identifier if i.name.startsWith("<tmp-") =>
        ownElements(i) ++ temporaries.getOrElse(variable(i), Nil).collect { case c: Call => c }
            .flatMap(elementsIn)
    case _ => ownElements(e)

  private def ownElements(e: Expression): Set[Held] =
      heldBy(e).filter(_.isElement).map(_.copy(isElement = false))

  /** The variable that `e` is, also where a temporary stands for it. */
  private def holdersOf(e: Expression): List[Holder] = e match
    case i: Identifier if i.name.startsWith("<tmp-") =>
        temporaries.getOrElse(variable(i), Nil).flatMap(holdersOf)
    case block: Block =>
        block.astChildren.collectAll[Expression].lastOption.toList.flatMap(holdersOf)
    case branches: ControlStructure =>
        branches.astChildren.collectAll[Block].flatMap(holdersOf).toList.distinct
    case call: Call if call.name == Operators.assignment =>
        call.argumentOption(1).toList.flatMap(holdersOf)
    case call: Call if call.name == Operators.indexAccess =>
        call.argumentOption(1).toList.flatMap(holdersOf)
    case _ => holderOf(e).toList

  private def variable(i: Identifier): Option[Holder] =
      i._refOut.collectFirst { case d: Declaration => variable(d) }

  private lazy val temporaries: Map[Option[Holder], List[Expression]] =
      cpg.call.nameExact(Operators.assignment).filter(_.argument.size == 2).flatMap(a =>
          a.argument(1) match
            case i: Identifier if i.name.startsWith("<tmp-") => Some(variable(i) -> a.argument(2))
            case _                                           => None
      ).toList.groupMap(_._1)(_._2)

  /** `handlers << handler` */
  private def addElement(call: Call): Boolean =
      call.argument.filter(_.argumentIndex > 0).l.lastOption.exists { added =>
        val functions = functionsIn(added).map(Held(_, true))
        functions.nonEmpty &&
        receiverOf(call).toList.flatMap(holdersOf).count(add(_, functions)) > 0
      }

  /** `handlers.each { |handler| ... }`: the block is given what the list holds. */
  private def handElements(call: Call): Boolean =
      receiverOf(call).toSet.flatMap(elementsIn) match
        case none if none.isEmpty => false
        case functions =>
            call.argument.collectAll[MethodRef].flatMap(_._refOut).collect {
                case block: Method => block
            }.flatMap(_.parameter.filter(_.index > 0)).count(p => add(variable(p), functions)) > 0

  /** What the assignment makes its target hold. */
  private def assign(assignment: Call): Boolean =
      assignment.argument(1) match
        case element: Call if element.name == Operators.indexAccess =>
            val functions = functionsIn(assignment.argument(2)).map(Held(_, true))
            element.argumentOption(1).flatMap(holderOf).exists(add(_, functions))
        case target => holderOf(target).exists(add(_, heldBy(assignment.argument(2))))

  private def add(holder: Holder, functions: Iterable[Held]): Boolean =
      functions.nonEmpty && {
          val known = held.getOrElseUpdate(holder, mutable.LinkedHashSet.empty)
          functions.count(f => known.sizeIs < MaxFunctions && known.add(f)) > 0
      }

  override def run(builder: DiffGraphBuilder): Unit =
    val references = cpg.methodRef.l
    if references.nonEmpty then
      val assignments = cpg.call.nameExact(Operators.assignment).filter(_.argument.size == 2).l
      val calls       = cpg.call.filterNot(_.name.startsWith("<operator>")).l
      val linked      = calls.map(c => c -> calleesOf(c)).filter(_._2.nonEmpty)
      val unlinked    = calls.filter(c => calleesOf(c).isEmpty)
      val added       = unlinked.filter(c => AddsElement(c.name))
      val procs       = calls.filter(c => ProcCalls.contains(c.name))
      val blocks      = unlinked.filter(_.argument.exists(_.isInstanceOf[MethodRef]))
      val returns = cpg.ret.flatMap(r =>
          r.astChildren.collectAll[Expression].map(r.method -> _)
      ).l

      var changed = true
      var rounds  = 0
      while changed && rounds < MaxRounds do
        rounds += 1
        changed = assignments.count(assign) > 0
        changed |= returns.count((m, e) => add(Returned(m.id()), heldBy(e))) > 0
        changed |= added.count(addElement) > 0
        changed |= blocks.count(handElements) > 0
        changed |= procs.count(c =>
            handOver(c, c.argumentOption(0).toList.flatMap(functionsIn).distinct)
        ) > 0
        changed |= linked.count((call, callees) => handOver(call, callees)) > 0

      // `f[x]` is a call when `f` is a function
      cpg.call.nameExact(Operators.indexAccess).foreach { call =>
          call.argumentOption(1).toList.flatMap(functionsIn).distinct.foreach(f =>
              builder.addEdge(call, f, EdgeTypes.CALL)
          )
      }
      calls.foreach { call =>
          if ProcCalls.contains(call.name) then
            call.argumentOption(0).toList.flatMap(functionsIn).distinct.foreach(f =>
                builder.addEdge(call, f, EdgeTypes.CALL)
            )
          else if calleesOf(call).isEmpty then
            val passed = call.argument.filter(a => a.argumentIndex > 0).l.lastOption.filterNot(
              _.isInstanceOf[MethodRef]
            ).toList.flatMap(functionsIn).distinct
            if passed.nonEmpty then
              passed.foreach(f => builder.addEdge(call, f, EdgeTypes.CALL))
              val tag = NewTag().name(RubyBlocks.GivenBlockTag).value("")
              builder.addNode(tag)
              builder.addEdge(call, tag, EdgeTypes.TAGGED_BY)
      }
    end if
  end run

  /** What the parameters of the callees can hold after this call. */
  private def handOver(call: Call, callees: List[Method]): Boolean =
    val arguments =
        call.argument.filter(_.argumentIndex != 0).map(a => a -> heldBy(a)).filter(
          _._2.nonEmpty
        ).l
    arguments.nonEmpty && callees.count { callee =>
      val parameters = callee.parameter.l
      val last       = call.argument.l.maxByOption(_.argumentIndex)
      arguments.count { (argument, functions) =>
        val positional = ArgumentBinding.parametersBound(argument, parameters)
        val block =
            parameters.filter(p => last.contains(argument) && RubyBlocks.isBlockParameter(p))
        (positional ++ block).distinct.count(p => add(variable(p), functions)) > 0
      } > 0
    } > 0
end RubyBlockLinker

object RubyBlockLinker:
  private val ProcCalls = Set("call", "yield", "resume")

  private def MakesProc(name: String): Boolean = name == "proc" || name == "lambda"

  private val GivesSame = Set("to_proc", "freeze", "dup", "clone", "itself")

  private val ReadsElement =
      Set("fetch", "dig", "first", "last", "pop", "shift", "sample", "detect", "find")

  private val AddsElement = Set("<<", "push", "append", "unshift", "prepend", "add", "store")

  /** A function that a variable holds, itself or as an element of the hash or array it holds. */
  private case class Held(function: Method, isElement: Boolean)

  private sealed trait Holder
  private case class Variable(declaration: Long) extends Holder
  private case class Field(name: String)         extends Holder
  private case class Returned(method: Long)      extends Holder

  private val MadeOfBlock = """(?:::)?(?:Proc|Fiber)\.new\b""".r

  private val MaxRounds = 10

  /** Which of more functions than this a variable holds says little. */
  private val MaxFunctions = 25
end RubyBlockLinker
