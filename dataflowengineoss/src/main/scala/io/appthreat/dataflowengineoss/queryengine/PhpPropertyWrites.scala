package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{EvaluationStrategies, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.annotation.tailrec

/** The properties that a PHP program changes after an object is made, by name.
  *
  * Once an object is kept in a property or an array, any code may reach it there and write to it. A
  * property that is only set by constructors, as the handler of a route is, keeps its value anyway.
  */
private[queryengine] object PhpPropertyWrites:

  private val byGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Option[Set[String]]]()
  )

  /** None where a property is written whose name is not in the code, as in `$o->$name = $v`. */
  def names(graph: overflowdb.Graph): Option[Set[String]] =
      byGraph.computeIfAbsent(graph, read)

  private def read(graph: overflowdb.Graph): Option[Set[String]] =
    val changing = Cpg(using graph).call.nameExact(Operators.fieldAccess)
        .filter(access => isChanged(access) && !isInConstructor(access)).map(_.argumentOption(2)).l
    val names = changing.collect { case Some(field: FieldIdentifier) => field.canonicalName }
    Option.when(names.size == changing.size)(names.toSet)

  private def isInConstructor(access: Call): Boolean =
      access.method.name == "__construct" && access.argumentOption(1).exists {
          case i: Identifier => i.name == "this"
          case _             => false
      }

  /** Whether the property is written, or its value may be: an element of it, by the function it is
    * given to, by a method that is called on it, or under a second name.
    */
  @tailrec
  private def isChanged(value: Call): Boolean =
      value._astIn.nextOption() match
        case Some(call: Call) if call.name == Operators.indexAccess =>
            value.argumentIndex == 1 && isChanged(call)
        case Some(call: Call) if call.name == Operators.fieldAccess =>
            // `$o->a->b = $v` changes what `a` holds
            value.argumentIndex == 1 && isChanged(call)
        case Some(call: Call) if call.name.startsWith(Operators.assignment) =>
            value.argumentIndex == 1 || TakesReference.findFirstIn(call.code).isDefined ||
            call.argumentOption(1).exists(isIteratedByReference)
        case Some(call: Call) if call.name.startsWith("<operator>") =>
            Increments.contains(call.name)
        case Some(call: Call) if value.argumentIndex == 0 => call.argument.size > 1
        case Some(call: Call) =>
            !OnlyRead.contains(call.name) && (call.argument.size > 1 || takesReference(call))
        case _ => false

  /** `foreach ($o->list as &$v)` writes the list through `$v`. It is iterated under a name of its
    * own.
    */
  private def isIteratedByReference(target: Expression): Boolean =
      target match
        case i: Identifier if i.name.startsWith("iter_tmp") =>
            i.method.ast.isCall.nameExact(Operators.assignment).exists(c =>
                c.code.contains(s"&$$${i.name}->") || c.code.contains(s"& $$${i.name}->")
            )
        case _ => false

  /** Whether a function of the program may write the variable it is given. */
  private def takesReference(call: Call): Boolean =
      call._callOut.collectAll[Method].filterNot(_.isExternal).parameter
          .exists(_.evaluationStrategy == EvaluationStrategies.BY_REFERENCE)

  private val TakesReference = "=\\s*&".r

  private val Increments = Set(
    Operators.preIncrement,
    Operators.postIncrement,
    Operators.preDecrement,
    Operators.postDecrement
  )

  private val OnlyRead =
      PhpFrameworkSemantics.Php.functionsByValue ++ ObjectUses.PhpReadOnly ++
          Set("call_user_func", "call_user_func_array", "count", "echo", "empty", "encaps", "print")
end PhpPropertyWrites
