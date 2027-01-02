package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.queryengine.Engine.methodsForCall
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, PhpCallbacks}

import scala.collection.concurrent.TrieMap

/** The arguments of a PHP call that none of the functions it may run does anything with.
  *
  * A call that is nested too deep is not entered, and then its result and its object count as
  * holding every argument. An argument whose parameter is not read, or is only tested or handed to
  * another parameter that is not read, can be in neither. A method of a class that inherits from
  * the one the call is linked to may run as well.
  */
private[queryengine] object PhpUnusedParameters:

  private val MaxDepth = 4

  /** Functions that read the variables or the arguments of their caller without naming them. */
  private val ReadsUnnamed =
      Set(
        "compact",
        "eval",
        "func_get_arg",
        "func_get_args",
        "get_defined_vars",
        "include",
        "include_once",
        "require",
        "require_once"
      )

  private val known = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, TrieMap[Long, Boolean]]()
  )

  def isUnused(argument: Expression, call: Call): Boolean = isUnused(argument, call, 0)

  private def isUnused(argument: Expression, call: Call, depth: Int): Boolean =
      depth < MaxDepth && ArgumentBinding.isPhp(call) && argument.argumentIndex > 0 &&
          PhpCallbacks.of(call).isEmpty && {
              val linked  = methodsForCall(call)
              val callees = linked.flatMap(m => m :: PhpReceivers.overriding(m).getOrElse(Nil))
              linked.nonEmpty && linked.forall(PhpReceivers.overriding(_).isDefined) &&
              callees.distinct.forall { callee =>
                  !callee.isExternal && MethodExplorability.isExplorable(callee) && {
                      val parameters =
                          ArgumentBinding.parametersBound(argument, callee.parameter.l)
                      parameters.nonEmpty && parameters.forall(isUnread(_, depth))
                  }
              }
          }

  private def isUnread(parameter: MethodParameterIn, depth: Int): Boolean =
    val ofGraph = known.computeIfAbsent(parameter.graph, _ => TrieMap.empty[Long, Boolean])
    ofGraph.get(parameter.id()) match
      case Some(answer) => answer
      case None =>
          val answer = !readsUnnamed(parameter.method) && parameter._refIn.forall {
              case use: Identifier =>
                  use.inCall.nextOption().exists(call =>
                      PhpPlainValues.onlyTests(call) || isUnused(use, call, depth + 1)
                  )
              // captured by a closure
              case _ => false
          }
          // a negative answer may be due to the depth
          if answer || depth == 0 then ofGraph.put(parameter.id(), answer)
          answer

  private def readsUnnamed(method: Method): Boolean =
      method._callViaContainsOut.exists(c => ReadsUnnamed.contains(c.name)) ||
          method.ast.isIdentifier.exists(_.code.startsWith("$$"))
end PhpUnusedParameters
