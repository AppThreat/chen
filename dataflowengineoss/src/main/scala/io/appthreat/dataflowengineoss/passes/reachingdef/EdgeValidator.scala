package io.appthreat.dataflowengineoss.passes.reachingdef

import io.appthreat.dataflowengineoss.semanticsloader.{PassThroughMapping, Semantics}
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.dataflowengineoss.queryengine.CallSemantics
import io.appthreat.dataflowengineoss.queryengine.Engine.isOutputArgOfInternalMethod
import io.appthreat.dataflowengineoss.semanticsloader.{
    FlowMapping,
    ParameterNode,
    PassThroughMapping,
    Semantics
}
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.{
    Call,
    ControlStructure,
    CfgNode,
    Expression,
    StoredNode
}
import io.shiftleft.semanticcpg.language.*

object EdgeValidator:

  /** Determines whether the edge from `parentNode`to `childNode` is valid, according to the given
    * semantics.
    */
  def isValidEdge(childNode: CfgNode, parentNode: CfgNode)(implicit semantics: Semantics): Boolean =
      (childNode, parentNode) match
        case (childNode: Expression, parentNode)
            if isAssignedStatementValue(childNode) && !isArgOfSameCall(parentNode, childNode) =>
            true
        case (childNode: Expression, parentNode)
            if isCallRetval(parentNode) || !isValidEdgeToExpression(parentNode, childNode) =>
            false
        case (childNode: Call, parentNode: Expression)
            if isCallRetval(childNode) && childNode.argument.contains(parentNode) =>
            // e.g. foo(x), but there are semantics for `foo` that don't taint its return value
            // in which case we don't want `x` to taint `foo(x)`.
            false
        case (childNode: Expression, parentNode: Expression)
            if parentNode.isArgToSameCallWith(
              childNode
            ) && childNode.isDefined && parentNode.isUsed =>
            parentNode.hasDefinedFlowTo(childNode)
        case (_: Expression, _: Expression)                  => true
        case (childNode: Expression, _) if !childNode.isUsed => false
        case (_: Expression, _)                              => true
        case (_, parentNode)                                 => !isCallRetval(parentNode)

  /** The target of an assignment whose value is a statement, PHP's `$x = yield` and `$x = match
    * (...)`: what the statement evaluates to reaches the target from outside the call.
    */
  private def isAssignedStatementValue(target: Expression): Boolean =
      target.argumentIndex == 1 && target.inCall.exists(c =>
          c.name == Operators.assignment && c.argumentOption(2).exists(
            _.isInstanceOf[ControlStructure]
          )
      )

  private def isArgOfSameCall(node: CfgNode, target: Expression): Boolean =
      node match
        case e: Expression => e.inCall.exists(target.inCall.contains)
        case _             => false

  private def isValidEdgeToExpression(parNode: CfgNode, curNode: Expression)(implicit
    semantics: Semantics
  ): Boolean =
      parNode match
        case parentNode: Expression =>
            val sameCallSite = parentNode.inCall.l == curNode.start.inCall.l
            !(sameCallSite && isOutputArgOfInternalMethod(parentNode)) &&
            (sameCallSite && parentNode.isUsed && curNode.isDefined || !sameCallSite && curNode.isUsed)
        case _ =>
            curNode.isUsed

  private def isCallRetval(parentNode: StoredNode)(implicit semantics: Semantics): Boolean =
      parentNode match
        case call: Call =>
            semantics.forMethod(call.methodFullName) match
              case Some(sem) =>
                  !sem.mappings.exists {
                      case FlowMapping(_, ParameterNode(dst, _)) => dst == -1
                      case PassThroughMapping                    => true
                      case _                                     => false
                  }
              case None => CallSemantics.callsBackSanitizer(call)
        case _ =>
            false
end EdgeValidator
