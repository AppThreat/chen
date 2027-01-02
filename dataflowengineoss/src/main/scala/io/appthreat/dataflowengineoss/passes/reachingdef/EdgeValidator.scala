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
    Identifier,
    StoredNode
}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding

object EdgeValidator:

  /** Determines whether the edge from `parentNode`to `childNode` is valid, according to the given
    * semantics.
    */
  def isValidEdge(childNode: CfgNode, parentNode: CfgNode)(implicit semantics: Semantics): Boolean =
      (childNode, parentNode) match
        case (childNode: Expression, parentNode)
            if isAssignedStatementValue(childNode) && !isArgOfSameCall(parentNode, childNode) =>
            true
        case (childNode: Identifier, parentNode)
            if isNameOfPhpMember(childNode) && !isArgOfSameCall(parentNode, childNode) =>
            !isCallRetval(parentNode)
        case (childNode: Expression, parentNode)
            if isCallRetval(parentNode) || !isValidEdgeToExpression(parentNode, childNode) =>
            false
        case (childNode: Call, parentNode: Expression)
            if isCallRetval(childNode) && childNode.argument.contains(parentNode) =>
            // e.g. foo(x), but there are semantics for `foo` that don't taint its return value
            // in which case we don't want `x` to taint `foo(x)`.
            false
        case (childNode: Call, parentNode: Expression)
            if isPhpFunctionWithoutFlow(childNode, parentNode) => false
        case (childNode: Expression, parentNode: Expression)
            if parentNode.isArgToSameCallWith(
              childNode
            ) && childNode.isDefined && parentNode.isUsed =>
            parentNode.hasDefinedFlowTo(childNode)
        case (_: Expression, _: Expression)                   => true
        case (childNode: Expression, _) if !isRead(childNode) => false
        case (_: Expression, _)                               => true
        case (_, parentNode)                                  => !isCallRetval(parentNode)

  /** The target of an assignment whose value is a statement, PHP's `$x = yield` and `$x = match
    * (...)`: what the statement evaluates to reaches the target from outside the call.
    */
  private def isAssignedStatementValue(target: Expression): Boolean =
      target.argumentIndex == 1 && target.inCall.exists(c =>
          c.name == Operators.assignment && c.argumentOption(2).exists(
            _.isInstanceOf[ControlStructure]
          )
      )

  /** `$name` in `$o->$name`. An access is said to use its object only, since the member is a fixed
    * name in most languages.
    */
  private def isNameOfPhpMember(node: Identifier): Boolean =
      node.argumentIndex == 2 && node.inCall.exists(_.name == Operators.fieldAccess) &&
          ArgumentBinding.isPhp(node)

  /** Whether the semantics of a PHP function say that its result holds nothing of an argument, as
    * that of `substr($s, 0, $n)` holds nothing of `$n`. The argument itself keeps its value.
    */
  private def isPhpFunctionWithoutFlow(call: Call, argument: Expression)(implicit
    semantics: Semantics
  ): Boolean =
      !call.name.startsWith("<operator>") && argument.argumentIndex > 0 &&
          ArgumentBinding.isPhp(call) && semantics.forMethod(call.methodFullName).exists(
            !_.mappings.exists {
                case FlowMapping(ParameterNode(src, _), ParameterNode(dst, _)) =>
                    src == argument.argumentIndex && dst == -1
                case _ => true
            }
          ) && call.argument.contains(argument)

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
            (sameCallSite && parentNode.isUsed && curNode.isDefined || !sameCallSite && isRead(
              curNode
            ))
        case _ =>
            isRead(curNode)

  /** An access is said to use its object only. The key of a PHP element that is written is asked
    * for as well, by a `foreach` over the keys.
    */
  private def isRead(node: Expression)(implicit semantics: Semantics): Boolean =
      node.isUsed || PhpDefUse.isWrittenKey(node) || RubyDefUse.isGivenItsArguments(node)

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
