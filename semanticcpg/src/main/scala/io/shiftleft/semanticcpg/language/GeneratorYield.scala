package io.shiftleft.semanticcpg.language

import io.shiftleft.codepropertygraph.generated.ControlStructureTypes
import io.shiftleft.codepropertygraph.generated.nodes.{
    CfgNode,
    ControlStructure,
    MethodReturn,
    Return,
    StoredNode
}

/** A `yield` that a frontend keeps as a control structure, because the method goes on after it. */
object GeneratorYield:

  def unapply(node: StoredNode): Option[ControlStructure] =
      node match
        case c: ControlStructure if c.controlStructureType == ControlStructureTypes.YIELD => Some(c)
        case _                                                                            => None

  /** The statements that give a method's caller a value: each `return` and each `yield`. */
  def valuesHandedOut(methodReturn: MethodReturn): List[CfgNode] =
      methodReturn._reachingDefIn.collect {
          case r: Return         => r
          case GeneratorYield(y) => y
      }.toList
