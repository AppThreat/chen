package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.generated.nodes.CfgNode
import io.shiftleft.semanticcpg.language.*

import java.util.BitSet
import scala.collection.mutable

/** Which nodes of a method run after another one, and which run before it on every path. The
  * answers are kept as bit sets, because a long method is asked for thousands of its nodes.
  */
private[reachingdef] class CfgOrder:

  private val numbers    = mutable.LongMap.empty[Int]
  private val following  = mutable.LongMap.empty[Nodes]
  private val dominating = mutable.LongMap.empty[Nodes]

  private def number(node: CfgNode): Int =
      numbers.getOrElseUpdate(node.id(), numbers.size)

  final class Nodes private[CfgOrder] (members: BitSet):
    def contains(node: CfgNode): Boolean = numbers.get(node.id()).exists(members.get)

  /** The nodes that may run after `node`, itself among them only when it may run again. */
  def after(node: CfgNode): Nodes =
      following.getOrElseUpdate(
        node.id(), {
            val seen = new BitSet
            val work = mutable.Stack[CfgNode](node)
            while work.nonEmpty do
              work.pop()._cfgOut.foreach {
                  case next: CfgNode =>
                      val n = number(next)
                      if !seen.get(n) then
                        seen.set(n)
                        work.push(next)
                  case _ =>
              }
            Nodes(seen)
        }
      )

  /** The nodes that run before `node` on every path to it. */
  def dominatorsOf(node: CfgNode): Nodes =
      dominating.getOrElseUpdate(
        node.id(), {
            val members = new BitSet
            node.dominatedBy.foreach(d => members.set(number(d)))
            Nodes(members)
        }
      )
end CfgOrder
