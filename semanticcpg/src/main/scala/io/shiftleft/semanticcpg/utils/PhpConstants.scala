package io.shiftleft.semanticcpg.utils

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** The constants that `define("NAME", $value)` and `const NAME = $value;` make in PHP. */
object PhpConstants:

  /** The values, of those that the project gives to a constant, that `read` can have. Scripts that
    * run on their own often use the same name, so a file that defines the constant reads its own
    * value. This does not hold where the definition depends on a condition: in `defined("DIR") ||
    * define("DIR", "x")`, another file may have come first.
    */
  def readBy(read: CfgNode, values: List[Expression]): List[Expression] =
    lazy val own = fileOf(read).fold(Nil)(file => values.filter(fileOf(_).contains(file)))
    if values.sizeIs > 1 && own.exists(isAlwaysDefined) then own else values

  private def fileOf(node: CfgNode): Option[String] = Option(node.method).map(_.filename)

  /** Whether the code of a file defines or assigns the value under no condition. */
  def isAlwaysDefined(value: Expression): Boolean =
      value.inCall.headOption.exists { definition =>
          Iterator.iterate[AstNode](definition.astParent)(_.astParent)
              .dropWhile(n => n.isInstanceOf[Block] || n.isInstanceOf[NamespaceBlock]).nextOption().exists {
                  case m: Method => m.name.startsWith("<")
                  case _         => false
              }
      }
end PhpConstants
