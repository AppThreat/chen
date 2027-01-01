package io.appthreat

import io.shiftleft.codepropertygraph.generated.nodes.{
    Declaration,
    Expression,
    Identifier,
    Literal,
    Method
}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding

import scala.collection.mutable

package object dataflowengineoss:

  /** Names of the methods that hold a file's or package's global scope. A literal assigned there
    * initialises a global (see [[globalFromLiteral]]).
    */
  val GlobalScopeMethodNames: Seq[String] = Seq("<module>", ":package")

  def globalFromLiteral(lit: Literal): Iterator[Expression] = lit.start
      .where(_.inAssignment.method.nameExact(GlobalScopeMethodNames*))
      .inAssignment
      .argument(1)

  def identifierToFirstUsages(node: Identifier): List[Identifier] =
      node.refsTo.flatMap(identifiersFromCapturedScopes).l

  def identifiersFromCapturedScopes(i: Declaration): List[Identifier] =
      capturingScopes(i).iterator.ast.isIdentifier
          .nameExact(i.name)
          .sortBy(x => (x.lineNumber, x.columnNumber))
          .l

  /** The functions that capture the variable. A PHP closure need not name what a closure inside it
    * captures in turn, so those inside are among them: `fn() => fn() => $x`.
    */
  private def capturingScopes(variable: Declaration): List[Method] =
    val scopes  = mutable.LinkedHashMap.empty[Long, Method]
    val pending = mutable.Queue[Declaration](variable)
    while pending.nonEmpty do
      pending.dequeue().capturedByMethodRef.referencedMethod.foreach { scope =>
          if scopes.put(scope.id(), scope).isEmpty && ArgumentBinding.isPhp(scope) then
            pending ++= scope.local.nameExact(variable.name)
                .filter(_.closureBindingId.isDefined)
      }
    scopes.values.toList
end dataflowengineoss
