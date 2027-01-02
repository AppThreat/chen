package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.semanticsloader.{FlowMapping, FlowSemantic, Semantics}
import io.shiftleft.codepropertygraph.generated.nodes.{Call, Method}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isPhp
import io.shiftleft.semanticcpg.utils.PhpCallbacks

/** The declared semantics of the functions a call runs, as they apply to the arguments of the call.
  */
object CallSemantics:

  def of(call: Call)(implicit semantics: Semantics): Iterator[FlowSemantic] =
    val callees = call._callOut.collect { case m: Method => m }
    if !callees.hasNext then Iterator.empty
    else
      val first = callees.next()
      if !callees.hasNext then semantics.forMethod(first.fullName).iterator
      else ofSeveral(call, first :: callees.toList).iterator

  /** Whether nothing the function is given comes out of it, as for a sanitizer. What it is given
    * may keep its value.
    */
  def blocks(callee: Method)(implicit semantics: Semantics): Boolean =
      semantics.forMethod(callee.fullName).exists(blocks)

  private def blocks(semantic: FlowSemantic): Boolean =
      semantic.mappings.forall {
          case FlowMapping(from, to) => from == to
          case _                     => false
      }

  /** The functions of PHP or a library that the call runs by a value and whose result is its own,
    * as for `$f($x)` and `array_map($f, $a)`. None where it may also run something else.
    */
  def namesRun(call: Call): Option[List[String]] =
      if !isPhp(call) ||
        PhpCallbacks.of(call).exists(_.result != PhpCallbacks.Result.OfCallback) ||
        call._callOut.exists {
            case m: Method => !m.isExternal
            case _         => false
        }
      then None
      else Some(PhpCallbacks.namesRun(call)).filter(_.nonEmpty)

  /** Whether the call runs a function it is given by value, and that can only be a sanitizer:
    * `call_user_func("esc_html", $x)`.
    */
  def callsBackSanitizer(call: Call)(implicit semantics: Semantics): Boolean =
      namesRun(call).exists(_.forall(name => semantics.forMethod(name).exists(blocks))) || call
          ._callOut.drop(1).hasNext && isPhp(call) &&
          onlySanitizers(call, call._callOut.collect { case m: Method => m }.toList)

  // The parameters of a function called back are not the arguments of `call_user_func`, so what is
  // declared for them says nothing about these. Only a call that can run nothing but sanitizers
  // is one itself.
  private def onlySanitizers(call: Call, callees: List[Method])(implicit
    semantics: Semantics
  ): Boolean =
      PhpCallbacks.of(call).exists(_.result == PhpCallbacks.Result.OfCallback) && {
          val calledBack = callees.filter(PhpCallbacks.of(call, _).isDefined)
          calledBack.nonEmpty && calledBack.forall(blocks) && !PhpCallbacks.mayCallUnknown(call)
      }

  private def returnsOnlyOfCallbacks(call: Call, callees: List[Method]): Boolean =
      PhpCallbacks.of(call).exists(_.result == PhpCallbacks.Result.OfCallback) &&
          callees.exists(PhpCallbacks.of(call, _).isDefined) && !PhpCallbacks.mayCallUnknown(call)

  private def ofSeveral(call: Call, callees: List[Method])(implicit
    semantics: Semantics
  ): List[FlowSemantic] =
    val applying =
        if PhpCallbacks.of(call).isEmpty || !isPhp(call) || onlySanitizers(call, callees) then
          callees
        // the result is then that of the functions called back, which the walk enters
        else if returnsOnlyOfCallbacks(call, callees) then Nil
        else callees.filter(PhpCallbacks.of(call, _).isEmpty)
    applying.flatMap(m => semantics.forMethod(m.fullName))
end CallSemantics
