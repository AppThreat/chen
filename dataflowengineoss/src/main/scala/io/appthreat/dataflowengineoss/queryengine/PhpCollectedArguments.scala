package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, PhpCallbacks}

/** The arguments that a PHP function collects in one parameter, `$rest` of `f($a, ...$rest)` or the
  * second one of `__call($name, $arguments)`.
  */
object PhpCollectedArguments:

  /** The key under which the array `param` holds `argument`: its position among the arguments that
    * are collected, or its name. None when `param` collects nothing, and when the key is not known,
    * as for the elements of `...$more` and for what `call_user_func` hands on.
    */
  def keyOf(argument: Expression, param: MethodParameterIn): Option[String] =
      if !ArgumentBinding.isPhp(param) then None
      else
        argument._argumentIn.collectFirst { case call: Call => call }.flatMap { call =>
          def isMagic = PhpCallbacks.isMagicCall(call, param.method)
          def isUnpacked = argument match
            case c: Call => ArgumentBinding.IterableUnpackCalls.contains(c.name)
            case _       => false
          val first =
              if PhpCallbacks.of(call, param.method).isDefined || isUnpacked then None
              else if param.isVariadic then Option.unless(isMagic)(param.index)
              else Option.when(param.index == 2 && isMagic)(1)
          first.filter(argument.argumentIndex >= _).map(position =>
              argument.argumentName.getOrElse((argument.argumentIndex - position).toString)
          )
        }

  /** Whether `param` collects arguments. */
  def collects(argument: Expression, param: MethodParameterIn): Boolean =
      ArgumentBinding.isPhp(param) && (param.isVariadic || param.index == 2 &&
          argument._argumentIn.collectFirst { case call: Call => call }
              .exists(PhpCallbacks.isMagicCall(_, param.method)))
end PhpCollectedArguments
