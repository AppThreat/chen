package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.queryengine.Engine.argToOutputParams
import io.appthreat.dataflowengineoss.semanticsloader.Semantics
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{
    DispatchTypes,
    EvaluationStrategies,
    Languages,
    Operators
}
import io.shiftleft.codepropertygraph.generated.nodes
import io.shiftleft.codepropertygraph.generated.nodes.{
    AstNode,
    Call,
    CfgNode,
    Expression,
    FieldIdentifier,
    Identifier,
    Method,
    MethodParameterIn,
    MethodParameterOut,
    MethodRef
}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.NoResolve
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, Limits, PhpCallbacks, RubyBlocks}
import org.slf4j.{Logger, LoggerFactory}

import scala.collection.concurrent.TrieMap

/** Creation of new tasks from results of completed tasks.
  */
class TaskCreator(context: EngineContext, parameterArguments: ParameterArguments):

  /** With more properties to ask for, the object is followed as a whole. */
  private val MaxPropertiesAsked = 8

  private val logger: Logger = LoggerFactory.getLogger(this.getClass)

  /** For a given list of results and sources, generate new tasks.
    */
  def createFromResults(results: Vector[ReachableByResult]): Vector[ReachableByTask] =
    val newTasks = tasksForParams(results) ++ tasksForUnresolvedOutArgs(results)
    removeTasksWithLoopsAndTooHighCallDepth(newTasks)

  private def removeTasksWithLoopsAndTooHighCallDepth(tasks: Vector[ReachableByTask])
    : Vector[ReachableByTask] =
    val tasksWithValidCallDepth = tasks.filterNot(t => isTooDeep(t.callDepth))
    tasksWithValidCallDepth.filter { t =>
        !t.taskStack.isLastRepeated
    }

  private def isTooDeep(callDepth: Int): Boolean =
      context.config.maxCallDepth != -1 && callDepth > context.config.maxCallDepth

  /** Whether the walk went into the Ruby block that has the parameter by what the block returns. A
    * walk that left the block by this parameter before, and is back in another way, did not: each
    * entry is made up for once, or the walk would have no bound.
    */
  private def cameThroughValueOf(param: MethodParameterIn, path: SharedPath): Boolean =
      ArgumentBinding.isRuby(param) && param.method.name.startsWith("<lambda>") && {
          val returned = param.method.methodReturn
          path.iterator.drop(1).map(_.node).find(n => n == returned || n == param)
              .contains(returned)
      }

  /** Create new tasks from all results that start in a parameter. In essence, we want to traverse
    * to corresponding arguments of call sites, but we need to be careful here not to create
    * unrealizable paths. We achieve this by holding a call stack in results.
    *
    * Case 1: we expanded into a callee that we identified on the way, e.g., a method `y =
    * transform(x)`, and we have reached the parameter of that method (`transform`). Upon doing so,
    * we recorded the call site that we expanded in `result.callSite`. We would now like to continue
    * exploring from the corresponding argument at that call site only.
    *
    * Case 2: walking backward from the sink, we have only expanded into callers so far, that is,
    * the call stack is empty. In this case, the next tasks need to explore each call site to the
    * method.
    */
  private def tasksForParams(results: Vector[ReachableByResult]): Vector[ReachableByTask] =
      startsAtParameter(results).flatMap { result =>
        val param = result.path.head.node.asInstanceOf[MethodParameterIn]
        // a `**kwargs` first read as `kwargs["cmd"]` holds only what a keyword `cmd` (or an
        // unpacked mapping) passed it - unless the path leaves the callee through the parameter's
        // out side, carrying the caller's argument past the call rather than reading it
        val inCallee = result.path.iterator.drop(1).map(_.node).takeWhile {
            case node: CfgNode => node.method == param.method
            case _             => false
        }.toList
        val key = Option.when(
          ArgumentBinding.isKeywordVariadic(param) &&
              !inCallee.exists(_.isInstanceOf[MethodParameterOut])
        )(inCallee.headOption.flatMap(ArgumentBinding.keyRead(_, inCallee.lift(1)))).flatten
        lazy val element = fieldAskedOf(param, result.path.tail)
        val rubyElement = Option.when(ArgumentBinding.isRuby(param) && !param.code.contains(":"))(
          RubyElements.of(param, result.path.tail, SharedPath.Empty, None)
        ).flatten
        def readByKey(args: List[Expression]): List[Expression] =
            args.filter(arg =>
                key.forall(k =>
                    arg.argumentName.forall(n => n == k || n == ArgumentBinding.MappingUnpackName)
                ) && (!PhpCollectedArguments.collects(arg, param) ||
                    FieldAsked.mayBeElement(arg, param, element)) &&
                    rubyElement.forall(RubyElements.canHold(arg, _))
            )
        result.callSiteStack match
          case callSite :: tail if !isReachedBySharing(param, callSite) =>
              // Case 1
              readByKey(parameterArguments.atCallSite(param, callSite)).map { arg =>
                  ReachableByTask(
                    result.taskStack :+ TaskFingerprint(
                      arg,
                      tail,
                      result.callDepth - 1,
                      fieldAskedOf(arg, result.path)
                    ),
                    result.path
                  )
              }
          case stack =>
              // Case 2. A Ruby walk that left the callee through a field it shares with this method
              // has as many calls on it as before, and one that came into a block through its value
              // is back in the method around it.
              val depth =
                  if cameThroughValueOf(param, result.path) then result.callDepth - 1
                  else if stack.isEmpty || !ArgumentBinding.isRuby(param) then result.callDepth + 1
                  else result.callDepth
              val arguments = parameterArguments.atAllCallSites(param)
                  .filter(arg =>
                      PhpReceivers.canPass(arg, result.path) &&
                          RubyObjects.canPass(arg, result.path)
                  )
              readByKey(arguments).map { arg =>
                  ReachableByTask(
                    result.taskStack :+ TaskFingerprint(
                      arg,
                      List(),
                      depth,
                      fieldAskedOf(arg, result.path)
                    ),
                    result.path
                  )
              }
        end match
      }

  /** Whether the walk came to a PHP or Ruby function through a value it shares with another one,
    * such as a static property, a global or an instance variable, and not through `callSite`. Any
    * call may have passed the parameter then.
    */
  private def isReachedBySharing(param: MethodParameterIn, callSite: Call): Boolean =
      (ArgumentBinding.isPhp(param) || ArgumentBinding.isRuby(param)) &&
          !parameterArguments.isCalled(param, callSite)

  /** Returns only those results that start at a parameter node.
    */
  private def startsAtParameter(results: Vector[ReachableByResult]) =
      results.collect {
          case r: ReachableByResult if r.path.head.node.isInstanceOf[MethodParameterIn] => r
      }

  /** Create new tasks from all results that end in an output argument, including return arguments.
    * In this case, we want to traverse to corresponding method output parameters and method return
    * nodes respectively.
    */
  private def tasksForUnresolvedOutArgs(results: Vector[ReachableByResult])
    : Vector[ReachableByTask] =

    val outArgsAndCalls = results.map(x => (x, x.outputArgument, x.path, x.callDepth))

    val forCalls = outArgsAndCalls.flatMap { case (result, outArg, path, callDepth) =>
        outArg.toList.flatMap {
            case call: Call =>
                val callees = NoResolve.getCalledMethods(call).toList
                    .filter(PhpReceivers.canRun(call, _, result.callSiteStack))
                val resultOrigin = ResultOrigin(call, callees)(using context.semantics)
                val methodReturns =
                    callees.filter(resultOrigin.isFollowed).methodReturn.map(y => (call, y))

                def handedOn(args: Iterable[Expression]): Vector[ReachableByTask] =
                    withinExpansionLimit(args.toVector.map { arg =>
                        ReachableByTask(
                          result.taskStack :+
                              TaskFingerprint(
                                arg,
                                result.callSiteStack,
                                callDepth,
                                if ArgumentBinding.isPhp(arg) then fieldAskedOf(arg, path) else None
                              ),
                          path
                        )
                    })
                def everyArgument =
                    (call.receiver.l ++ call.argument.l).filterNot(resultOrigin.function.contains)

                lazy val byCallee = methodReturns.map { case (call, methodReturn) =>
                    val method = methodReturn.method
                    val returnStatements =
                        GeneratorYield.valuesHandedOut(methodReturn)
                    // Explorability, not externality: a callee the engine can descend into
                    // (internal with a body, or an external method parsed with its body by
                    // `python-deps=full`) is descended into via its return statements. Only an
                    // opaque callee - external and bodyless, or a stub - gets the permissive
                    // default in which every argument and the receiver taint the call result.
                    if !MethodExplorability.isExplorable(method) then
                      handedOn(everyArgument)
                    else if summaryProvesUntaintableReturn(method) then
                      Vector.empty
                    else if isTooDeep(callDepth + 1) &&
                      resultOrigin.isFoundByValue(result.callSiteStack)
                    then
                      // The body of this callee is out of reach, so the call counts as one that
                      // is not resolved. Of a hook, only the value it filters is returned.
                      resultOrigin.valueOfHook.map(handedOn(_)).getOrElse {
                          val (receivers, others) = everyArgument
                              .filterNot(PhpUnusedParameters.isUnused(_, call))
                              .partition(PassedObjects.isReceiverOf(_, call))
                          handedOn(others) ++ receivers.distinct.flatMap(receiver =>
                              propertiesReadBy(method, receiver) match
                                case None => handedOn(List(receiver))
                                // the reads stand on the path in place of the walk to them
                                case Some(reads) => reads.toVector.flatMap { read =>
                                      val stack = call :: result.callSiteStack
                                      read.method.parameter.find(_.name == "this").map { self =>
                                        val newPath = PathElement(self, stack) ::
                                            PathElement(read, stack) :: path
                                        ReachableByTask(
                                          result.taskStack :+ TaskFingerprint(
                                            receiver,
                                            result.callSiteStack,
                                            callDepth,
                                            fieldAskedOf(receiver, newPath)
                                          ),
                                          newPath
                                        )
                                      }
                                    }
                          )
                      }
                    else
                      // With the call on the stack, a path can go through the function for one call
                      // and then for another. Without it, both pass the same place, and a path
                      // that is joined from two parts must not.
                      val atReturn = if ArgumentBinding.isPhp(call) then
                        call :: result.callSiteStack
                      else result.callSiteStack
                      val newPath = PathElement(methodReturn, atReturn) :: path
                      returnStatements.toVector.map { returnStatement =>
                        val taskStack =
                            result.taskStack :+ TaskFingerprint(
                              returnStatement,
                              call :: result.callSiteStack,
                              callDepth + 1,
                              fieldAskedOf(returnStatement, newPath)
                            )
                        ReachableByTask(taskStack, newPath)
                      }
                    end if
                }.toVector
                resultOrigin.unfilteredValue.orElse(resultOrigin.refiredValue(
                  result.callSiteStack
                )).map(handedOn(_)).getOrElse(
                  calleesWithinExpansionLimit(byCallee) ++
                      resultOrigin.valueOfUnknownHandler.map(handedOn(_)).getOrElse(
                        Vector.empty
                      ) ++ valuesOfBreaks(call).map { value =>
                        val end = PathElement(value.method.methodReturn, result.callSiteStack)
                        ReachableByTask(
                          result.taskStack :+
                              TaskFingerprint(value, result.callSiteStack, callDepth + 1),
                          end :: path
                        )
                      }
                )
            case _ => Vector.empty
        }
    }

    val forArgs = outArgsAndCalls.flatMap { case (result, args, path, callDepth) =>
        args.toList.flatMap {
            case arg: Expression =>
                val outParams = PassedObjects.followed(
                  arg,
                  result.callSiteStack,
                  if ArgumentBinding.isPhp(arg) then fieldAskedOf(arg, path.tail) else None
                )
                // PHP passes a copy, so past the call the variable holds what it held before. With
                // no call site on the stack the output parameter leads there. It is followed only
                // in functions that were called back. Following it in every callee takes the
                // query many times as long on a large project.
                // A Ruby variable holds the same object past the call. Where the callee is not
                // followed, the walk goes on to what the variable held before.
                val pastCall = Option.when(
                  (ArgumentBinding.isPhp(arg) &&
                      result.callSiteStack.exists(PhpCallbacks.of(_).isDefined) &&
                      isReadAfterCall(arg, path) &&
                      !argToOutputParams(arg).exists(isByReference)) ||
                      (ArgumentBinding.isRuby(arg) && outParams.isEmpty &&
                          result.callSiteStack.nonEmpty && isReadAfterCall(arg, path))
                )(ReachableByTask(
                  result.taskStack :+ TaskFingerprint(arg, result.callSiteStack, callDepth),
                  path
                ))
                // The body of a method that is called on a PHP object is out of reach, so the
                // object counts as holding what the method was given.
                val intoObject = Option.when(
                  ArgumentBinding.isPhp(arg) && isTooDeep(callDepth + 1) && outParams.nonEmpty &&
                      arg.argumentIndex == 0
                )(withinExpansionLimit(
                  arg.inCall.headOption.toVector.flatMap(call =>
                      call.argument.filter(_.argumentIndex > 0)
                          .filterNot(PhpUnusedParameters.isUnused(_, call))
                  )
                      .map(passed =>
                          ReachableByTask(
                            result.taskStack :+
                                TaskFingerprint(passed, result.callSiteStack, callDepth),
                            path
                          )
                      )
                )).getOrElse(Vector.empty)
                pastCall ++ intoObject ++ withinExpansionLimit(outParams.toVector
                    // Only callees the engine can explore have output parameters worth
                    // expanding into; a bodyless external method's "out parameter" is the
                    // permissive default's fiction, not a place taint can pass through.
                    .filter(p => MethodExplorability.stopsWalkAtCallSite(p.method))
                    .filter(p =>
                        arg.inCall.headOption.forall(
                          PhpReceivers.canRun(_, p.method, result.callSiteStack)
                        )
                    )
                    .filterNot(summaryProvesUntaintableOutParam)
                    .map { p =>
                      val newStack =
                          arg.inCall.headOption.map { x =>
                              x :: result.callSiteStack
                          }.getOrElse(result.callSiteStack)
                      ReachableByTask(
                        result.taskStack :+ TaskFingerprint(
                          p,
                          newStack,
                          callDepth + 1,
                          fieldAskedOf(p, path)
                        ),
                        path
                      )
                    })
            case _ => Vector.empty
        }
    }

    val forMethodRefs = outArgsAndCalls.flatMap { case (result, outArg, path, callDepth) =>
        outArg.toList.flatMap {
            case methodRef: MethodRef =>
                val methodReturns = methodRef._refOut.collectAll[Method].methodReturn
                methodReturns.flatMap { methodReturn =>
                  val returnStatements =
                      GeneratorYield.valuesHandedOut(methodReturn).filter(isResultOfBlock(
                        methodRef,
                        _
                      ))
                  val newPath = PathElement(methodReturn, result.callSiteStack) :: path
                  returnStatements.map { returnStatement =>
                    val taskStack =
                        result.taskStack :+ TaskFingerprint(
                          returnStatement,
                          result.callSiteStack,
                          callDepth + 1
                        )
                    ReachableByTask(taskStack, newPath)
                  }
                }
            case _ => Vector.empty
        }
    }
    forCalls ++ forArgs ++ forMethodRefs
  end tasksForUnresolvedOutArgs

  /** Ruby: what `break v` in the block given to a method of the project makes the call return. */
  private def valuesOfBreaks(call: Call): Vector[nodes.Return] =
      if !ArgumentBinding.isRuby(call) then Vector.empty
      else
        call.argument.collectAll[MethodRef].flatMap(_._refOut).collectAll[Method]
            .flatMap(_.methodReturn.toReturn).filter(RubyBlocks.endsCall).toVector

  /** Ruby: the value of the block of `each` is dropped, except for that of a `break`. */
  private def isResultOfBlock(block: MethodRef, returned: nodes.StoredNode): Boolean =
      returned match
        case r: nodes.Return if ArgumentBinding.isRuby(block) =>
            block._argumentIn.collectFirst { case c: Call => c }.forall(c =>
                RubyBlocks.returnsBlockValue(c) || RubyBlocks.endsCall(r)
            )
        case _ => true

  /** The reads of its object that a method out of reach may return, when they are few. */
  private def propertiesReadBy(method: Method, receiver: Expression): Option[List[Expression]] =
      receiver match
        case _: Identifier =>
            PassedObjects.propertiesRead(method).filter(_.sizeIs <= MaxPropertiesAsked)
        case _ => None

  /** Whether the walk came to `arg`, the head of `path`, from a use of the variable after the call
    * and not from the call itself or an expression around it. The read of a property is left out:
    * which properties of the object the function sets is not known.
    */
  private def isReadAfterCall(arg: Expression, path: SharedPath): Boolean =
      path.lift(1).map(_.node).exists { next =>
        val calls = next match
          case c: Call       => c :: c.inCall.l
          case e: Expression => e.inCall.l
          case _             => Nil
        val isAround = Iterator.iterate[AstNode](arg)(_.astParent)
            .takeWhile(n => n != null && !n.isInstanceOf[Method]).contains(next)
        !isAround && !calls.exists(c =>
            c.name == Operators.fieldAccess || arg.inCall.contains(c)
        )
      }

  private def isByReference(param: MethodParameterOut): Boolean =
      param.paramIn.exists(_.evaluationStrategy == EvaluationStrategies.BY_REFERENCE)

  /** When method flow summaries are enabled, an output parameter whose summary proves it carries no
    * taint from any origin can be skipped: exploring the callee for a flow into it would find
    * nothing. With summaries disabled or absent this is always false, so behaviour is unchanged.
    */
  private def summaryProvesUntaintableOutParam(param: MethodParameterOut): Boolean =
      context.config.useSummaries &&
          context.config.summaries.get(param.method.fullName)
              .exists(summary => !summary.paramOutTaintable(param.index))

  /** When method flow summaries are enabled, a callee whose summary proves its return value carries
    * no taint from any origin (no formal parameter and no internal source reaches the return) can
    * be skipped when tracing backward from a tainted call result: descending into its return
    * statements would find nothing. With summaries disabled or absent this is always false, so
    * behaviour is unchanged.
    */
  private def summaryProvesUntaintableReturn(method: Method): Boolean =
      context.config.useSummaries &&
          context.config.summaries.get(method.fullName)
              .exists(summary => !summary.returnTaintable)

  private def fieldAskedOf(node: CfgNode, path: SharedPath): Option[String] =
      FieldAsked.of(node, path, SharedPath.Empty, None)

  // `maxOutputArgsExpansion` bounds how many alternatives one step of the walk may fan out to: the
  // arguments of one opaque call, the out parameters behind one argument, the callees of one call.
  // It is applied to each step on its own, so that a step over the limit costs no other step its
  // tasks. The return statements of a callee are not alternatives to choose between, they are that
  // method's body, and are all followed.
  private def withinExpansionLimit(tasks: Vector[ReachableByTask]): Vector[ReachableByTask] =
      if tasks.sizeIs <= maxAlternatives(tasks) then tasks
      else overExpansionLimit(tasks.size)

  private def calleesWithinExpansionLimit(
    byCallee: Vector[Vector[ReachableByTask]]
  ): Vector[ReachableByTask] =
    val callees = byCallee.count(_.nonEmpty)
    if callees <= byCallee.find(_.nonEmpty).fold(callees)(maxAlternatives) then byCallee.flatten
    else overExpansionLimit(callees)

  /** A PHP call can be linked to more methods than a step has alternatives in other languages. */
  private def maxAlternatives(tasks: Vector[ReachableByTask]): Int =
      if tasks.headOption.exists(t => ArgumentBinding.isPhp(t.sink)) then
        math.max(context.config.maxOutputArgsExpansion, Limits.PhpAlternatives)
      else context.config.maxOutputArgsExpansion

  private def overExpansionLimit(alternatives: Int): Vector[ReachableByTask] =
    logger.debug(
      s"Not following a step with $alternatives alternatives, over the limit"
    )
    Vector.empty
end TaskCreator

/** Which callees give a call its result. All of them do, except where PHP calls a function back:
  * `array_filter($a, $f)` returns elements of `$a` and `array_map($f, $a)` what `$f` returns.
  */
private class ResultOrigin(call: Call, callees: List[Method])(implicit semantics: Semantics):
  private lazy val isPhp = ArgumentBinding.isPhp(call)

  private val dispatcher =
      if callees.sizeIs < 2 then None
      else
        PhpCallbacks.of(call).filter(_ =>
            callees.exists(PhpCallbacks.of(call, _).isDefined)
        ).filter(_ => isPhp)

  /** The argument that is the result as it stands, when nothing is known to change it. */
  def unfilteredValue: Option[List[Expression]] =
      PhpCallbacks.unfilteredValue(call, callees).filter(_ => isPhp)

  /** What the call returns of its arguments if it runs a hook. */
  def valueOfHook: Option[List[Expression]] =
      dispatcher.flatMap(_ => PhpCallbacks.valueOfHook(call))

  /** The value of a filter that is run again by one of its own handlers. The handlers are being
    * followed already, and following them once more from each of them grows with every level.
    */
  def refiredValue(callSites: List[Call]): Option[List[Expression]] =
      dispatcher.filter(d =>
          d.function == PhpCallbacks.NoFunction && callSites.exists(isSameHook)
      ).flatMap(_ => PhpCallbacks.filteredValue(call))

  private def isSameHook(other: Call): Boolean =
      other.name == call.name &&
          other.argumentOption(1).map(_.code) == call.argumentOption(1).map(_.code)

  /** Whether PHP finds the callee by a value: this is a call `$o->m()`, or one that calls back, or
    * it is made by a function that was called back, for which one of `callSites` is the call that
    * did so.
    */
  def isFoundByValue(callSites: List[Call]): Boolean =
      isPhp && (call.dispatchType == DispatchTypes.DYNAMIC_DISPATCH ||
          (call :: callSites).exists(PhpCallbacks.of(_).isDefined))

  /** The argument that is the function called back; its result is not the call's by itself. */
  val function: Option[Expression] = dispatcher.flatMap(PhpCallbacks.functionArgument(call, _))

  /** What a filter of WordPress with known handlers returns when none of them runs, or one the
    * graph does not have.
    */
  def valueOfUnknownHandler: Option[List[Expression]] =
      dispatcher.filter(_ => mayCallUnknown).flatMap(_ => PhpCallbacks.filteredValue(call))

  private lazy val mayCallUnknown = PhpCallbacks.mayCallUnknown(call)

  def isFollowed(callee: Method): Boolean =
      dispatcher.forall { d =>
        val isCallback = PhpCallbacks.of(call, callee).isDefined
        // a function the graph does not have returns something made of what it is given
        val isUnknownCallback =
            !isCallback && mayCallUnknown && d.function != PhpCallbacks.NoFunction
        d.result match
          case PhpCallbacks.Result.OfCallback =>
              isUnknownCallback || isCallback && !CallSemantics.blocks(callee)
          case PhpCallbacks.Result.OfArguments => !isCallback
          case PhpCallbacks.Result.OfBoth      => !isCallback || !CallSemantics.blocks(callee)
      }
end ResultOrigin

/** The expressions that supply a method's parameter from outside the method: an argument of a call
  * to the method, or, where a call is handed a reference to the method (a callback), what that call
  * passes on to it.
  *
  * A walk that entered the method through a call site asks about that call alone. The answer is
  * bounded by the arguments of one call, so it has no limit. A walk that has no call site to return
  * to asks about every caller. That is the fan-out `maxArgsToAllow` bounds, and a parameter with
  * more arguments than that over all its callers is not followed. The answer over all callers does
  * not depend on the task that asks, so it is computed once per parameter and kept for the query.
  * The graph must not change while the instance is in use.
  */
class ParameterArguments(maxArgsToAllow: Int):

  private val logger: Logger = LoggerFactory.getLogger(this.getClass)

  private val overAllCallers = TrieMap.empty[Long, List[Expression]]

  /** Whether the call is one of the parameter's method, or hands on a reference to it. */
  def isCalled(param: MethodParameterIn, callSite: Call): Boolean =
      callSite._callOut.contains(param.method) || callSite.argument.exists {
          case ref: MethodRef => ref.methodFullName == param.method.fullName
          case _              => false
      }

  def atCallSite(param: MethodParameterIn, callSite: Call): List[Expression] =
    val passed =
        if callSite._callOut.contains(param.method) then argumentsOfCall(param, callSite).toList
        else Nil
    // once for each reference to the method among the call's arguments
    val handedOn =
        if receivesNothingFromCallbacks(param) then Nil
        else
          callSite.argument.iterator
              .collect {
                  case ref: MethodRef if ref.methodFullName == param.method.fullName => ref
              }
              .flatMap(_ => handedToCallback(callSite, param))
              .toList
    passed ++ handedOn

  def atAllCallSites(param: MethodParameterIn): List[Expression] =
      overAllCallers.getOrElseUpdate(param.id(), argumentsOfAllCallers(param))

  private def argumentsOfAllCallers(param: MethodParameterIn): List[Expression] =
    val direct = param.method._callIn.distinct
        .collectAll[Call]
        .flatMap(argumentsOfCall(param, _))
    // `++` evaluates its right side only once the left one is exhausted, and `take` stops both
    // at the first argument over the limit
    val most =
        if ArgumentBinding.isPhp(param) then math.max(maxArgsToAllow, Limits.PhpAlternatives)
        else if ArgumentBinding.isRuby(param) then
          math.max(maxArgsToAllow, Limits.RubyAlternatives)
        else maxArgsToAllow
    val oneOver = math.min(most, Int.MaxValue - 1) + 1
    val args    = (direct ++ argumentsOfReferences(param)).take(oneOver).toList
    if args.sizeIs > most then
      logger.debug(
        s"Not following parameter ${param.name} of ${param.method.fullName} into its callers: " +
            s"they pass more than $most arguments"
      )
      Nil
    else args
  end argumentsOfAllCallers

  // Named and unpacked arguments bind by name, not by index (see ArgumentBinding).
  private def argumentsOfCall(param: MethodParameterIn, call: Call): Iterator[Expression] =
      if ArgumentBinding.isRuby(param) then argumentsOfRubyCall(param, call)
      else ArgumentBinding.argumentsBinding(call, param).filterNot(ImplicitReceiver.matches)

  private val JobClass    = """(?:self\.)?(?:\w+::)*[A-Z]\w*""".r
  private val StartsLater = Set("perform_in", "perform_at")

  /** A call outside the project can be linked to a function it is given in a variable, `&f`, and a
    * function that is called with one array takes it apart when it has more parameters. It is given
    * no `self`.
    */
  private def argumentsOfRubyCall(param: MethodParameterIn, call: Call): Iterator[Expression] =
      if RubyBlocks.isGivenBlock(call) then handedToCallback(call, param).iterator
      else
        // `f[x]` is `f.call(x)`, with `f` as the first argument
        val isIndexed  = call.name == Operators.indexAccess
        val isFunction = param.method._modifierViaAstOut.exists(_.modifierType == "LAMBDA")
        val binding = ArgumentBinding.argumentsBinding(call, param).filterNot(
          ImplicitReceiver.matches
        )
        if StartsLater.contains(call.name) then
          // `ReportJob.perform_in(5.minutes, id)` runs `perform(id)`
          call.argument.filter(_.argumentIndex == param.index + 1)
        else if call.name.startsWith("enqueue") && param.method.name == "perform" then
          // `Resque.enqueue(ReportJob, id)`, or an object that is the `self` of its `perform`
          val queued = call.argument.filter(_.argumentIndex > 0).l
          queued.indexWhere(a => JobClass.matches(a.code)) match
            case -1 => if param.index == 0 then queued.iterator else Iterator.empty
            case job => if param.index == 0 then Iterator.empty
                else queued.lift(job + param.index).iterator
        else if param.method.name == "method_missing" && call.name != "method_missing" then
          // the name of the method comes first
          call.argument.filter(a =>
              a.argumentIndex > 0 && param.index > 1 &&
                  (param.isVariadic || a.argumentIndex == param.index - 1)
          )
        else if !isFunction then binding
        else if param.index == 0 then Iterator.empty
        else
          val positional = call.argument.filter(_.argumentIndex > (if isIndexed then 1 else 0)).l
          if isIndexed then positional.slice(param.index - 1, param.index).iterator
          else if param.index > 1 && positional.sizeIs == 1 && takesApart(param) then
            positional.iterator
          else binding
        end if

  /** Whether `param` can get an element of the only argument: not as a keyword, nor in `->`. */
  private def takesApart(param: MethodParameterIn): Boolean =
      !ArgumentBinding.isKeywordOnly(param) && !param.method.code.startsWith("->")

  private def argumentsOfReferences(param: MethodParameterIn): Iterator[Expression] =
      if receivesNothingFromCallbacks(param) then Iterator.empty
      else
        MethodRefIndex.referencing(param.graph(), param.method.fullName).iterator.inCall
            .flatMap(handedToCallback(_, param))

  /** A JavaScript callback's own `this` receives nothing from the call it is handed to: an arrow
    * function's is its definer's, a function's whatever the caller binds.
    */
  private def receivesNothingFromCallbacks(param: MethodParameterIn): Boolean =
      param.name == "this" && ImplicitReceiver.isJs(param.graph())

  /** What a call that is handed a reference to a method passes on to it: the receiver, `foo` in
    * `foo.bar(m)`. A plain call (`watch(source, (v) => ...)`, `exec(cmd, (err, out) => ...)`) has
    * no receiver to hand on - its callback gets what the call was given.
    */
  private def handedToCallback(call: Call, param: MethodParameterIn): List[Expression] =
      if ArgumentBinding.isRuby(call) then handedToRubyBlock(call, param)
      else
        call.argument.filter(_.argumentIndex == 0).l match
          case List(receiver) if ImplicitReceiver.matches(receiver) =>
              call.argument.filter(a => a.argumentIndex > 0 && !a.isInstanceOf[MethodRef]).l
          case receivers => receivers

  /** A method of the project says with `yield` what its block receives, and the yield is a call of
    * the block. Of the other methods, those of Ruby's own classes are known.
    */
  private def handedToRubyBlock(call: Call, param: MethodParameterIn): List[Expression] =
    val isResolved = !RubyBlocks.isGivenBlock(call) && call._callOut.exists {
        case m: Method => !m.isExternal
        case _         => false
    }
    if isResolved || RubyBlocks.isMadeProc(call) || call.name.startsWith("<operator>") then Nil
    else
      val folded =
          if RubyBlocks.isFoldedParameter(call, param) then
            call.argument.collectAll[MethodRef].l
          else Nil
      RubyBlocks.handedTo(call, param).filterNot(ImplicitReceiver.matches) ++ folded
end ParameterArguments

/** METHOD_REF nodes by the method full name they reference, per graph.
  *
  * Every task that starts at a parameter looks up the references to its method. As a filter over
  * all METHOD_REF nodes of the graph that lookup was linear per task, which made it one of the
  * larger costs of the backward query on a big Python project. The index is built on first use and
  * rebuilt when the number of METHOD_REF nodes changes. That covers references added or removed
  * between queries; an edit that replaces references one for one leaves the count unchanged and
  * would need the index dropped, which no caller does - the query engine runs on a graph whose
  * passes have finished.
  */
/** The receiver JavaScript gives a plain call. jssrc2cpg lowers `f(x)` with `this` as argument 0,
  * but that `this` is neither the callee's nor a callback's: binding the two lets taint on the
  * caller's `this` - one tainted field of an instance, a hook's dependency array - reach every
  * plain call any callee makes, `new Function(...)()` included. Java's unqualified call `m()` is a
  * call on `this`, so only JavaScript graphs are concerned.
  */
object ImplicitReceiver:
  private val jsGraphs =
      java.util.Collections.synchronizedMap(new java.util.WeakHashMap[
        overflowdb.Graph,
        java.lang.Boolean
      ]())

  def isJs(graph: overflowdb.Graph): Boolean =
      jsGraphs.computeIfAbsent(
        graph,
        g =>
            Cpg(using g).metaData.language.headOption.exists(l =>
                l == Languages.JSSRC || l == Languages.JAVASCRIPT
            )
      )

  def matches(e: Expression): Boolean =
      e match
        case id: Identifier if id.name == "this" && id.argumentIndex == 0 && isJs(id.graph()) =>
            id.astParent match
              case c: Call =>
                  !c.name.startsWith("<operator>") && !c.code.startsWith("this.") &&
                  !c.code.startsWith("this[") && !c.code.startsWith("super.")
              case _ => false
        // Ruby hands `self` to every method. What a method does to the object is known from its
        // instance variables, which RubySharedValuePass links.
        case id: Identifier if id.name == "self" && id.argumentIndex == 0 =>
            ArgumentBinding.isRuby(id)
        case _ => false
end ImplicitReceiver

object MethodRefIndex:

  // Node ids, not nodes: a node references its graph, and a value that references its own key
  // would keep every graph this index has seen from ever being collected.
  private final class Entry(val methodRefCount: Int, val idsByFullName: Map[String, Array[Long]])

  private val entries = new java.util.WeakHashMap[overflowdb.Graph, Entry]()

  def referencing(graph: overflowdb.Graph, methodFullName: String): List[MethodRef] =
      entryFor(graph).idsByFullName.get(methodFullName) match
        case Some(ids) => ids.iterator.map(graph.node(_)).collect { case m: MethodRef => m }.toList
        case None      => Nil

  private def entryFor(graph: overflowdb.Graph): Entry =
    // Built outside the lock: the build scans the graph, and holding the monitor across it
    // would park every solver thread that resolves a METHOD_REF behind that scan. Two threads
    // may build the same entry at once; the first one stored is kept.
    val count   = graph.nodeCount(MethodRef.Label)
    val current = entries.synchronized(entries.get(graph))
    if current != null && current.methodRefCount == count then current
    else
      // Graph order within each name, as the filter it replaces returned them.
      val ids = new Cpg(graph).methodRef.l.groupBy(_.methodFullName).view.mapValues(
        _.map(_.id()).toArray
      ).toMap
      val built = Entry(count, ids)
      entries.synchronized {
          val stored = entries.get(graph)
          if stored != null && stored.methodRefCount == count then stored
          else
            entries.put(graph, built)
            built
      }
  end entryFor
end MethodRefIndex
