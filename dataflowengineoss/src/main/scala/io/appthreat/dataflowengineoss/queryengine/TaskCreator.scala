package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.queryengine.Engine.argToOutputParams
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.{
    Call,
    CfgNode,
    Expression,
    FieldIdentifier,
    Identifier,
    Method,
    MethodParameterIn,
    MethodParameterOut,
    MethodRef,
    Return
}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.NoResolve
import io.shiftleft.semanticcpg.utils.ArgumentBinding
import org.slf4j.{Logger, LoggerFactory}

import scala.collection.concurrent.TrieMap

/** Creation of new tasks from results of completed tasks.
  */
class TaskCreator(context: EngineContext, parameterArguments: ParameterArguments):

  private val logger: Logger = LoggerFactory.getLogger(this.getClass)

  /** For a given list of results and sources, generate new tasks.
    */
  def createFromResults(results: Vector[ReachableByResult]): Vector[ReachableByTask] =
    val newTasks = tasksForParams(results) ++ tasksForUnresolvedOutArgs(results)
    removeTasksWithLoopsAndTooHighCallDepth(newTasks)

  private def removeTasksWithLoopsAndTooHighCallDepth(tasks: Vector[ReachableByTask])
    : Vector[ReachableByTask] =
    val tasksWithValidCallDepth = if context.config.maxCallDepth == -1 then
      tasks
    else
      tasks.filter(_.callDepth <= context.config.maxCallDepth)
    tasksWithValidCallDepth.filter { t =>
        t.taskStack.dedup.size == t.taskStack.size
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
        def readByKey(args: List[Expression]): List[Expression] =
            args.filter(arg =>
                key.forall(k =>
                    arg.argumentName.forall(n => n == k || n == ArgumentBinding.MappingUnpackName)
                )
            )
        result.callSiteStack match
          case callSite :: tail =>
              // Case 1
              readByKey(parameterArguments.atCallSite(param, callSite)).map { arg =>
                  ReachableByTask(
                    result.taskStack :+ TaskFingerprint(arg, tail, result.callDepth - 1),
                    result.path
                  )
              }
          case _ =>
              // Case 2
              readByKey(parameterArguments.atAllCallSites(param)).map { arg =>
                  ReachableByTask(
                    result.taskStack :+ TaskFingerprint(arg, List(), result.callDepth + 1),
                    result.path
                  )
              }
      }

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

    val outArgsAndCalls = results
        .map(x => (x, x.outputArgument, x.path, x.callDepth))
        .distinct

    val forCalls = outArgsAndCalls.flatMap { case (result, outArg, path, callDepth) =>
        outArg.toList.flatMap {
            case call: Call =>
                val methodReturns = call.toList
                    .flatMap(x => NoResolve.getCalledMethods(x).methodReturn.map(y => (x, y)))
                    .iterator

                val byCallee = methodReturns.map { case (call, methodReturn) =>
                    val method = methodReturn.method
                    val returnStatements =
                        methodReturn._reachingDefIn.toList.collect { case r: Return => r }
                    // Explorability, not externality: a callee the engine can descend into
                    // (internal with a body, or an external method parsed with its body by
                    // `python-deps=full`) is descended into via its return statements. Only an
                    // opaque callee - external and bodyless, or a stub - gets the permissive
                    // default in which every argument and the receiver taint the call result.
                    if !MethodExplorability.isExplorable(method) then
                      val newPath = path
                      withinExpansionLimit((call.receiver.l ++ call.argument.l).toVector.map {
                          arg =>
                            val taskStack = result.taskStack :+ TaskFingerprint(
                              arg,
                              result.callSiteStack,
                              callDepth
                            )
                            ReachableByTask(taskStack, newPath)
                      })
                    else if summaryProvesUntaintableReturn(method) then
                      Vector.empty
                    else
                      returnStatements.toVector.map { returnStatement =>
                        val newPath =
                            Vector(PathElement(methodReturn, result.callSiteStack)) ++ path
                        val taskStack =
                            result.taskStack :+ TaskFingerprint(
                              returnStatement,
                              call :: result.callSiteStack,
                              callDepth + 1
                            )
                        ReachableByTask(taskStack, newPath)
                      }
                    end if
                }.toVector
                calleesWithinExpansionLimit(byCallee)
            case _ => Vector.empty
        }
    }

    val forArgs = outArgsAndCalls.flatMap { case (result, args, path, callDepth) =>
        args.toList.flatMap {
            case arg: Expression =>
                val outParams = result.callSiteStack match
                  case Nil => argToOutputParams(arg).l
                  // The walk is inside a callee that hands the object on to another method, as
                  // a constructor does that calls a setter. That method is followed when it
                  // writes the object. Following every nested callee would walk through most
                  // of a class for each method called on `$this`.
                  case List(callSite) if !arg.inCall.contains(callSite) =>
                      argToOutputParams(arg).filter(isWritten).l
                  case _ => List[MethodParameterOut]()
                withinExpansionLimit(outParams.toVector
                    // Only callees the engine can explore have output parameters worth
                    // expanding into; a bodyless external method's "out parameter" is the
                    // permissive default's fiction, not a place taint can pass through.
                    .filter(p => MethodExplorability.stopsWalkAtCallSite(p.method))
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
                          fieldReadContext(arg, path)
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
                      methodReturn._reachingDefIn.toList.collect { case r: Return => r }
                  returnStatements.map { returnStatement =>
                    val newPath =
                        Vector(PathElement(methodReturn, result.callSiteStack)) ++ path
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

  /** Whether the method itself assigns to the parameter or to a part of it. */
  private def isWritten(param: MethodParameterOut): Boolean =
      param._reachingDefIn.exists {
          case written: Expression =>
              written.argumentIndex == 1 && written.inCall.exists(c =>
                  c.name.startsWith(Operators.assignment) || c.name == "array_push"
              )
          case _ => false
      }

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

  /** The field whose read brought the walk to `arg`.
    *
    * An object-valued argument is reached either directly (`u.other`, where the access sits next to
    * the argument on the path) or through a callee that read the field off its own receiver
    * (`u.other()`, where the path runs `u <- u <- this <- this.other`). Both shapes are a read of
    * one named field, and that name is what says which of the callee's writes could have put the
    * value there.
    */
  private def fieldReadContext(arg: Expression, path: Vector[PathElement]): Option[String] =
    val bases = Set(arg.code, "this")
    path.iterator
        .map(_.node)
        .collectFirst {
            case call: Call
                if call.name == Operators.fieldAccess &&
                    call.argument.headOption.exists(b => bases.contains(b.code)) =>
                call.argument.collectAll[FieldIdentifier].headOption.map(_.canonicalName)
        }
        .flatten

  // `maxOutputArgsExpansion` bounds how many alternatives one step of the walk may fan out to: the
  // arguments of one opaque call, the out parameters behind one argument, the callees of one call.
  // It is applied to each step on its own, so that a step over the limit costs no other step its
  // tasks. The return statements of a callee are not alternatives to choose between, they are that
  // method's body, and are all followed.
  private def withinExpansionLimit(tasks: Vector[ReachableByTask]): Vector[ReachableByTask] =
      if tasks.sizeIs <= context.config.maxOutputArgsExpansion then tasks
      else overExpansionLimit(tasks.size)

  private def calleesWithinExpansionLimit(
    byCallee: Vector[Vector[ReachableByTask]]
  ): Vector[ReachableByTask] =
    val callees = byCallee.count(_.nonEmpty)
    if callees <= context.config.maxOutputArgsExpansion then byCallee.flatten
    else overExpansionLimit(callees)

  private def overExpansionLimit(alternatives: Int): Vector[ReachableByTask] =
    logger.debug(
      s"Not following a step with $alternatives alternatives, over the limit of " +
          context.config.maxOutputArgsExpansion
    )
    Vector.empty
end TaskCreator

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
              .flatMap(_ => handedToCallback(callSite))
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
    val oneOver = math.min(maxArgsToAllow, Int.MaxValue - 1) + 1
    val args    = (direct ++ argumentsOfReferences(param)).take(oneOver).toList
    if args.sizeIs > maxArgsToAllow then
      logger.debug(
        s"Not following parameter ${param.name} of ${param.method.fullName} into its callers: " +
            s"they pass more than $maxArgsToAllow arguments"
      )
      Nil
    else args

  // Named and unpacked arguments bind by name, not by index (see ArgumentBinding).
  private def argumentsOfCall(param: MethodParameterIn, call: Call): Iterator[Expression] =
      ArgumentBinding.argumentsBinding(call, param).filterNot(ImplicitReceiver.matches)

  private def argumentsOfReferences(param: MethodParameterIn): Iterator[Expression] =
      if receivesNothingFromCallbacks(param) then Iterator.empty
      else
        MethodRefIndex.referencing(param.graph(), param.method.fullName).iterator.inCall
            .flatMap(handedToCallback)

  /** A JavaScript callback's own `this` receives nothing from the call it is handed to: an arrow
    * function's is its definer's, a function's whatever the caller binds.
    */
  private def receivesNothingFromCallbacks(param: MethodParameterIn): Boolean =
      param.name == "this" && ImplicitReceiver.isJs(param.graph())

  /** What a call that is handed a reference to a method passes on to it: the receiver, `foo` in
    * `foo.bar(m)`. A plain call (`watch(source, (v) => ...)`, `exec(cmd, (err, out) => ...)`) has
    * no receiver to hand on - its callback gets what the call was given.
    */
  private def handedToCallback(call: Call): List[Expression] =
      call.argument.filter(_.argumentIndex == 0).l match
        case List(receiver) if ImplicitReceiver.matches(receiver) =>
            call.argument.filter(a => a.argumentIndex > 0 && !a.isInstanceOf[MethodRef]).l
        case receivers => receivers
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
