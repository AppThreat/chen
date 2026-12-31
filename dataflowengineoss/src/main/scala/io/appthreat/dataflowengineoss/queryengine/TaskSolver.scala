package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.semanticsloader.Semantics
import io.appthreat.dataflowengineoss.queryengine.QueryEngineStatistics.{
    PATH_CACHE_HITS,
    PATH_CACHE_MISSES
}
import io.appthreat.dataflowengineoss.semanticsloader.Semantics
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.{toCfgNodeMethods, toExpressionMethods, *}
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isPhp
import io.shiftleft.semanticcpg.utils.PhpCallbacks

import java.util.concurrent.Callable
import scala.collection.mutable

/** Callable for solving a ReachableByTask
  *
  * A Java Callable is "a task that returns a result and may throw an exception", and this is the
  * callable for calculating the result for `task`.
  *
  * @param task
  *   the data flow problem to solve
  * @param context
  *   state of the data flow engine
  * @param sources
  *   the set of sources that we are looking to reach.
  * @param parameterArguments
  *   the caller lookup shared by the tasks of one query.
  */
class TaskSolver(
  task: ReachableByTask,
  context: EngineContext,
  sources: Set[CfgNode],
  parameterArguments: ParameterArguments,
  checkedPaths: CheckedPaths
) extends Callable[TaskSummary]:

  import Engine.*

  /** Entry point of callable. First checks if the maximum call depth has been exceeded, in which
    * case an empty result list is returned. Otherwise, the task is solved and its results are
    * returned.
    */
  override def call(): TaskSummary =
    implicit val sem: Semantics = context.semantics
    val path                    = Vector(PathElement(task.sink, task.callSiteStack))
    val table: mutable.Map[TaskFingerprint, Vector[ReachableByResult]] = mutable.Map()
    results(task.sink, path, table, task.callSiteStack)
    // TODO why do we update the call depth here?
    val finalResults = table.get(task.fingerprint).get.map { r =>
        r.copy(
          taskStack =
              r.taskStack.dropRight(1) :+ r.fingerprint.copy(callDepth = task.callDepth),
          path = r.path ++ task.initialPath
        )
    }
    val (partial, complete) = finalResults.partition(_.partial)
    val newTasks = new TaskCreator(context, parameterArguments).createFromResults(partial)
    TaskSummary(complete.flatMap(r => resultToTableEntries(r)), newTasks)

  private def resultToTableEntries(r: ReachableByResult): List[(TaskFingerprint, TableEntry)] =
      r.taskStack.indices.map { i =>
        val parentTask = r.taskStack(i)
        val pathToSink = r.path.slice(0, r.path.indexWhere(_.node == parentTask.sink))
        val newPath    = pathToSink :+ PathElement(parentTask.sink, parentTask.callSiteStack)
        (parentTask, TableEntry(path = newPath))
      }.toList

  /** Recursively expand the DDG backwards and return a list of all results, given by at least a
    * source node in `sourceSymbols` and the path between the source symbol and the sink.
    *
    * This method stays within the method (intra-procedural analysis) and terminates at method
    * parameters and at output arguments.
    *
    * @param path
    *   This is a path from a node to the sink. The first node of the path is expanded by this
    *   method
    *
    * @param table
    *   The result table is a cache of known results that we can re-use
    *
    * @param callSiteStack
    *   This stack holds all call sites we expanded to arrive at the generation of the current task
    */
  private def results[NodeType <: CfgNode](
    sink: CfgNode,
    path: Vector[PathElement],
    table: mutable.Map[TaskFingerprint, Vector[ReachableByResult]],
    callSiteStack: List[Call]
  )(implicit semantics: Semantics): Vector[ReachableByResult] =

    val curNode = path.head.node
    val asked   = fieldAskedAt(path)

    /** For each parent of the current node, determined via `expandIn`, check if results are
      * available in the result table. If not, determine results recursively.
      */
    def computeResultsForParents() =
      val parents =
          narrowToFieldContext(expandIn(curNode.asInstanceOf[CfgNode], path, callSiteStack))
      deduplicateWithinTask(parents.iterator.flatMap { parent =>
          createResultsFromCacheOrCompute(parent, path)
      }.toVector)

    /** Drops the writes of other fields when the walk only got here by reading one of them.
      *
      * A method that writes several fields of the same object taints the object as a whole, so
      * reading ANY field of it afterwards used to find the value written to ANY other - `new
      * User(tainted, safe)` made `user.other` look tainted, and with it every getter, every
      * `equals`, every logging call that touched an unrelated field of a partly tainted object.
      *
      * The read that brought the walk here names the field whose value is being asked about, so the
      * writes to other fields are not steps on the path. Only the field writes are filtered: the
      * parameter itself and any other parent still stand, so a method that also passes the object
      * somewhere the attribution cannot follow keeps its flow.
      */
    def narrowToFieldContext(parents: Vector[PathElement]): Vector[PathElement] =
        FieldAsked.narrow(curNode, parents, asked)

    def deduplicateWithinTask(vec: Vector[ReachableByResult]): Vector[ReachableByResult] =
        // One result is its own group (and the grouping below would return it unchanged).
        if vec.sizeIs <= 1 then vec
        else
          vec
              .groupBy { result =>
                val head = result.path.headOption.map(x =>
                    (x.node, x.callSiteStack, x.isOutputArg)
                ).get
                val last = result.path.lastOption.map(x =>
                    (x.node, x.callSiteStack, x.isOutputArg)
                ).get
                (head, last, result.partial, result.callDepth, fieldAskedAt(result.path))
              }
              .flatMap { case (_, list) =>
                  checkedPaths.select(list.toList)(_.path) { x =>
                      x.callDepth.toString + " " +
                          x.taskStack
                              .map(x =>
                                  x.sink.id.toString + ":" + x.callSiteStack.map(
                                    _.id
                                  ).mkString("|")
                              )
                              .toString + " " + x.path
                              .map(x =>
                                  (
                                    x.node.id,
                                    x.callSiteStack.map(_.id),
                                    x.visible,
                                    x.isOutputArg,
                                    x.outEdgeLabel
                                  ).toString
                              )
                              .mkString("-")
                  }
              }
              .toVector

    def createResultsFromCacheOrCompute(elemToPrepend: PathElement, path: Vector[PathElement]) =
      val cachedResult =
          createFromTable(table, elemToPrepend, task.callSiteStack, path, task.callDepth)
      if cachedResult.isDefined then
        QueryEngineStatistics.incrementBy(PATH_CACHE_HITS, 1L)
        cachedResult.get
      else
        QueryEngineStatistics.incrementBy(PATH_CACHE_MISSES, 1L)
        val newPath = elemToPrepend +: path
        results(sink, newPath, table, callSiteStack)

    /** For a given path, determine whether results for the first element (`first`) are stored in
      * the table, and if so, for each result, determine the path up to `first` and prepend it to
      * `path`, giving us new results via table lookup.
      */
    def createFromTable(
      table: mutable.Map[TaskFingerprint, Vector[ReachableByResult]],
      first: PathElement,
      callSiteStack: List[Call],
      remainder: Vector[PathElement],
      callDepth: Int
    ): Option[Vector[ReachableByResult]] =
        table.get(
          TaskFingerprint(
            first.node.asInstanceOf[CfgNode],
            callSiteStack,
            callDepth,
            fieldAskedAt(first +: remainder)
          )
        ).map { res =>
            res.map { r =>
              val stopIndex =
                  r.path.indexWhere(x =>
                      x.node == first.node && x.callSiteStack == first.callSiteStack
                  )
              val pathToFirstNode = r.path.slice(0, stopIndex)
              val completePath    = pathToFirstNode ++ (first +: remainder)
              r.copy(path = completePath)
            }
        }

    def createPartialResultForOutputArgOrRet() =
        Vector(
          ReachableByResult(
            task.taskStack,
            PathElement(path.head.node, callSiteStack, isOutputArg = true) +: path.tail,
            partial = true
          )
        )

    /** Determine results for the current node
      */
    val res = curNode match
      // Case 1: we have reached a source => return result and continue traversing (expand into parents)
      case x if sources.contains(x.asInstanceOf[NodeType]) =>
          if x.isInstanceOf[MethodParameterIn] then
            Vector(
              ReachableByResult(task.taskStack, path),
              ReachableByResult(task.taskStack, path, partial = true)
            ) ++ computeResultsForParents()
          else
            Vector(ReachableByResult(task.taskStack, path)) ++ computeResultsForParents()
      // Case 2: we have reached a method parameter (that isn't a source) => return partial result and stop traversing
      case _: MethodParameterIn =>
          Vector(ReachableByResult(task.taskStack, path, partial = true))
      // Case 3: we have reached a call to an internal method without semantic (return value) and
      // this isn't the start node => return partial result and stop traversing
      case call: Call
          if isCallToInternalMethodWithoutSemantic(call)
              && !isArgOrRetOfMethodWeCameFrom(call, path)
              // The start exception the comment always described, implemented for the case
              // that needs it: when the walk BEGAN at a call into ingested dependency code
              // (`python-deps=full`), the call is the finding's location and its arguments
              // are the evidence - stopping here would report nothing at all. Internal
              // callees keep today's behaviour (stop at the start node too), so no other
              // configuration changes.
              && !(path.sizeIs <= 1 && isExplorableExternalCall(call)) =>
          // The same holds for a PHP call the walk begins at: `$db->query($sql)` is a finding for
          // what is in `$sql`, also when the class of `$db` is part of the project.
          if path.sizeIs <= 1 && isPhpOperation(call) && usesArguments(call) then
            createPartialResultForOutputArgOrRet() ++ computeResultsForParents()
          else createPartialResultForOutputArgOrRet()

      // Case 4: we have reached an argument to an internal method without semantic (output argument) and
      // this isn't the start node nor is it the argument for the parameter we just expanded => return partial result and stop traversing
      case arg: Expression
          if path.size > 1
              && arg.inCall.toList.exists(c => isCallToInternalMethodWithoutSemantic(c))
              // ...and an argument of the walk's own starting call into dependency code
              // keeps expanding for the same reason as case 3.
              && !arg.inCall.headOption.exists(c =>
                  isExplorableExternalCall(c) && path.headOption.exists(_.node == c)
              )
              && !arg.inCall.headOption.exists(x => isArgOrRetOfMethodWeCameFrom(x, path))
              && !(path.sizeIs == 2 && arg.inCall.contains(path.last.node) &&
                  arg.inCall.exists(c => isPhpOperation(c) && usesArguments(c))) =>
          createPartialResultForOutputArgOrRet()

      case _: MethodRef => createPartialResultForOutputArgOrRet()

      // A filter of WordPress without a known handler: only one argument is its result
      case call: Call
          if isPhp(call) && PhpCallbacks.unfilteredValue(
            call,
            methodsForCall(call)
          ).isDefined =>
          createPartialResultForOutputArgOrRet()

      // All other cases: expand into parents
      case _ =>
          computeResultsForParents()
    // The field context is part of the key: the cached answer for this node was computed under it,
    // and is not the answer for the same node reached through a read of a different field.
    val key = TaskFingerprint(
      curNode.asInstanceOf[CfgNode],
      task.callSiteStack,
      task.callDepth,
      asked
    )
    table.updateWith(key) {
        case Some(existingValue) => Some(existingValue ++ res)
        case None                => Some(res)
    }
    res
  end results

  private def fieldAskedAt(path: Vector[PathElement]): Option[String] =
      FieldAsked.of(path, task.fingerprint.fieldContext)

  /** Whether the arguments of a call that the walk begins at are followed beside its callees. At a
    * sink of the query they are what is asked about. Anywhere else the result is asked for, and the
    * callees say which arguments it is made of: WordPress's `apply_filters("h", true, $x)` gives a
    * handler of `h` what the one before returned, and never `$x`, as its first argument. Callees
    * that are too deep to be followed say nothing, and the call counts as one of an unknown
    * function.
    */
  private def usesArguments(call: Call): Boolean =
    val maxCallDepth = context.config.maxCallDepth
    task.initialPath.isEmpty ||
    maxCallDepth != -1 && task.callDepth >= maxCallDepth && PhpCallbacks.valueOfHook(call).isEmpty

  /** Whether a walk that begins at this PHP call asks about what the call does, as for
    * `$db->query($sql)`, and not about its result. A call that is an argument of another function,
    * `f(g($x))`, is a value there, unless a tag marks the call itself.
    */
  private def isPhpOperation(call: Call): Boolean =
      isPhp(call) && (call._taggedByOut.hasNext ||
          !call.inCall.exists(outer => !outer.name.startsWith("<operator>")))

  private def isArgOrRetOfMethodWeCameFrom(call: Call, path: Vector[PathElement]): Boolean =
      path match
        case Vector(_, PathElement(x: MethodReturn, _, _, _, _), _*) =>
            methodsForCall(call).contains(x.method)
        case Vector(_, PathElement(x: MethodParameterIn, _, _, _, _), _*) =>
            methodsForCall(call).contains(x.method)
        case _ => false

  /** True when the call resolves, and resolves ONLY to external methods that arrived with their
    * bodies (`python-deps=full` dependency code). Distinct from a call into internal code, whose
    * call-site stops (cases 3/4 above) are long-standing behaviour this solver must not change.
    */
  private def isExplorableExternalCall(call: Call): Boolean =
    val callees = methodsForCall(call)
    callees.nonEmpty && callees.forall(m =>
        m.isExternal && MethodExplorability.stopsWalkAtCallSite(m)
    )
end TaskSolver
