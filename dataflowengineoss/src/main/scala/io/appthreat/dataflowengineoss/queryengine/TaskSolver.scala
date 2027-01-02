package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.passes.reachingdef.PhpDefUse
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
import scala.annotation.tailrec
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
  import TaskSolver.*

  private given Semantics = context.semantics

  /** The first element of every walk of this task, which stands on the path of the task. */
  private val start = PathElement(task.sink, task.callSiteStack)

  /** The results known for a node, with the field that is read next off the object there. The field
    * is part of the key: the answer for a node under it is not the answer for the same node reached
    * through a read of a different field.
    */
  private val table = mutable.HashMap.empty[(CfgNode, Option[String]), Vector[WalkResult]]

  /** Entry point of callable. First checks if the maximum call depth has been exceeded, in which
    * case an empty result list is returned. Otherwise, the task is solved and its results are
    * returned.
    */
  override def call(): TaskSummary =
    val (partial, complete) =
        results(start :: task.initialPath, task.fingerprint.fieldContext).partition(_.partial)
    val newTasks = new TaskCreator(context, parameterArguments).createFromResults(
      partial.map(r => ReachableByResult(task.taskStack, r.path, partial = true))
    )
    TaskSummary(
      complete.filterNot(r => isHandedBack(r.path)).flatMap(r => tableEntries(r.path)),
      newTasks
    )

  /** One entry for each task on the stack, with the path up to the sink of that task. */
  private def tableEntries(path: SharedPath): List[(TaskFingerprint, TableEntry)] =
      task.taskStack.toList.map { parentTask =>
        val pathToSink = path.firstElements(path.indexWhere(_.node == parentTask.sink))
        val newPath    = pathToSink :+ PathElement(parentTask.sink, parentTask.callSiteStack)
        (parentTask, TableEntry(path = newPath))
      }

  /** Recursively expand the DDG backwards and return a list of all results, given by at least a
    * source node in `sourceSymbols` and the path between the source symbol and the sink.
    *
    * This method stays within the method (intra-procedural analysis) and terminates at method
    * parameters and at output arguments.
    *
    * This method calls itself once for each step of the walk, so it keeps few variables and goes
    * through few other methods to do so: a deep recursion on a virtual thread is a problem.
    *
    * @param path
    *   This is a path from a node to the sink of the task, followed by the path of the task. The
    *   first node of the path is expanded by this method
    *
    * @param asked
    *   The field that is read next off the object at the first node of the path
    */
  private def results(path: SharedPath, asked: Option[String]): Vector[WalkResult] =

    val curNode  = path.head.node.asInstanceOf[CfgNode]
    def walkSize = sizeOfWalk(path)

    /** For each parent of the current node, determined via `expandIn`, check if results are
      * available in the result table. If not, determine results recursively.
      */
    def computeResultsForParents(): Vector[WalkResult] =
      val parents = narrowToFieldContext(expandIn(curNode, isOnWalk(_, path), task.callSiteStack))
      var found   = Vector.empty[WalkResult]
      var i       = 0
      while i < parents.size do
        val newPath   = parents(i) :: path
        val nextAsked = fieldAskedAt(newPath)
        // what is known of `md5($x)` as the sink of another query is no answer for its value
        val known =
            if PhpPlainValues.isPlain(parents(i).node) then null
            else resultsFromTable(newPath, nextAsked)
        found = found ++ (if known != null then known else results(newPath, nextAsked))
        i += 1
      deduplicateWithinTask(found)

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
        if PhpPlainValues.isSumAsText(curNode, path) then Vector.empty
        else
          PhpPlainValues.without(
            curNode,
            PassedObjects.withoutReplaced(
              curNode,
              withoutFunctionCalledBack(FieldAsked.narrow(curNode, parents, asked)),
              asked
            ),
            isSink,
            asked
          )

    /** Whether the query, and not only this task of it, begins at the node. */
    def isSink: Boolean = path.sizeIs <= 1 && task.taskStack.size <= 1

    // `call_user_func($f, $x)` returns what `$f` returns, which is not `$f`. Where the walk begins
    // at the call, the question is what the call is given, and `$f` is part of that.
    def withoutFunctionCalledBack(parents: Vector[PathElement]): Vector[PathElement] =
        curNode match
          case call: Call if path.sizeIs > 1 =>
              PhpCallbacks.of(call)
                  .filter(d => d.result == PhpCallbacks.Result.OfCallback && isPhp(call))
                  .flatMap(PhpCallbacks.functionArgument(call, _))
                  .fold(parents)(function => parents.filterNot(_.node == function))
          case _ => parents

    def createPartialResultForOutputArgOrRet() =
        Vector(WalkResult(
          PathElement(curNode, task.callSiteStack, isOutputArg = true) :: path.tail,
          partial = true
        ))

    /** Determine results for the current node
      */
    val res = curNode match
      // a check before this read leaves the value no choice of a user
      case x if PhpCheckedValues.isChecked(x) => Vector.empty
      // Case 1: we have reached a source => return result and continue traversing (expand into parents)
      case x if sources.contains(x) =>
          if x.isInstanceOf[MethodParameterIn] then
            Vector(
              WalkResult(path, partial = false),
              WalkResult(path, partial = true)
            ) ++ computeResultsForParents()
          else
            Vector(WalkResult(path, partial = false)) ++ computeResultsForParents()
      // the value is quoted for the shell that the sink runs
      case call: Call
          if task.taskStack.size <= 1 &&
              PhpPlainValues.isQuotedFor(task.taskStack.head.sink, call) => Vector.empty
      // the values bound to a query are not followed, and neither is what the project's own
      // method does with them
      case call: Call if PhpPlainValues.queryOf(call).isDefined => computeResultsForParents()
      // Case 2: we have reached a method parameter (that isn't a source) => return partial result and stop traversing
      case _: MethodParameterIn =>
          Vector(WalkResult(path, partial = true))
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
              && !(walkSize <= 1 && isExplorableExternalCall(call)) =>
          // The same holds for a PHP call the walk begins at: `$db->query($sql)` is a finding for
          // what is in `$sql`, also when the class of `$db` is part of the project.
          if walkSize <= 1 && isPhpOperation(call) && usesArguments(call) then
            createPartialResultForOutputArgOrRet() ++ computeResultsForParents()
          else createPartialResultForOutputArgOrRet()

      // Case 4: we have reached an argument to an internal method without semantic (output argument) and
      // this isn't the start node nor is it the argument for the parameter we just expanded => return partial result and stop traversing
      case arg: Expression
          if walkSize > 1
              && arg.inCall.toList.exists(c => isCallToInternalMethodWithoutSemantic(c))
              // ...and an argument of the walk's own starting call into dependency code
              // keeps expanding for the same reason as case 3.
              && !arg.inCall.headOption.exists(c =>
                  isExplorableExternalCall(c) && path.head.node == c
              )
              && !arg.inCall.headOption.exists(x => isArgOrRetOfMethodWeCameFrom(x, path))
              && !(walkSize == 2 && arg.inCall.contains(path.tail.head.node) &&
                  arg.inCall.exists(c => isPhpOperation(c) && usesArguments(c))) =>
          if PassedObjects.isLeftAsItWas(arg, task.callSiteStack, asked) then
            computeResultsForParents()
          else if isPhp(arg) && isTooDeep(task.callDepth + 1) then
            createPartialResultForOutputArgOrRet() ++ computeResultsForParents()
          else createPartialResultForOutputArgOrRet()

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
    table((curNode, asked)) = res
    res
  end results

  /** Whether the first node of `path` is a parameter of a PHP function that was entered from a
    * call, and the function only reads the value on the way back to the caller, as in
    * `f($request["id"])`. The value comes from the caller, and that is where the walk goes on. A
    * dispatcher that first asks one route's permission check and then runs the callback of another
    * would otherwise join every route with every other.
    */
  private def isHandedBack(path: SharedPath): Boolean =
      path.head.node match
        case p: MethodParameterIn =>
            path.head.callSiteStack.headOption.exists(isPhp) &&
            isOnlyReadUntilReturn(p, path.tail)
        case _ => false

  /** The functions that the value is handed on to in between may only read it as well. */
  @tailrec
  private def isOnlyReadUntilReturn(param: MethodParameterIn, path: SharedPath): Boolean =
      !path.isEmpty && (path.head.node match
        case out: MethodParameterOut if out.method == param.method => out.name == param.name
        case _: MethodParameterOut | _: MethodParameterIn =>
            isOnlyReadUntilReturn(param, path.tail)
        case read: Expression
            if PhpDefUse.isReadOf(read, param.name) ||
                read.method != param.method && PhpDefUse.isRead(read) =>
            isOnlyReadUntilReturn(param, path.tail)
        case _ => false
      )

  /** If results for the first element of `path` are in the table, the results for `path` made of
    * them: each with the part of its walk before that element, followed by `path`. Otherwise null.
    */
  private def resultsFromTable(path: SharedPath, asked: Option[String]): Vector[WalkResult] =
    val first = path.head
    table.get((first.node.asInstanceOf[CfgNode], asked)) match
      case Some(known) =>
          QueryEngineStatistics.incrementBy(PATH_CACHE_HITS, 1L)
          known.map { r =>
            // an element of the walk that led to the result, since `first` is on it
            val from = r.path.findBefore(task.initialPath)(x =>
                x.node == first.node && x.callSiteStack == first.callSiteStack
            )
            WalkResult(r.path.replaceFrom(from, path), r.partial)
          }
      case None =>
          QueryEngineStatistics.incrementBy(PATH_CACHE_MISSES, 1L)
          null

  private def deduplicateWithinTask(found: Vector[WalkResult]): Vector[WalkResult] =
      // One result is its own group (and the grouping below would return it unchanged).
      if found.sizeIs <= 1 then found
      else
        found.groupBy(groupOf).valuesIterator
            .flatMap(group => checkedPaths.select(group.toList)(walkOf)(r => textOf(walkOf(r))))
            .toVector

  /** Results of the same group have the same ends. The key is kept in the result, which is grouped
    * again at each step back to the sink. The order in which the groups are returned depends on the
    * hash of the key.
    */
  private def groupOf(result: WalkResult): GroupKey =
    if result.group == null then
      val head = result.path.head
      val last = if sizeOfWalk(result.path) == 1 then head else start
      result.group = GroupKey((
        (head.node, head.callSiteStack, head.isOutputArg),
        (last.node, last.callSiteStack, last.isOutputArg),
        result.partial,
        task.callDepth,
        fieldAskedAt(result.path)
      ))
    result.group

  private def walkOf(result: WalkResult): Vector[PathElement] =
    if result.walk == null then
      result.walk = result.path.firstElements(sizeOfWalk(result.path))
    result.walk

  private def textOf(walk: Vector[PathElement]): String =
      walk.map(x =>
          (
            x.node.id,
            x.callSiteStack.map(_.id),
            x.visible,
            x.isOutputArg,
            x.outEdgeLabel
          ).toString
      ).mkString("-")

  private def fieldAskedAt(path: SharedPath): Option[String] =
      FieldAsked.of(path.head.node, path.tail, task.initialPath, task.fingerprint.fieldContext)

  /** The number of elements that the walk of this task has added to the path of the task. */
  private def sizeOfWalk(path: SharedPath): Int = path.length - task.initialPath.length

  /** The nodes on the path of the task do not count, a task may go through them again. */
  private def isOnWalk(node: CfgNode, path: SharedPath): Boolean =
      path.findBefore(task.initialPath)(_.node == node) ne task.initialPath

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

  /** Whether the methods that are called there are out of reach. */
  private def isTooDeep(callDepth: Int): Boolean =
      context.config.maxCallDepth != -1 && callDepth > context.config.maxCallDepth

  /** Whether a walk that begins at this PHP call asks about what the call does, as for
    * `$db->query($sql)`, and not about its result. A call that is an argument of another function,
    * `f(g($x))`, is a value there, unless a tag marks the call itself.
    */
  private def isPhpOperation(call: Call): Boolean =
      isPhp(call) && (call._taggedByOut.hasNext ||
          !call.inCall.exists(outer => !outer.name.startsWith("<operator>")))

  private def isArgOrRetOfMethodWeCameFrom(call: Call, path: SharedPath): Boolean =
      sizeOfWalk(path) > 1 && (path.tail.head.node match
        case x: MethodReturn      => methodsForCall(call).contains(x.method)
        case x: MethodParameterIn => methodsForCall(call).contains(x.method)
        case _                    => false
      )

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

private object TaskSolver:

  /** A result of a walk, before it is known to be one of the task.
    *
    * @param path
    *   the walk, followed by the path of the task
    */
  private final class WalkResult(val path: SharedPath, val partial: Boolean):
    /** What was read of the path, null until it is asked for. */
    var group: GroupKey           = null
    var walk: Vector[PathElement] = null

  private type End = (AstNode, List[Call], Boolean)

  /** The ends of a walk and what else keeps two results apart, with its hash. */
  private final class GroupKey(val parts: (End, End, Boolean, Int, Option[String])):
    override val hashCode: Int = parts.hashCode
    override def equals(other: Any): Boolean =
        other match
          case that: GroupKey => hashCode == that.hashCode && parts == that.parts
          case _              => false
end TaskSolver
