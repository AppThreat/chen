package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.DefaultSemantics
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.dataflowengineoss.passes.reachingdef.EdgeValidator
import io.appthreat.dataflowengineoss.queryengine.summaries.MethodFlowSummary
import io.appthreat.dataflowengineoss.semanticsloader.{FlowSemantic, Semantics}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, Properties}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.NoResolve
import io.shiftleft.semanticcpg.utils.ArgumentBinding
import overflowdb.Edge

import java.util.concurrent.*
import java.util.concurrent.atomic.LongAdder
import org.slf4j.LoggerFactory
import scala.collection.mutable
import scala.jdk.CollectionConverters.*
import scala.util.control.NonFatal
import scala.util.{Failure, Success, Try}

/** The data flow engine allows determining paths to a set of sinks from a set of sources. To this
  * end, it solves tasks in parallel, creating and submitting new tasks upon completion of tasks.
  * This class deals only with task scheduling, while the creation of new tasks from existing tasks
  * is handled by the class `TaskCreator`, and solving of tasks is taken care of by the
  * `TaskSolver`.
  */
class Engine(context: EngineContext):

  import Engine.*

  private val logger: org.slf4j.Logger = LoggerFactory.getLogger(getClass)

  private val executorService: ExecutorService =
      if Engine.solveTasksInParallel then Executors.newVirtualThreadPerTaskExecutor()
      else Executors.newSingleThreadExecutor()
  private val completionService =
      new ExecutorCompletionService[TaskSummary](executorService)

  /** All results of tasks are accumulated in this table. At the end of the analysis, we extract
    * results from the table and return them.
    */
  private val mainResultTable: mutable.Map[TaskFingerprint, List[TableEntry]] = mutable.Map()
  private var numberOfTasksRunning: Int                                       = 0

  /** The fingerprints of the started tasks, each by itself, so that an equal one can be replaced.
    */
  private val started: mutable.HashMap[TaskFingerprint, TaskFingerprint] = mutable.HashMap()
  private val held: mutable.Buffer[ReachableByTask]                      = mutable.Buffer()
  private var parameterArguments: ParameterArguments =
      new ParameterArguments(context.config.maxArgsToAllow)

  /** Determine flows from sources to sinks by exploring the graph backwards from sinks to sources.
    * Returns the list of results along with a ResultTable, a cache of known paths created during
    * the analysis.
    */
  def backwards(sinks: List[CfgNode], sources: List[CfgNode]): List[TableEntry] =
    reset()
    val sourcesSet = sources.toSet
    val tasks      = createOneTaskPerSink(sinks)
    solveTasks(tasks, sourcesSet, sinks)

  private def reset(): Unit =
    mainResultTable.clear()
    numberOfTasksRunning = 0
    started.clear()
    held.clear()
    parameterArguments = new ParameterArguments(context.config.maxArgsToAllow)

  private def createOneTaskPerSink(sinks: List[CfgNode]) =
      sinks.map(sink =>
          ReachableByTask(TaskStack(TaskFingerprint(sink, List(), 0)), SharedPath.Empty)
      )

  /** Submit tasks to a worker pool, solving them in parallel. Upon receiving results for a task,
    * new tasks are submitted accordingly. Once no more tasks can be created, the list of results is
    * returned.
    */
  private def solveTasks(
    tasks: List[ReachableByTask],
    sources: Set[CfgNode],
    sinks: List[CfgNode]
  ): List[TableEntry] =

    val checkedPaths = CheckedPaths.forQuery(sinks, sources.toList)

    /** Solving a task produces a list of summaries. The following method is called for each of
      * these summaries. It submits new tasks and adds results to the result table.
      */
    def handleSummary(taskSummary: TaskSummary): Unit =
      val newTasks = taskSummary.followupTasks
      submitTasks(newTasks, sources, checkedPaths)
      val newResults = taskSummary.tableEntries
      addEntriesToMainTable(newResults)

    def addEntriesToMainTable(entries: Vector[(TaskFingerprint, TableEntry)]): Unit =
        entries.groupBy(_._1).foreach { case (fingerprint, entryList) =>
            val entries = entryList.map(_._2).toList
            mainResultTable.updateWith(fingerprint) {
                case Some(list) => Some(list ++ entries)
                case None       => Some(entries)
            }
        }

    def runUntilAllTasksAreSolved(): Unit =
        while numberOfTasksRunning > 0 do
          Try {
              completionService.take.get
          } match
            case Success(resultsOfTask) =>
                numberOfTasksRunning -= 1
                handleSummary(resultsOfTask)
            case Failure(exception) =>
                numberOfTasksRunning -= 1
                // A task that fails twice has still failed: its results are lost, which is why
                // this is logged rather than swallowed. Transient adjacency-read races under the
                // virtual-thread pool can drop a different handful of tasks per run, which would
                // otherwise show up only as unexplained run-to-run variation in the reachables.
                logger.warn(
                  s"Data flow task failed (its results are not in the analysis): $exception"
                )

    submitTasks(tasks.toVector, sources, checkedPaths)
    runUntilAllTasksAreSolved()
    val heldTasks = held.toList
    // Completing the held tasks takes the most memory of the query, and needs neither of these
    held.clear()
    started.clear()
    new HeldTaskCompletion(heldTasks, mainResultTable, checkedPaths).completeHeldTasks()
    // Deal with duplicates in downstream tools
    extractResultsFromTable(sinks)
  end solveTasks

  private def submitTasks(
    tasks: Vector[ReachableByTask],
    sources: Set[CfgNode],
    checkedPaths: CheckedPaths
  ): Unit =
      tasks.foreach { task =>
          started.get(task.fingerprint) match
            case Some(fingerprint) =>
                // A held task stays in memory, its equal fingerprint and call-site stack need not
                held += task.copy(taskStack = task.taskStack.withLast(fingerprint))
            case None =>
                started.put(task.fingerprint, task.fingerprint)
                numberOfTasksRunning += 1
                completionService.submit(
                  new RetryingTaskSolver(task, context, sources, checkedPaths)
                )
      }

  /** A [[TaskSolver]] with one built-in retry. Task solving only READS the graph, and the pool
    * solves on virtual threads, so a task can transiently lose a race against another thread's lazy
    * deserialization of the same adjacency (a ClassCastException or an NPE out of overflowdb's
    * adjacent-node access). Rerunning the identical task is safe and idempotent, and without the
    * retry those transient races silently removed a different set of results on every run. A task
    * that fails the second attempt propagates the failure to the engine, which logs it - a
    * persistent failure loses the same results every run, which is at least deterministic, and
    * visible.
    *
    * Only NON-FATAL failures are retried. `Throwable` would also catch the three that must never be
    * retried: an `InterruptedException` (retrying defeats the cancellation that raised it), an
    * `OutOfMemoryError` (a second attempt asks a starved heap for the same allocation), and a
    * `StackOverflowError` (deterministic in a deep traversal - retrying only pays the cost twice
    * before failing identically). Those propagate on the first attempt, as they should.
    */
  private class RetryingTaskSolver(
    task: ReachableByTask,
    context: EngineContext,
    sources: Set[CfgNode],
    checkedPaths: CheckedPaths
  ) extends Callable[TaskSummary]:
    override def call(): TaskSummary =
        try new TaskSolver(task, context, sources, parameterArguments, checkedPaths).call()
        catch
          case NonFatal(first) =>
              // Logged at debug, not warn: a retry that then SUCCEEDS costs nothing and is
              // expected on a cold graph, but "how often does this fire" is the first question
              // asked when residual nondeterminism is being chased, and it must be answerable
              // without a rebuild.
              logger.debug(
                s"Data flow task failed; retrying once synchronously: $first"
              )
              new TaskSolver(task, context, sources, parameterArguments, checkedPaths).call()

  private def extractResultsFromTable(sinks: List[CfgNode]): List[TableEntry] =
      sinks.flatMap { sink =>
          mainResultTable.get(TaskFingerprint(sink, List(), 0)) match
            case Some(results) => results
            case _             => Vector()
      }

  /** This must be called when one is done using the engine.
    */
  def shutdown(): Unit =
      executorService.shutdown()
end Engine

object Engine:

  /** Whether to solve tasks on many threads. Off by default, because it costs findings.
    *
    * Solving in parallel does not just reorder the answer, it changes it: which task reaches
    * `submitTasks` first decides which duplicates are run and which are held for completion from
    * the result table afterwards, and the two paths do not produce the same results. Measured on
    * Apache Shiro (~10k calls), consecutive parallel runs over a byte-identical graph reported
    * between 88 and 109 flows - up to 19% of the findings appearing or disappearing with nothing
    * changed but thread timing. Solving on one thread reports 108 every time.
    *
    * The cost of that is small and was measured rather than assumed: on the same graph the
    * reachables slice goes from ~665ms to ~910ms, against a ~13s end-to-end run - under 2% of the
    * total. A security tool whose findings change between runs is worse than a slightly slower one,
    * so the deterministic path is the default. `chen.dataflow.parallel=true` restores the old
    * behaviour for anyone who has measured their own tradeoff and wants it.
    */
  def solveTasksInParallel: Boolean = sys.props.get("chen.dataflow.parallel").contains("true")

  /** Traverse from a node to incoming DDG nodes, taking into account semantics. This method is
    * exposed via the `ddgIn` step, but is also called by the engine internally by the `TaskSolver`.
    *
    * @param curNode
    *   the node to expand
    * @param path
    *   the path that has been expanded to reach the `curNode`
    */
  def expandIn(
    curNode: CfgNode,
    path: Vector[PathElement],
    callSiteStack: List[Call] = List()
  )(implicit semantics: Semantics): Vector[PathElement] =
      expandIn(curNode, srcNode => path.exists(_.node == srcNode), callSiteStack)

  /** As above, where `isOnPath` tells whether a node is on the path expanded so far. */
  private[queryengine] def expandIn(
    curNode: CfgNode,
    isOnPath: CfgNode => Boolean,
    callSiteStack: List[Call]
  )(implicit semantics: Semantics): Vector[PathElement] =
      ddgInE(curNode, isOnPath).flatMap(x => elemForEdge(x, callSiteStack))

  private def elemForEdge(e: Edge, callSiteStack: List[Call] = List())(implicit
    semantics: Semantics
  ): Option[PathElement] =
    val curNode  = e.inNode().asInstanceOf[CfgNode]
    val parNode  = e.outNode().asInstanceOf[CfgNode]
    val outLabel = e.property(Properties.VARIABLE)

    if !EdgeValidator.isValidEdge(curNode, parNode) then
      return None

    curNode match
      case childNode: Expression =>
          parNode match
            case parentNode: Expression =>
                // This runs once per candidate DDG edge of every repeat step; an argument has
                // at most one incoming ARGUMENT edge in practice, so the call-site comparison
                // works on the single options rather than materialising two lists per edge.
                // NB both-absent must compare equal, as two empty lists would:
                // when neither node is an argument the walk falls into the semantic/callee
                // branch below, where an absent call yields no semantics and no explorable
                // callee, hence a visible element. Requiring the parent call to be present
                // here would silently turn those elements invisible.
                val parentCallOpt = parentNode.inCall.nextOption()
                val sameCallSite  = parentCallOpt == childNode.inCall.nextOption()
                val visible = if sameCallSite then
                  val semanticExists = parentNode.semanticsForCallByArg.hasNext
                  // Methods the walk treats as a descendable callee (internal, or external
                  // with a body): the call site is a boundary the walk reports at, rather than
                  // an opaque call whose permissive in-edges are followed.
                  // Lazy: only asked when the semantic does not already decide visibility -
                  // resolving callees and checking their bodies is the costlier half.
                  lazy val internalMethodsForCall =
                      parentCallOpt.map(methodsForCall).getOrElse(Nil)
                          .filter(MethodExplorability.stopsWalkAtCallSite)
                  (semanticExists && parentNode.isDefined) || internalMethodsForCall.isEmpty
                else
                  parentNode.isDefined
                val isOutputArg = isOutputArgOfInternalMethod(parentNode)
                Some(PathElement(
                  parentNode,
                  callSiteStack,
                  visible,
                  isOutputArg,
                  outEdgeLabel = outLabel
                ))
            case parentNode if parentNode != null =>
                Some(PathElement(parentNode, callSiteStack, outEdgeLabel = outLabel))
            case null =>
                None
      case _ =>
          Some(PathElement(parNode, callSiteStack, outEdgeLabel = outLabel))
    end match
  end elemForEdge

  /** The argument is (an implicit `this`/receiver aside) an argument of a call to a method whose
    * body the engine explores: the sibling-argument taint that the reaching-def pass manufactures
    * for every opaque call must not stand, because the callee's real statements decide what reaches
    * what. Explorability, not internality: an external method parsed with its body
    * (`python-deps=full`) is explored just the same.
    */
  def isOutputArgOfInternalMethod(arg: Expression)(implicit semantics: Semantics): Boolean =
      arg.inCall.l match
        case List(call) =>
            methodsForCall(call)
                .filter(MethodExplorability.isExplorable)
                .nonEmpty && semanticsForCall(call).isEmpty
        case _ =>
            false

  /** For a given node `node`, return all incoming reaching definition edges, unless the source node
    * is (a) a METHOD node, (b) already on the path, or (c) a CALL node to a method where the
    * semantic indicates that taint is propagated to it.
    */
  private def ddgInE(node: CfgNode, isOnPath: CfgNode => Boolean): Vector[Edge] =
      node
          .inE(EdgeTypes.REACHING_DEF)
          .asScala
          .filter { e =>
              e.outNode() match
                case srcNode: CfgNode =>
                    !srcNode.isInstanceOf[Method] && !isOnPath(srcNode)
                case _ => false
          }
          .toVector

  def argToOutputParams(arg: Expression): Iterator[MethodParameterOut] =
      argToMethods(arg).iterator
          .flatMap(method => ArgumentBinding.parametersBound(arg, method.parameter.l))
          .asOutput

  def argToMethods(arg: Expression): List[Method] =
      arg.inCall.l.flatMap { call =>
          methodsForCall(call)
      }

  def methodsForCall(call: Call): List[Method] =
      NoResolve.getCalledMethods(call).toList

  /** True when the call resolves to a callee the walk treats as a boundary it reports at (see
    * [[MethodExplorability.stopsWalkAtCallSite]]): internal code, or external code that arrived
    * with a body. An opaque external callee keeps the permissive walk.
    */
  def isCallToInternalMethod(call: Call): Boolean =
      methodsForCall(call).exists(MethodExplorability.stopsWalkAtCallSite)
  def isCallToInternalMethodWithoutSemantic(call: Call)(implicit semantics: Semantics): Boolean =
      isCallToInternalMethod(call) && semanticsForCall(call).isEmpty

  def semanticsForCall(call: Call)(implicit semantics: Semantics): List[FlowSemantic] =
      CallSemantics.of(call).toList
end Engine

/** The execution context for the data flow engine.
  * @param semantics
  *   pre-determined semantic models for method calls e.g., logical operators, operators for common
  *   data structures.
  * @param config
  *   additional configurations for the data flow engine.
  */
case class EngineContext(
  semantics: Semantics = DefaultSemantics.memoised,
  config: EngineConfig = EngineConfig()
)

/** Various configurations for the data flow engine.
  * @param maxCallDepth
  *   the k-limit for calls and field accesses.
  * @param initialTable
  *   an initial (starting node) -> (path-edges) cache to initiate data flow queries with.
  * @param shareCacheBetweenTasks
  *   enables sharing of previously calculated paths among other tasks.
  * @param maxArgsToAllow
  *   max limit to determine all corresponding arguments at all call sites to the method
  * @param maxOutputArgsExpansion
  *   max number of alternatives one step of the walk fans out to: the arguments of an opaque call,
  *   the out parameters behind an argument, or the callees of a call
  */
case class EngineConfig(
  var maxCallDepth: Int = 3,
  initialTable: Option[mutable.Map[TaskFingerprint, Vector[ReachableByResult]]] = None,
  shareCacheBetweenTasks: Boolean = true,
  maxArgsToAllow: Int = 100,
  maxOutputArgsExpansion: Int = 100,
  // Opt-in (atom `--summaries`). When enabled and `summaries` is populated, the engine prunes
  // cross-call tasks that a method flow summary proves cannot carry taint (for example an output
  // argument the callee never writes). This only removes provably empty work, so results are
  // unchanged; it is off by default.
  var useSummaries: Boolean = false,
  summaries: Map[String, MethodFlowSummary] = Map.empty
)

/** Tracks various performance characteristics of the query engine.
  */
object QueryEngineStatistics extends Enumeration:

  type QueryEngineStatistic = Value

  val PATH_CACHE_HITS, PATH_CACHE_MISSES = Value

  // One LongAdder per key, allocated up front. TaskSolver counts on every step of its recursion,
  // so this must not take a lock: a virtual thread that parks here carries the whole recursion,
  // and resuming such a deep continuation crashes Windows native images (oracle/graal#12764).
  private val statistics: Map[QueryEngineStatistic, LongAdder] =
      QueryEngineStatistics.values.toSeq.map(v => v -> new LongAdder()).toMap

  /** Adds the given value to the associated value to the given [[QueryEngineStatistics]] key.
    * @param key
    *   the key associated with the value to transform.
    * @param value
    *   the value to add to the statistic. Can be negative.
    */
  def incrementBy(key: QueryEngineStatistic, value: Long): Unit =
      statistics(key).add(value)

  /** The results of the measured statistics.
    * @return
    *   a map of each [[QueryEngineStatistic]] and the associated value measurement.
    */
  def results(): Map[QueryEngineStatistic, Long] = statistics.map((k, v) => k -> v.sum())

  /** Sets all the tracked values back to 0.
    */
  def reset(): Unit =
      statistics.values.foreach(_.reset())
end QueryEngineStatistics
