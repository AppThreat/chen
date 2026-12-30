package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call}

import scala.collection.mutable
import scala.collection.parallel.CollectionConverters.*

/** Complete held tasks using the result table. The result table is modified in the process.
  *
  * Results obtained when completing a held task depend on the following:
  *
  * (a) the `initialPath` of the held task (path from the node where the task was held down to a
  * sink)
  *
  * (b) the entries in the table for `heldTask.fingerprint`.
  *
  * Upon completing a task, new results are stored in the table for each task of its `taskStack`.
  * This means that we may not end up with all results when first completing a task because another
  * task needs to be completed first so that all results for `heldTask.fingerprint` are available.
  * We address this problem by computing results in a loop until no more changes can be observed.
  */
class HeldTaskCompletion private[queryengine] (
  heldTasks: List[ReachableByTask],
  resultTable: mutable.Map[TaskFingerprint, List[TableEntry]],
  checkedPaths: CheckedPaths
):

  /** Add results produced by held task until no more change can be observed.
    *
    * In each round, every held task is completed with those entries of its table cell that the
    * round before added, and the results are added to the table. In the first round these are all
    * entries. What a task makes of an entry does not depend on the other entries, so an entry is
    * looked at once. The computation ends when no result changes the table any more.
    */
  def completeHeldTasks(): Unit =

    val table = mutable.HashMap.from(resultTable.view.mapValues(BestEntries(checkedPaths, _)))
    val toProcess =
        heldTasks.distinct.sortBy(x =>
            (
              x.fingerprint.sink.id,
              x.fingerprint.callSiteStack.map(_.id).toString,
              x.callDepth,
              x.fingerprint.fieldContext
            )
        )
    var added = table.view.mapValues(_.takeAdded()).toMap

    while added.nonEmpty do
      val results = toProcess
          .filter(t => added.contains(t.fingerprint))
          .par
          .map(t => resultsForHeldTask(t, added(t.fingerprint)))
          .seq
      val changed = results.iterator.flatten.collect {
          case (fingerprint, entry)
              if table.getOrElseUpdate(fingerprint, BestEntries(checkedPaths, Nil)).add(entry) =>
              fingerprint
      }.toSet
      added = changed.iterator.map(f => f -> table(f).takeAdded()).toMap
    table.foreach((fingerprint, entries) => resultTable.put(fingerprint, entries.toList))
  end completeHeldTasks

  /** In essence, completing a held task simply means appending the path stored in the held task to
    * all results that are available for the held task in the table. In practice, we create one
    * result for each task of the parent task's `taskStack`, so that we do not only get a new result
    * for the sink, but one for each of the parent nodes on the way.
    */
  private def resultsForHeldTask(
    heldTask: ReachableByTask,
    entries: List[Best]
  ): List[(TaskFingerprint, TableEntry)] =
      // Create a flat list of results by computing results for each
      // table entry and appending them.
      entries.flatMap { case Best(longest, shortest) =>
          val completed = createResultsForHeldTaskAndTableResult(heldTask, longest)
          // The longest path may pass through a node of the path it is appended to. The shortest one
          // then still shows that the two ends are connected.
          if (shortest eq longest) || completed.sizeIs == heldTask.taskStack.size - 1 then completed
          else
            val found = completed.map(_._1).toSet
            completed ++ createResultsForHeldTaskAndTableResult(heldTask, shortest)
                .filterNot((fingerprint, _) => found(fingerprint))
      }

  /** This method creates a list of results from a held task and a table entry by appending paths of
    * the held task to the path stored in the held task (`initialPath`) up to each of its parent
    * tasks.
    *
    * A possible optimization here is to store computed slices in a lazily populated table and
    * attempt to look them up.
    */
  private def createResultsForHeldTaskAndTableResult(
    heldTask: ReachableByTask,
    result: TableEntry
  ): List[(TaskFingerprint, TableEntry)] =
    val parentTasks = heldTask.taskStack.dropRight(1)
    val initialPath = heldTask.initialPath
    parentTasks
        .map { parentTask =>
          val stopIndex = initialPath.indexWhere(x =>
              x.node == parentTask.sink && x.callSiteStack == parentTask.callSiteStack
          ) + 1
          val initialPathOnlyUpToSink = initialPath.slice(0, stopIndex)
          val newPath                 = result.path ++ initialPathOnlyUpToSink
          (parentTask, TableEntry(newPath))
        }
        .filter { case (_, tableEntry) => containsCycle(tableEntry) }

  /** NB: true when the path has NO repeated element - the name has it backwards.
    *
    * Two elements can only be equal when their nodes are, so an element is compared only with the
    * earlier ones at the same node. Nothing is hashed but the node id: hashing an element walks its
    * whole call-site stack, and long paths pass through the same nodes many times.
    */
  private def containsCycle(tableEntry: TableEntry): Boolean =
    val seen = new java.util.HashMap[Long, List[PathElement]](tableEntry.path.size * 2)
    tableEntry.path.forall { x =>
      val sameNode = seen.getOrDefault(x.node.id(), Nil)
      seen.put(x.node.id(), x :: sameNode)
      !sameNode.exists(y =>
          x.isOutputArg == y.isOutputArg && x.outEdgeLabel == y.outEdgeLabel &&
              x.callSiteStack == y.callSiteStack
      )
    }
end HeldTaskCompletion

/** The results of one table cell without duplicates.
  *
  * We treat entries as the same if their start and end point are the same. Points are given by
  * nodes in the graph, the `callSiteStack` and the `isOutputArg` flag.
  *
  * Of a group of flows that we treat as the same, [[CheckedPaths]] decides which sets of checks one
  * flow is kept for, usually a single one. For each of them we keep the flow with the maximum
  * length. If there are multiple flows with maximum length, we keep the one that is smallest in
  * terms of a string representation that takes into account all fields. The shortest one is kept
  * beside it for completing tasks, and is not a result of its own.
  */
private[queryengine] class BestEntries(checkedPaths: CheckedPaths):
  import BestEntries.*

  private val groups = mutable.LinkedHashMap.empty[(Point, Point), Map[Set[String], Best]]
  private val added  = mutable.LinkedHashSet.empty[((Point, Point), Set[String])]

  def toList: List[TableEntry] =
      groups.valuesIterator.flatMap(_.valuesIterator).map(_.longest).toList

  /** What was added since the last call, as it is now. */
  def takeAdded(): List[Best] =
    val result = added.toList.flatMap((ends, blockers) => groups(ends).get(blockers))
    added.clear()
    result

  /** Adds the entry, unless those that are there are at least as good. Returns whether it was
    * added.
    */
  def add(entry: TableEntry): Boolean =
    val ends     = (point(entry.path.head), point(entry.path.last))
    val blockers = checkedPaths.blockersOf(entry.path)
    val group    = groups.getOrElse(ends, Map.empty)
    group.get(blockers) match
      case Some(best) =>
          val isLongest  = isBetter(entry.path, best.longest)
          val isShortest = entry.path.length < best.shortest.path.length
          if isLongest || isShortest then
            added += ((ends, blockers))
            groups(ends) = group.updated(
              blockers,
              Best(
                if isLongest then entry else best.longest,
                if isShortest then entry else best.shortest
              )
            )
          isLongest || isShortest
      case None =>
          val sets    = checkedPaths.kept(blockers :: group.keys.toList)
          val isAdded = sets.contains(blockers)
          if isAdded then
            added += ((ends, blockers))
            val all = group.updated(blockers, Best(entry, entry))
            groups(ends) = all.filter((set, _) => sets.contains(set))
          isAdded
    end match
  end add
end BestEntries

/** The longest and the shortest path of a group. */
private[queryengine] case class Best(longest: TableEntry, shortest: TableEntry)

private[queryengine] object BestEntries:
  private type Point = (AstNode, List[Call], Boolean)

  def apply(checkedPaths: CheckedPaths, list: List[TableEntry]): BestEntries =
    val entries = new BestEntries(checkedPaths)
    list.foreach(entries.add)
    entries

  private def point(e: PathElement): Point = (e.node, e.callSiteStack, e.isOutputArg)

  private def isBetter(path: Vector[PathElement], than: TableEntry): Boolean =
      if path.length != than.path.length then path.length > than.path.length
      else
        // the text before the first difference is the same
        val from = path.indices.indexWhere(i => path(i) != than.path(i))
        from >= 0 && text(path.drop(from)) < text(than.path.drop(from))

  private def text(path: Vector[PathElement]): String =
      path.map(x =>
          (x.node.id, x.callSiteStack.map(_.id), x.visible, x.isOutputArg, x.outEdgeLabel).toString
      ).mkString("-")
end BestEntries
