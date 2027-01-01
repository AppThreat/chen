package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call}

import scala.collection.mutable

/** A plain version of [[HeldTaskCompletion]] that writes out every path and runs on one thread. It
  * says what the results have to be, and [[HeldTaskCompletionEqualityTests]] compares the two.
  */
private[queryengine] object ReferenceHeldTaskCompletion:

  def complete(
    heldTasks: List[ReachableByTask],
    resultTable: mutable.Map[TaskFingerprint, List[TableEntry]],
    checkedPaths: CheckedPaths,
    isBetter: (Vector[PathElement], Vector[PathElement]) => Boolean = BestEntries.isBetter
  ): Unit = Completion(heldTasks, resultTable, checkedPaths, isBetter).completeHeldTasks()

  class Completion(
    heldTasks: List[ReachableByTask],
    resultTable: mutable.Map[TaskFingerprint, List[TableEntry]],
    checkedPaths: CheckedPaths,
    isBetter: (Vector[PathElement], Vector[PathElement]) => Boolean
  ):

    /** Add results produced by held task until no more change can be observed.
      *
      * In each round, every held task is completed with those entries of its table cell that the
      * round before added, and the results are added to the table. In the first round these are all
      * entries. What a task makes of an entry does not depend on the other entries, so an entry is
      * looked at once. The computation ends when no result changes the table any more.
      *
      * Results are only added to the cells that are read again: those a held task waits for, and
      * those of the sinks of the query, where every `taskStack` starts.
      */
    def completeHeldTasks(): Unit =
      val heldAt = heldTasks.iterator.map(_.fingerprint).toSet
      val isRead = heldAt ++ heldTasks.iterator.map(_.taskStack.head)
      val table =
          mutable.HashMap.from(resultTable.view.mapValues(BestEntries(checkedPaths, isBetter, _)))
      val toProcess: List[(TaskFingerprint, List[HeldTask])] =
          heldTasks.distinct.groupBy(_.fingerprint).toList.sortBy((fingerprint, _) =>
              (
                fingerprint.sink.id,
                fingerprint.callSiteStack.map(_.id).toString,
                fingerprint.callDepth,
                fingerprint.fieldContext
              )
          ).map((fingerprint, tasks) =>
              fingerprint -> tasks.map(new HeldTask(_, isRead, checkedPaths))
          )

      def takeAdded(cells: Iterable[TaskFingerprint]): Map[TaskFingerprint, List[Best]] =
          cells.iterator.filter(heldAt).map(cell => cell -> table(cell).takeAdded()).toMap

      var added = takeAdded(table.keys)
      while added.nonEmpty do
        val changed = mutable.HashSet.empty[TaskFingerprint]
        // A round can find many more paths than it keeps, so they are not collected first
        toProcess.filter((cell, _) => added.contains(cell)).grouped(CellsAtOnce).foreach { cells =>
          val results = cells
              .map((cell, tasks) => resultsForHeldTasks(tasks, added(cell)))
              .flatten.groupMap(_._1)(_._2)
          results.keysIterator.foreach(cell =>
              table.getOrElseUpdate(cell, BestEntries(checkedPaths, isBetter, Nil))
          )
          // What a cell keeps depends on the results for that cell only
          changed ++= results.toList.flatMap { (cell, paths) =>
              Option.when(paths.count(table(cell).add) > 0)(cell)
          }
        }
        added = takeAdded(changed)
      table.foreach((fingerprint, entries) => resultTable.put(fingerprint, entries.toList))
    end completeHeldTasks

    /** In essence, completing a held task simply means appending the path stored in the held task
      * to all results that are available for the held task in the table. In practice, we create one
      * result for each task of the parent task's `taskStack`, so that we do not only get a new
      * result for the sink, but one for each of the parent nodes on the way.
      */
    private def resultsForHeldTasks(
      tasks: List[HeldTask],
      entries: List[Best]
    ): List[(TaskFingerprint, JoinedPath)] =
      val known = entries.map { best =>
        val longest = new ElementsByNode(best.longest.path)
        val shortest =
            if best.shortest eq best.longest then longest
            else new ElementsByNode(best.shortest.path)
        (best, longest, shortest)
      }
      for
        task   <- tasks
        parent <- task.parents
        rest = task.pathTo(parent)
        (best, longest, shortest) <- known
        // The longest path may pass through a node of the path it is appended to. The shortest one
        // then still shows that the two ends are connected.
        path <-
            if longest.canGoOnWith(rest) then Some(best.longest)
            else if shortest.canGoOnWith(rest) then Some(best.shortest)
            else None
      yield (parent.fingerprint, new JoinedPath(path, rest, parent, checkedPaths))
    end resultsForHeldTasks
  end Completion

  private val CellsAtOnce = 1024

  /** A held task with what is asked about it in every round. */
  class HeldTask(
    task: ReachableByTask,
    isRead: Set[TaskFingerprint],
    checkedPaths: CheckedPaths
  ):
    /** The parent tasks whose results are read, but for those the held path reaches only by going
      * through an element twice.
      */
    lazy val parents: List[Parent] =
      val path = task.initialPath.toVector
      task.taskStack.toList.dropRight(1).filter(isRead).flatMap { fingerprint =>
        val length = path.indexWhere(x =>
            x.node == fingerprint.sink && x.callSiteStack == fingerprint.callSiteStack
        ) + 1
        val rest = path.take(length)
        Option.when(!new ElementsByNode(rest).hasRepetition)(
          Parent(
            fingerprint,
            length,
            rest.lastOption.map(Point(_)),
            checkedPaths.lastSeen(rest),
            checkedPaths.concerns(rest)
          )
        )
      }

    def pathTo(parent: Parent): Vector[PathElement] = task.initialPath.toVector.take(parent.length)
  end HeldTask

  /** A parent of a held task, and what the part of the held path that leads to it says: its length,
    * its end, its last node that a consumer sees, and whether it has a node that matters to the
    * checks.
    */
  case class Parent(
    fingerprint: TaskFingerprint,
    length: Int,
    end: Option[Point],
    lastSeen: Option[AstNode],
    isConcerned: Boolean
  )

  /** The elements of a path by node. Two elements can only be equal when their nodes are, so an
    * element is compared only with those at the same node, and nothing is hashed but the node id:
    * hashing an element walks its whole call-site stack.
    */
  class ElementsByNode(path: Vector[PathElement]):

    private val byNode = new mutable.LongMap[List[PathElement]](path.size * 2)

    val hasRepetition: Boolean =
      var isRepeated = false
      path.foreach { element =>
        val sameNode = byNode.getOrElse(element.node.id(), Nil)
        isRepeated ||= isAmong(element, sameNode)
        byNode(element.node.id()) = element :: sameNode
      }
      isRepeated

    /** Whether no element is on the path twice when `rest`, which has none twice, is appended. */
    def canGoOnWith(rest: Vector[PathElement]): Boolean =
        !hasRepetition &&
            !rest.exists(element => isAmong(element, byNode.getOrElse(element.node.id(), Nil)))

    private def isAmong(element: PathElement, sameNode: List[PathElement]): Boolean =
        sameNode.exists(other =>
            element.isOutputArg == other.isOutputArg &&
                element.outEdgeLabel == other.outEdgeLabel &&
                element.callSiteStack == other.callSiteStack
        )
  end ElementsByNode

  /** A path of a table cell with its two ends and what was read of it. */
  case class KnownPath(
    path: Vector[PathElement],
    ends: (Point, Point),
    reading: CheckedPaths.Reading
  )

  /** A path that may be added to a table cell. Most are not, so it is put together only then. */
  class JoinedPath(
    known: KnownPath,
    rest: Vector[PathElement],
    parent: Parent,
    checkedPaths: CheckedPaths
  ):
    val size: Int            = known.path.size + rest.size
    val ends: (Point, Point) = parent.end.fold(known.ends)(end => (known.ends._1, end))
    val reading: CheckedPaths.Reading =
        if parent.isConcerned || known.reading.last.exists(checkedPaths.concerns(_)) then
          checkedPaths.read(rest, known.reading)
        else known.reading.copy(last = parent.lastSeen.orElse(known.reading.last))

    def join: KnownPath = KnownPath(known.path ++ rest, ends, reading)

  /** An end of a path. Its hash is kept, since hashing walks the whole call-site stack. */
  case class Point(
    node: AstNode,
    callSiteStack: List[Call],
    isOutputArg: Boolean
  ):
    override val hashCode: Int = scala.runtime.ScalaRunTime._hashCode(this)

  object Point:
    def apply(element: PathElement): Point =
        Point(element.node, element.callSiteStack, element.isOutputArg)

  /** The results of one table cell without duplicates.
    *
    * We treat entries as the same if their start and end point are the same. Points are given by
    * nodes in the graph, the `callSiteStack` and the `isOutputArg` flag.
    *
    * Of a group of flows that we treat as the same, [[CheckedPaths]] decides which sets of checks
    * one flow is kept for, usually a single one. For each of them we keep the flow with the maximum
    * length. If there are multiple flows with maximum length, we keep the one that is smallest in
    * terms of a string representation that takes into account all fields. The shortest one is kept
    * beside it for completing tasks, and is not a result of its own.
    */
  class BestEntries(
    checkedPaths: CheckedPaths,
    isBetter: (Vector[PathElement], Vector[PathElement]) => Boolean
  ):

    private val groups = mutable.LinkedHashMap.empty[(Point, Point), Map[Set[String], Best]]
    private val added  = mutable.LinkedHashSet.empty[((Point, Point), Set[String])]

    def toList: List[TableEntry] =
        groups.valuesIterator.flatMap(_.valuesIterator).map(best => TableEntry(best.longest.path)).toList

    /** What was added since the last call, as it is now. */
    def takeAdded(): List[Best] =
      val result = added.toList.flatMap((ends, blockers) => groups(ends).get(blockers))
      added.clear()
      result

    /** Adds the entry, unless those that are there are at least as good. Returns whether it was
      * added.
      */
    def add(path: JoinedPath): Boolean = add(path.ends, path.size, path.reading.blockers)(path.join)

    def add(entry: TableEntry): Boolean =
      val path  = entry.path
      val known = KnownPath(path, (Point(path.head), Point(path.last)), checkedPaths.read(path))
      add(known.ends, path.size, known.reading.blockers)(known)

    private def add(ends: (Point, Point), size: Int, blockers: Set[String])(
      path: => KnownPath
    ): Boolean =
      lazy val entry = path
      val group      = groups.getOrElse(ends, Map.empty)
      group.get(blockers) match
        case Some(best) =>
            val longest = best.longest.path
            val isLongest =
                size > longest.size || size == longest.size && isBetter(entry.path, longest)
            val isShortest = size < best.shortest.path.size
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
  case class Best(longest: KnownPath, shortest: KnownPath)

  object BestEntries:
    def apply(
      checkedPaths: CheckedPaths,
      isBetter: (Vector[PathElement], Vector[PathElement]) => Boolean,
      list: List[TableEntry]
    ): BestEntries =
      val entries = new BestEntries(checkedPaths, isBetter)
      list.foreach(entries.add)
      entries

    /** Whether the text of the path comes before that of another path of the same length. */
    def isBetter(path: Vector[PathElement], than: Vector[PathElement]): Boolean =
      // the text before the first difference is the same
      val from = path.indices.indexWhere(i => path(i) != than(i))
      from >= 0 && {
          val (here, there) = (text(path(from)), text(than(from)))
          // where one goes on after the other ends, what follows decides
          if here.startsWith(there) || there.startsWith(here) then
            text(path.drop(from)) < text(than.drop(from))
          else here < there
      }

    private def text(path: Vector[PathElement]): String = path.map(text).mkString("-")

    private def text(x: PathElement): String =
        (x.node.id, x.callSiteStack.map(_.id), x.visible, x.isOutputArg, x.outEdgeLabel).toString
  end BestEntries
end ReferenceHeldTaskCompletion
