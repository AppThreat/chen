package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call}

import java.util.concurrent.ConcurrentLinkedQueue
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
  import HeldTaskCompletion.*

  /** Add results produced by held task until no more change can be observed.
    *
    * In each round, every held task is completed with those entries of its table cell that the
    * round before added, and the results are added to the table. In the first round these are all
    * entries. What a task makes of an entry does not depend on the other entries, so an entry is
    * looked at once. The computation ends when no result changes the table any more.
    *
    * Results are only added to the cells that are read again: those a held task waits for, and
    * those of the sinks of the query, where every `taskStack` starts. The table keeps the cells
    * that can be a sink's, and no others.
    */
  def completeHeldTasks(): Unit =
    val waiting  = heldTasks.groupBy(_.fingerprint)
    val isRead   = waiting.keySet ++ heldTasks.iterator.map(_.taskStack.head)
    val elements = NumberedElements()
    val table    = mutable.HashMap.empty[TaskFingerprint, BestEntries]
    def entriesOf(cell: TaskFingerprint): BestEntries =
        table.getOrElseUpdate(
          cell,
          BestEntries(checkedPaths, elements, isAwaited = waiting.contains(cell))
        )

    // The old lists are let go one by one, so that they are not in memory beside all new cells
    resultTable.keys.toList.foreach { cell =>
        resultTable.remove(cell).filter(_ => isRead(cell) || canBeSinks(cell)).foreach(
          _.foreach(entry => entriesOf(cell).add(entry))
        )
    }

    val marksOfTasks = Marks()
    def heldTask(task: ReachableByTask): HeldTask =
      val path = task.initialPath
      val ends = task.taskStack.dropRight(1).filter(isRead).map { parent =>
          parent -> (path.indexWhere(x =>
              x.node == parent.sink && x.callSiteStack == parent.callSiteStack
          ) + 1)
      }
      val numbers = path.iterator.take(ends.map(_._2).maxOption.getOrElse(0))
          .map(elements.numberOf).toArray
      val withoutRepetition = marksOfTasks.lengthWithoutRepetition(numbers)
      val parents = ends.collect {
          case (parent, length) if length <= withoutRepetition =>
              Parent(entriesOf(parent), path, length, numbers, elements, checkedPaths)
      }
      HeldTask(numbers.take(parents.map(_.length).maxOption.getOrElse(0)), parents.toArray)

    val heldCells: List[HeldCell] =
        waiting.toList.sortBy((fingerprint, _) =>
            (
              fingerprint.sink.id,
              fingerprint.callSiteStack.map(_.id).toString,
              fingerprint.callDepth,
              fingerprint.fieldContext
            )
        ).map((fingerprint, tasks) =>
            HeldCell(entriesOf(fingerprint), withoutRepetitions(tasks).map(heldTask))
        )

    def takeAdded(): List[(HeldCell, List[Best])] =
        heldCells.map(cell => cell -> cell.entries.takeAdded()).filter(_._2.nonEmpty)

    val unusedMarks = ConcurrentLinkedQueue[Marks]()
    var added       = takeAdded()
    while added.nonEmpty do
      // A round can find many more paths than it keeps, so they are not collected first
      added.grouped(CellsAtOnce).foreach { cells =>
        // Elements get their numbers on this thread, before other threads read them
        cells.foreach((cell, _) => cell.tasks)
        val results = cells.par.map { (cell, known) =>
          val marks  = Option(unusedMarks.poll()).getOrElse(Marks())
          val joined = cell.joinedWith(known, marks)
          unusedMarks.add(marks)
          joined
        }.seq.flatten.groupMap(_._1)(_._2)
        // What a cell keeps depends on the results for that cell only
        results.toList.par.foreach((entries, paths) => paths.foreach(entries.add))
      }
      added = takeAdded()
    table.foreach((cell, entries) =>
        if canBeSinks(cell) && entries.nonEmpty then resultTable.put(cell, entries.toList)
    )
  end completeHeldTasks
end HeldTaskCompletion

private object HeldTaskCompletion:

  /** The number of table cells whose held tasks are completed before the results are added. */
  private val CellsAtOnce = 1024

  /** Whether this can be the cell of a sink of the query, which the engine reads in the end. */
  private def canBeSinks(cell: TaskFingerprint): Boolean =
      cell.callDepth == 0 && cell.callSiteStack.isEmpty && cell.fieldContext.isEmpty

  /** The tasks, each once, in their order. Few are there twice, and hashing a task walks the
    * call-site stack of each element of its path, so only tasks whose stacks are equal and whose
    * paths agree in length and in a few nodes are compared.
    */
  private def withoutRepetitions(tasks: List[ReachableByTask]): List[ReachableByTask] =
      if tasks.sizeIs <= 1 then tasks
      else
        val seen = mutable.HashMap.empty[(List[TaskFingerprint], Int), List[ReachableByTask]]
        tasks.filter { task =>
          val path = task.initialPath
          val step = path.size / 8 + 1
          val key = (
            task.taskStack,
            path.indices.by(step).foldLeft(path.size)((hash, i) =>
                hash * 31 + path(i).node.id().hashCode
            )
          )
          val alike = seen.getOrElse(key, Nil)
          val isNew = !alike.contains(task)
          if isNew then seen(key) = task :: alike
          isNew
        }
end HeldTaskCompletion

/** A table cell with the tasks that wait for its entries. Many cells never get an entry, so the
  * paths of the tasks are looked at only when there is one.
  */
private class HeldCell(val entries: BestEntries, heldTasks: => List[HeldTask]):
  import HeldCell.*

  lazy val tasks: Array[HeldTask] = heldTasks.filter(_.parents.nonEmpty).toArray

  /** In essence, completing a held task simply means appending the path stored in the held task to
    * all results that are available for the held task in the table. In practice, we create one
    * result for each task of the parent task's `taskStack`, so that we do not only get a new result
    * for the sink, but one for each of the parent nodes on the way.
    *
    * The results come with the entries they are to be added to, in the order of the held tasks,
    * then of their parents, then of the known paths.
    */
  def joinedWith(known: List[Best], marks: Marks): List[(BestEntries, KnownPath)] =
    // For each task, how much of its path can follow the known path
    val passed = new Array[Int](tasks.length)

    /** Joins the path with what can follow it, except for what was joined since `passed` was reset.
      * Returns whether nothing is left.
      */
    def join(path: KnownPath): Boolean =
      var isAll       = true
      val isRepeating = !marks.add(path)
      var i           = 0
      while i < tasks.length do
        val task   = tasks(i)
        val before = passed(i)
        if before < task.numbers.length then
          val now = if isRepeating then Nothing else marks.lengthWithoutMark(task.numbers)
          task.join(path, before, now)
          passed(i) = now
          isAll &&= now == task.numbers.length
        i += 1
      marks.remove(path)
      isAll

    known.foreach { best =>
      java.util.Arrays.fill(passed, Nothing)
      // The longest path may pass through a node of the path it is appended to. The shortest one
      // then still shows that the two ends are connected.
      if !join(best.longest) && (best.shortest ne best.longest) then join(best.shortest)
    }
    tasks.iterator.flatMap(_.parents).flatMap(parent =>
        parent.takeJoined().map(parent.entries -> _)
    ).toList
  end joinedWith
end HeldCell

private object HeldCell:
  /** Less than any length: a parent that is not on the held path has the length zero. */
  private val Nothing = -1

/** A held task: the numbers of the elements of its path, as far as a parent needs them, and the
  * parent tasks whose results are read, but for those the held path reaches only by going through
  * an element twice.
  */
private class HeldTask(val numbers: Array[Int], val parents: Array[Parent]):

  /** Joins the path for the parents that are reached after more than `before` and at most `now`
    * elements.
    */
  def join(path: KnownPath, before: Int, now: Int): Unit =
    var i = 0
    while i < parents.length do
      if parents(i).length > before && parents(i).length <= now then parents(i).join(path)
      i += 1

/** A parent of a held task, and what the part of the held path that leads to it, `rest`, says. Only
  * one thread at a time works on the parents of a held task.
  *
  * @param path
  *   the held path
  * @param length
  *   the length of `rest`, with which the held path begins
  * @param numbers
  *   the numbers of the elements of `rest`, and maybe of some that follow
  */
private class Parent(
  val entries: BestEntries,
  path: Vector[PathElement],
  val length: Int,
  numbers: Array[Int],
  elements: NumberedElements,
  checkedPaths: CheckedPaths
):
  private def rest: Vector[PathElement] = path.take(length)

  private val end: Option[Int]          = rest.lastOption.map(elements.pointOf)
  private val lastSeen: Option[AstNode] = checkedPaths.lastSeen(rest)
  private val isConcerned: Boolean      = checkedPaths.concerns(rest)
  private var joined: List[KnownPath]   = Nil

  // The known paths of a cell end alike, so there are few different readings to go on from
  private lazy val readings = mutable.HashMap.empty[CheckedPaths.Reading, CheckedPaths.Reading]

  /** Appends `rest` to the path, unless the result cannot be among the best. */
  def join(known: KnownPath): Unit =
    val joinedEnd = end.getOrElse(known.end)
    if !entries.isSurpassed(known.start, joinedEnd, known.size + length) then
      joined ::= KnownPath(
        known,
        numbers,
        length,
        known.start,
        joinedEnd,
        readings.getOrElseUpdate(known.reading, readingAfter(known.reading))
      )

  /** The paths joined since the last call, in their order. */
  def takeJoined(): List[KnownPath] =
    val result = joined.reverse
    joined = Nil
    result

  private def readingAfter(known: CheckedPaths.Reading): CheckedPaths.Reading =
      if isConcerned || known.last.exists(checkedPaths.concerns(_)) then
        checkedPaths.read(rest, known)
      else known.copy(last = lastSeen.orElse(known.last))
end Parent

/** Numbers for the path elements of a query, so that paths are compared without looking at the
  * call-site stacks of their elements. Two elements with the same number are equal. Elements that
  * are equal but for their visibility are at the same place, and their numbers differ in the lowest
  * bit only.
  */
private[queryengine] class NumberedElements:
  import NumberedElements.*

  /** The elements by number. Of the two elements of a place one can be missing. */
  private var elements = new Array[PathElement](2 * 1024)
  private var places   = 0

  /** A hash table with open addressing, at most half full: one more than a place, or zero. */
  private var slots = new Array[Int](2 * 1024)

  private val points = mutable.HashMap.empty[Point, Int]

  def apply(number: Int): PathElement = elements(number)

  def numberOf(element: PathElement): Int =
    var slot = slotOf(element)
    if slots(slot) == 0 then
      if 2 * places == elements.length then
        grow()
        slot = slotOf(element)
      places += 1
      slots(slot) = places
    val number = 2 * (slots(slot) - 1) + (if element.visible then 1 else 0)
    if elements(number) == null then elements(number) = element
    number

  /** The number of the element as an end of a path. */
  def pointOf(element: PathElement): Int = points.getOrElseUpdate(Point(element), points.size)

  /** The slot of the place of the element, or the free one where it belongs. */
  private def slotOf(element: PathElement): Int =
    var slot = hash(element) & (slots.length - 1)
    while slots(slot) != 0 && !isSamePlace(element, elementAt(slots(slot) - 1)) do
      slot = (slot + 1) & (slots.length - 1)
    slot

  private def elementAt(place: Int): PathElement =
      if elements(2 * place) != null then elements(2 * place) else elements(2 * place + 1)

  private def grow(): Unit =
    elements = java.util.Arrays.copyOf(elements, 2 * elements.length)
    slots = new Array[Int](2 * slots.length)
    (0 until places).foreach(place => slots(slotOf(elementAt(place))) = place + 1)
end NumberedElements

private[queryengine] object NumberedElements:

  /** The place of the element with the given number. No joined path is at one place twice. */
  def placeOf(number: Int): Int = number >> 1

  private def isSamePlace(one: PathElement, other: PathElement): Boolean =
      (one eq other) || one.node.id() == other.node.id() &&
          one.isOutputArg == other.isOutputArg && one.outEdgeLabel == other.outEdgeLabel &&
          one.callSiteStack == other.callSiteStack

  /** Looks at the two innermost calls only, since there are few stacks for one node. */
  private def hash(element: PathElement): Int =
    var hash = element.node.id()
    element.callSiteStack match
      case first :: second :: _ => hash = (hash * 31 + first.id()) * 31 + second.id()
      case first :: Nil         => hash = hash * 31 + first.id()
      case Nil                  =>
    hash = (hash * 31 + element.outEdgeLabel.##) * 2 + (if element.isOutputArg then 1 else 0)
    hash *= 0x9e3779b97f4a7c15L
    (hash ^ (hash >>> 32)).toInt
end NumberedElements

/** The places of a path, to find out quickly whether another path has one of them. */
private class Marks:
  private var words = new Array[Long](1024)

  /** Marks the places of the path. Returns whether none of them was marked before. */
  def add(path: KnownPath): Boolean =
    var isNew = true
    path.foreachPart { (numbers, length) =>
      var i = 0
      while i < length do
        isNew &= add(numbers(i))
        i += 1
    }
    isNew

  def remove(path: KnownPath): Unit = path.foreachPart(remove)

  /** The number of elements before the first one at a marked place. */
  def lengthWithoutMark(numbers: Array[Int]): Int =
    var i = 0
    while i < numbers.length && !isMarked(numbers(i)) do i += 1
    i

  /** The number of elements before the first one at the place of an earlier one. No place may be
    * marked before, and none is afterwards.
    */
  def lengthWithoutRepetition(numbers: Array[Int]): Int =
    var i = 0
    while i < numbers.length && add(numbers(i)) do i += 1
    remove(numbers, i)
    i

  private def isMarked(number: Int): Boolean =
    val place = NumberedElements.placeOf(number)
    val word  = place >> 6
    word < words.length && (words(word) & (1L << place)) != 0

  private def add(number: Int): Boolean =
    val isNew = !isMarked(number)
    val place = NumberedElements.placeOf(number)
    val word  = place >> 6
    if word >= words.length then
      words = java.util.Arrays.copyOf(words, math.max(word + 1, 2 * words.length))
    words(word) |= 1L << place
    isNew

  private def remove(numbers: Array[Int], length: Int): Unit =
    var i = 0
    while i < length do
      val place = NumberedElements.placeOf(numbers(i))
      words(place >> 6) &= ~(1L << place)
      i += 1
end Marks

/** A path of a table cell: the path it goes on from, if any, and the numbers of the elements that
  * follow, which are the first `length` of `numbers`. Paths that go on from the same one share it,
  * and those a held task was completed with share its numbers. A path can have as many parts as
  * there are rounds, so they are walked in a loop, from the last one to the first.
  *
  * @param start
  *   the number of its first point
  * @param end
  *   the number of its last point
  * @param reading
  *   what was read of it
  */
private[queryengine] class KnownPath(
  private val before: KnownPath | Null,
  private val numbers: Array[Int],
  private val length: Int,
  val start: Int,
  val end: Int,
  val reading: CheckedPaths.Reading
):
  val size: Int = length + (if before == null then 0 else before.nn.size)

  /** Calls the function with the numbers of each part and how many of them belong to it. */
  inline def foreachPart(inline f: (Array[Int], Int) => Unit): Unit =
    var part: KnownPath | Null = this
    while part != null do
      f(part.nn.numbers, part.nn.length)
      part = part.nn.before

  /** The number of the element at the given position. */
  def numberAt(position: Int): Int =
    var part  = this
    var start = size - length
    while position < start do
      part = part.before.nn
      start -= part.length
    part.numbers(position - start)

  /** The numbers of all elements from the given position on. */
  def numbersFrom(from: Int): Array[Int] =
    val result = new Array[Int](size - from)
    var end    = result.length
    foreachPart { (numbers, length) =>
      val count = math.min(length, end)
      System.arraycopy(numbers, length - count, result, end - count, count)
      end -= count
    }
    result

  /** The first position at which another path of the same size has another element, or -1. */
  def firstDifference(other: KnownPath): Int =
    var (one, two)       = (this, other)
    var (oneEnd, twoEnd) = (one.length, two.length)
    var end              = size
    var first            = -1
    while end > 0 && !((one eq two) && oneEnd == twoEnd) do
      if oneEnd == 0 then
        one = one.before.nn
        oneEnd = one.length
      else if twoEnd == 0 then
        two = two.before.nn
        twoEnd = two.length
      else
        val count = math.min(oneEnd, twoEnd)
        val difference = java.util.Arrays.mismatch(
          one.numbers,
          oneEnd - count,
          oneEnd,
          two.numbers,
          twoEnd - count,
          twoEnd
        )
        end -= count
        oneEnd -= count
        twoEnd -= count
        if difference >= 0 then first = end + difference
    end while
    first
  end firstDifference
end KnownPath

/** An end of a path. Its hash is kept, since hashing walks the whole call-site stack. */
private[queryengine] case class Point(
  node: AstNode,
  callSiteStack: List[Call],
  isOutputArg: Boolean
):
  override val hashCode: Int = scala.runtime.ScalaRunTime._hashCode(this)

private[queryengine] object Point:
  def apply(element: PathElement): Point =
      Point(element.node, element.callSiteStack, element.isOutputArg)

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
  *
  * @param isAwaited
  *   whether held tasks wait for the entries, so that those that are added have to be known
  */
private[queryengine] class BestEntries(
  checkedPaths: CheckedPaths,
  elements: NumberedElements,
  isAwaited: Boolean
):
  import BestEntries.*

  private val groups  = mutable.LongMap.empty[Group]
  private val inOrder = mutable.ArrayBuffer.empty[Group]
  private val added   = mutable.LinkedHashSet.empty[(Group, Set[String])]

  def nonEmpty: Boolean = inOrder.nonEmpty

  def toList: List[TableEntry] =
      inOrder.iterator.flatMap(_.best.valuesIterator).map { best =>
          TableEntry(best.longest.numbersFrom(0).iterator.map(elements(_)).toVector)
      }.toList

  /** What was added since the last call, as it is now. */
  def takeAdded(): List[Best] =
    val result = added.toList.flatMap((group, blockers) => group.best.get(blockers))
    added.clear()
    result

  def add(entry: TableEntry): Unit =
    val path    = entry.path
    val numbers = path.iterator.map(elements.numberOf).toArray
    add(KnownPath(
      null,
      numbers,
      numbers.length,
      elements.pointOf(path.head),
      elements.pointOf(path.last),
      checkedPaths.read(path)
    ))

  /** Whether a path between these points with this size will not be added, whatever is on it. That
    * is certain when a path without blockers is there: it is never dropped, no path with blockers
    * is kept beside it, and one without them has to be longer or shorter than those that are there.
    */
  def isSurpassed(start: Int, end: Int, size: Int): Boolean =
    val group = groups.getOrNull(ends(start, end))
    group != null && {
        val best = group.best.getOrElse(Set.empty, null)
        best != null && size < best.longest.size && size >= best.shortest.size
    }

  /** Adds the path, unless those that are there are at least as good. */
  def add(path: KnownPath): Unit =
    val blockers = path.reading.blockers
    val group    = groups.getOrElseUpdate(ends(path.start, path.end), newGroup())
    group.best.get(blockers) match
      case Some(Best(longest, shortest)) =>
          val isLongest = path.size > longest.size ||
              path.size == longest.size && isBetter(path, longest)
          val isShortest = path.size < shortest.size
          if isLongest || isShortest then
            if isAwaited then added += ((group, blockers))
            group.best = group.best.updated(
              blockers,
              Best(if isLongest then path else longest, if isShortest then path else shortest)
            )
      case None =>
          val sets = checkedPaths.kept(blockers :: group.best.keys.toList)
          if sets.contains(blockers) then
            if isAwaited then added += ((group, blockers))
            group.best =
                group.best.updated(blockers, Best(path, path)).filter((set, _) =>
                    sets.contains(set)
                )
    end match
  end add

  private def newGroup(): Group =
    val group = Group()
    inOrder += group
    group

  /** Whether the text of the path comes before that of another path of the same length. */
  private def isBetter(path: KnownPath, than: KnownPath): Boolean =
    // the text before the first difference is the same
    val from = path.firstDifference(than)
    from >= 0 && {
        val (one, other)  = (path.numberAt(from), than.numberAt(from))
        val (id, otherId) = (elements(one).node.id(), elements(other).node.id())
        // a text begins with the id of the node, and the comma after it comes before all digits
        if id != otherId then id.toString < otherId.toString
        else
          val (here, there) = (text(one), text(other))
          // where one goes on after the other ends, what follows decides
          if here.startsWith(there) || there.startsWith(here) then
            text(path.numbersFrom(from)) < text(than.numbersFrom(from))
          else here < there
    }

  private def text(numbers: Array[Int]): String = numbers.map(text).mkString("-")

  private def text(number: Int): String =
    val x = elements(number)
    (x.node.id, x.callSiteStack.map(_.id), x.visible, x.isOutputArg, x.outEdgeLabel).toString
end BestEntries

private[queryengine] object BestEntries:

  /** The numbers of two points in one. */
  private def ends(start: Int, end: Int): Long = start.toLong << 32 | end

  /** The paths between the same two points, by their blockers. */
  private class Group:
    var best: Map[Set[String], Best] = Map.empty

/** The longest and the shortest path of a group. */
private[queryengine] case class Best(longest: KnownPath, shortest: KnownPath)
