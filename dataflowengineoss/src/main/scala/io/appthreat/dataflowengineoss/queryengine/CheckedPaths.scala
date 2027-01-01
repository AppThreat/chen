package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.NoResolve
import io.shiftleft.semanticcpg.utils.ArgumentBinding

import scala.collection.mutable

/** Decides which of the paths between the same two places the engine keeps.
  *
  * Consumers such as atom drop a path that goes through a check or a sanitizer. Keeping only the
  * longest path would then lose a flow whenever the longest one is checked and another one is not.
  * Each path therefore gets the set of things on it that can stop a flow, its blockers, and a path
  * is kept unless another one of the same group has a strict subset of its blockers. Among paths
  * with the same set the longest is kept. A group in which no path has a blocker keeps the longest
  * path only.
  *
  * The blockers are:
  *
  *   - `*`, which stops every flow and so stands alone: a call tagged `predicate`, a step from one
  *     argument of such a call to another, and a call or identifier tagged `sanitizer` that has no
  *     category.
  *   - the categories of a `sanitizer` call, from its `sanitizer-<category>` tags.
  *   - the tags that a consumer may treat as stopping a flow, such as atom's `appsec` profile.
  *
  * An argument of a sanitizer call counts only when the path goes on through that call, as in atom.
  */
private[queryengine] final class CheckedPaths private (
  index: CheckedPaths.Index,
  startingPoints: Set[Long]
):

  import CheckedPaths.*

  /** The paths to keep out of `group`, whose members share their two ends. At most [[MaxKept]]
    * results are returned, those with the fewest blockers first. `tieBreak` chooses between paths
    * of the same length and the same blockers.
    */
  def select[T](group: List[T])(pathOf: T => Vector[PathElement])(tieBreak: T => String): List[T] =

    def longest(results: List[T]): T =
      val bySize     = results.map(r => pathOf(r).length -> r).sortBy(_._1).reverse
      val maxLength  = bySize.head._1
      val candidates = bySize.takeWhile(_._1 == maxLength).map(_._2)
      if candidates.sizeIs == 1 then candidates.head else candidates.minBy(tieBreak)

    if group.sizeIs <= 1 then group
    else if index.isEmpty then List(longest(group))
    else
      val blocked = group.map(r => blockersOf(pathOf(r)) -> r)
      val sets    = blocked.map(_._1).distinct
      if sets.sizeIs == 1 then List(longest(group))
      else kept(sets).map(set => longest(blocked.collect { case (`set`, result) => result }))

  /** The sets of blockers of which a path is kept: those that no other set undercuts, and at most
    * [[MaxKept]] of them, the smallest first.
    */
  def kept(sets: List[Set[String]]): List[Set[String]] =
      if sets.sizeIs <= 1 then sets
      else
        sets
            .filterNot(set => sets.exists(other => other != set && covers(set, other)))
            .sortBy(set => (set == Everything, set.size, set.toList.sorted.mkString(",")))
            .take(MaxKept)

  /** Whether every flow that `other` stops is also stopped by `set`. */
  private def covers(set: Set[String], other: Set[String]): Boolean =
      set == Everything || other.subsetOf(set)

  /** Whether a path that goes from an argument of the call to `next` passes the call: `next` is the
    * call or an expression built on its result. An expression that reads the variable beside the
    * call too, as in `parseInt(id) || id`, may have it from there.
    */
  private def goesThrough(argument: AstNode, next: AstNode, call: Long): Boolean =
      next.id() == call || next.ast.id(call).headOption.exists { inner =>
          argument match
            case read: Identifier =>
                val inCall = inner.ast.isIdentifier.id.toSet
                !next.ast.isIdentifier.nameExact(read.name).exists(i => !inCall.contains(i.id()))
            case _ => true
      }

  /** The things on the path that can stop a flow. */
  def blockersOf(path: Vector[PathElement]): Set[String] = read(path).blockers

  /** Whether the path has a node that can make a difference to the blockers. Most have none. */
  def concerns(path: Vector[PathElement]): Boolean =
      !index.isEmpty && path.exists(element => index.concerns(element.node.id()))

  def concerns(node: AstNode): Boolean = index.concerns(node.id())

  /** The last node that a consumer sees. */
  def lastSeen(path: Vector[PathElement]): Option[AstNode] =
      path.reverseIterator.find(isSeen).map(_.node)

  private def isSeen(element: PathElement): Boolean =
      element.visible || startingPoints.contains(element.node.id())

  /** Reads a path from its start on, or the rest of one whose first part was read before. */
  def read(path: Vector[PathElement], before: Reading = Reading.Nothing): Reading =
      if index.isEmpty then before
      else
        var last     = before.last
        var blockers = before.blockers
        path.foreach { element =>
          // The elements a consumer sees: the visible ones, without repetitions of a node.
          val id = element.node.id()
          if (blockers ne Everything) && !last.exists(_.id() == id) &&
            isSeen(element)
          then
            if index.concerns(id) || last.exists(node => index.concerns(node.id())) then
              blockers = withBlockersAt(element.node, last, blockers)
            last = Some(element.node)
        }
        Reading(last, blockers)

  /** The blockers with those of a node and of the step to it from the one before. */
  private def withBlockersAt(
    node: AstNode,
    previous: Option[AstNode],
    blockers: Set[String]
  ): Set[String] =
    val id         = node.id()
    val found      = Set.newBuilder[String].addAll(blockers)
    var everything = index.predicates.contains(id)
    index.neutralizers.get(id).foreach(found ++= _)

    def sanitizedFor(categories: Set[String]): Unit =
        if categories.isEmpty then everything = true else found ++= categories
    index.sanitizers.get(id).foreach(sanitizedFor)

    previous.foreach { argument =>
      index.predicateOfArgument.get(argument.id()).foreach { call =>
          if index.predicateOfArgument.get(id).contains(call) then everything = true
      }
      // Whether the last node's call is passed depends on what a longer path goes on to, and
      // that node is the same for the whole group, so only the nodes before it are asked.
      index.sanitizerOfArgument.get(argument.id()).foreach { call =>
          if goesThrough(argument, node, call) then sanitizedFor(index.sanitizers(call))
      }
      // A step from a variable's definition to a call that reads it through a checked argument
      index.checkedReads.get(id).foreach { names =>
        val variable = argument match
          case identifier: Identifier   => Some(identifier.name)
          case param: MethodParameterIn => Some(param.name)
          case _                        => None
        if variable.exists(names.contains) then everything = true
      }
    }
    if everything then Everything else found.result()
  end withBlockersAt
end CheckedPaths

private[queryengine] object CheckedPaths:

  /** The most paths kept for one group. Paths are only kept side by side when their blockers are
    * not subsets of one another, such as one through an HTML sanitizer and one through a URL
    * encoder.
    */
  val MaxKept = 4

  private val Everything: Set[String] = Set("*")

  /** What was read of a path: its last node that a consumer sees, and its blockers. */
  final case class Reading(last: Option[AstNode], blockers: Set[String])

  object Reading:
    val Nothing: Reading = Reading(None, Set.empty)

  private val Predicate      = "predicate"
  private val Sanitizer      = "sanitizer"
  private val CategoryPrefix = "sanitizer-"
  private val NeutralizerTags =
      Set("validation", "sanitization", Sanitizer, "encode", "db-read")

  private def isRead(tagName: String): Boolean =
      tagName == Predicate || NeutralizerTags.contains(tagName) ||
          tagName.startsWith(CategoryPrefix)

  /** What the tags of one graph say, by node id: a node would keep its graph from being collected.
    */
  private final case class Index(
    stamp: (Int, Long),
    predicates: Set[Long],
    predicateOfArgument: Map[Long, Long],
    sanitizers: Map[Long, Set[String]],
    sanitizerOfArgument: Map[Long, Long],
    checkedReads: Map[Long, Set[String]],
    neutralizers: Map[Long, Set[String]]
  ):
    val isEmpty: Boolean =
        predicates.isEmpty && sanitizers.isEmpty && neutralizers.isEmpty

    /** Every node that says anything. Most paths have none of them, and this is asked for each
      * element of each path, so the ids are not boxed.
      */
    private val concerned: mutable.LongMap[Unit] =
      val ids = mutable.LongMap.empty[Unit]
      (predicates.iterator ++ predicateOfArgument.keysIterator ++ sanitizers.keysIterator ++
          sanitizerOfArgument.keysIterator ++ checkedReads.keysIterator ++
          neutralizers.keysIterator).foreach(id => ids.update(id, ()))
      ids

    def concerns(id: Long): Boolean = concerned.contains(id)
  end Index

  private val indexes = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Index]()
  )

  /** For one query. The tags are read once per graph, and again only when the tags that matter here
    * have gained a node or an edge. A tag node may be shared, so the edges are counted too.
    */
  def forQuery(sinks: List[CfgNode], startingPoints: List[CfgNode]): CheckedPaths =
    val index = sinks.headOption match
      case None => Index((0, 0L), Set.empty, Map.empty, Map.empty, Map.empty, Map.empty, Map.empty)
      case Some(sink) =>
          val graph = sink.graph
          val cpg   = Cpg(using graph)
          val tags  = cpg.tag.filter(t => isRead(t.name)).l
          val stamp = (tags.size, tags.iterator.map(_._taggedByIn.size.toLong).sum)
          indexes.compute(
            graph,
            (_, known) =>
                if known != null && known.stamp == stamp then known else read(cpg, stamp)
          )
    new CheckedPaths(index, startingPoints.iterator.map(_.id()).toSet)

  /** What a path can come from when it goes through the call. Ruby writes `h(params[:q].strip)` as
    * accesses and calls inside the argument, and the path may show the innermost one only.
    */
  private def argumentsOf(call: Call): List[Long] =
      if ArgumentBinding.isRuby(call) then
        call.argument.ast.collectAll[Expression].id.l
      else call.argument.map(_.id()).l

  private def read(cpg: Cpg, stamp: (Int, Long)): Index =
    val predicates     = cpg.tag.nameExact(Predicate).call.l
    val sanitizerCalls = cpg.tag.nameExact(Sanitizer).call.dedup.l
    val categories = sanitizerCalls.map { call =>
        call.id() -> call.tag.name.l.collect {
            case name if name.startsWith(CategoryPrefix) => name.stripPrefix(CategoryPrefix)
        }.toSet
    }.toMap
    val checkedIdentifiers = cpg.tag.nameExact(Sanitizer).identifier.l
    val checkedIds         = checkedIdentifiers.map(_.id()).toSet
    val checkedReads = checkedIdentifiers.flatMap(_.inCall.l).distinct.map { call =>
        call.id() -> call.argument.isIdentifier.filter(a => checkedIds(a.id())).name.toSet
    }.toMap

    // Under a neutralizer tag, a node stops a flow itself and as the call of an argument. A tagged
    // method does so at its calls.
    val neutralized = NeutralizerTags.toList.flatMap { tagName =>
      def tagged = cpg.tag.nameExact(tagName)
      val calls  = tagged.call.l ++ tagged.method.callIn(using NoResolve).l
      val ids = calls.map(_.id()) ++ calls.flatMap(_.argument.map(_.id()).l) ++
          tagged.parameter.id.l ++ tagged.identifier.id.l
      ids.map(_ -> s"neutralizer:$tagName")
    }

    Index(
      stamp,
      predicates.map(_.id()).toSet,
      predicates.flatMap(call => call.argument.map(_.id() -> call.id()).l).toMap,
      categories ++ checkedIds.map(_ -> Set.empty[String]),
      sanitizerCalls.flatMap(call => argumentsOf(call).map(_ -> call.id())).toMap,
      checkedReads,
      neutralized.groupMap(_._1)(_._2).view.mapValues(_.toSet).toMap
    )
  end read
end CheckedPaths
