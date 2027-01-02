package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.OverflowDbTestInstance
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, NodeTypes, Properties}
import org.scalatest.matchers.should.Matchers.*
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.*

import scala.annotation.nowarn
import scala.collection.mutable
import scala.util.Random

/** Compares [[HeldTaskCompletion]] with [[ReferenceHeldTaskCompletion]] on random held tasks and
  * table entries: the cells of the sinks must hold the same entries in the same order.
  */
@nowarn(
  "cat=deprecation"
) // builds raw overflowdb nodes; setProperty is the only way without a diff graph
class HeldTaskCompletionEqualityTests extends AnyWordSpec:

  private type Table = Map[TaskFingerprint, List[TableEntry]]

  private case class Case(
    held: List[ReachableByTask],
    table: Table,
    sinks: List[Call],
    checkedPaths: CheckedPaths
  ):
    /** What a completion leaves in the cells that the engine reads afterwards. */
    def sinkCells(
      complete: (
        List[ReachableByTask],
        mutable.Map[TaskFingerprint, List[TableEntry]],
        CheckedPaths
      ) => Unit
    ): List[List[TableEntry]] =
      val results = mutable.Map.from(table)
      complete(held, results, checkedPaths)
      sinks.map(sink => results.getOrElse(TaskFingerprint(sink, Nil, 0), Nil))

    def completed: List[List[TableEntry]] =
        sinkCells(HeldTaskCompletion(_, _, _).completeHeldTasks())

    def expected: List[List[TableEntry]] =
        sinkCells(ReferenceHeldTaskCompletion.complete(_, _, _))
  end Case

  /** The sizes of a random case. */
  private case class Shape(nodes: Int, cells: Int, held: Int, entries: Int, tagged: Double)

  private val shapes = Vector(
    Shape(nodes = 6, cells = 4, held = 8, entries = 6, tagged = 0),
    Shape(nodes = 10, cells = 6, held = 25, entries = 15, tagged = 0),
    Shape(nodes = 12, cells = 6, held = 25, entries = 15, tagged = 0.3),
    Shape(nodes = 14, cells = 5, held = 30, entries = 60, tagged = 0.8),
    Shape(nodes = 40, cells = 12, held = 60, entries = 100, tagged = 0.1),
    Shape(nodes = 30, cells = 3, held = 40, entries = 150, tagged = 0)
  )

  // The last three make the text of one element the beginning of the text of another
  private val labels = Vector("x", "y", "x)", "x)-(1")

  private def randomCase(seed: Int): Case =
    val random = Random(seed)
    val shape  = shapes(seed % shapes.size)
    import random.nextInt
    def oneOf[T](from: collection.Seq[T]): T = from(nextInt(from.size))
    def happens(chance: Double): Boolean     = random.nextDouble() < chance

    val graph = OverflowDbTestInstance.create
    def node(kind: String, name: String): StoredNode =
      val created = graph + kind
      created.setProperty(Properties.NAME.name, name)
      created.asInstanceOf[StoredNode]
    val nodes  = Vector.tabulate(shape.nodes)(i => node(NodeTypes.CALL, s"n$i").asInstanceOf[Call])
    val calls  = Vector.tabulate(2)(i => node(NodeTypes.CALL, s"c$i").asInstanceOf[Call])
    val stacks = Vector(Nil, List(calls(0)), List(calls(1)), List(calls(1), calls(0)))

    def tag(at: Call, name: String): Unit =
        at --- EdgeTypes.TAGGED_BY --> node(NodeTypes.TAG, name)
    nodes.filter(_ => happens(shape.tagged)).foreach { at =>
        nextInt(8) match
          case 0 => tag(at, "predicate")
          case 1 => tag(at, "sanitizer")
          case 2 => tag(at, "validation")
          case 3 => tag(at, "encode")
          case _ =>
              tag(at, "sanitizer")
              (0 to nextInt(2)).foreach(_ => tag(at, s"sanitizer-${nextInt(7)}"))
              if happens(0.5) then at --- EdgeTypes.ARGUMENT --> oneOf(nodes)
              // An expression built on the result of the sanitizer. The order avoids cycles.
              val outer = nodes.take(nodes.indexOf(at))
              if outer.nonEmpty && happens(0.7) then oneOf(outer) --- EdgeTypes.AST --> at
    }

    // Paths share their elements, as those of the engine do, but not always
    val elements = Vector.fill(shape.nodes * 2)(
      PathElement(oneOf(nodes), oneOf(stacks), happens(0.7), happens(0.2), oneOf(labels))
    )
    def element: PathElement =
        if happens(0.8) then oneOf(elements) else oneOf(elements).copy(visible = happens(0.5))
    def at(cell: TaskFingerprint): PathElement =
        PathElement(cell.sink, cell.callSiteStack, happens(0.8), happens(0.1), oneOf(labels))
    def some(most: Int): Vector[PathElement] = Vector.fill(nextInt(most + 1))(element)

    val sinks = random.shuffle(nodes).take(2 + nextInt(2)).toList
    val roots = sinks.map(TaskFingerprint(_, Nil, 0))
    val cells = roots.toVector ++ Vector.fill(shape.cells)(
      if happens(0.3) then TaskFingerprint(oneOf(nodes), Nil, 0)
      else
        TaskFingerprint(
          oneOf(nodes),
          oneOf(stacks),
          nextInt(3),
          Option.when(happens(0.2))("field")
        )
    )

    val known = List.fill(shape.entries) {
        val cell = oneOf(cells)
        // Few starts, so that many paths share their ends
        cell -> TableEntry((oneOf(elements.take(4)) +: some(5)) :+ at(cell))
    }
    val held = List.fill(shape.held) {
        val parents = Vector.fill(nextInt(3))(oneOf(cells))
        val stack   = (oneOf(roots) +: parents) :+ oneOf(cells)
        // From the cell down to the sink, past the parents. Now and then one is left out.
        val path = stack.dropRight(1).reverse.filter(_ => happens(0.95))
            .flatMap(parent => some(2) :+ at(parent))
        ReachableByTask(TaskStack(stack.head, stack.tail*), SharedPath.from(path))
    }
    def withRepetitions[T](all: List[T]): List[T] =
        all.flatMap(one => if happens(0.1) then List(one, one) else List(one))

    Case(
      withRepetitions(held) ++ held.take(2),
      withRepetitions(known).groupMap(_._1)(_._2),
      sinks,
      CheckedPaths.forQuery(sinks, elements.take(4).map(_.node.asInstanceOf[Call]).toList)
    )
  end randomCase

  private val Cases = 4000

  "completing held tasks" should {
      "give the same entries in the same order as the plain version" in {
          var entries = 0
          (0 until Cases).foreach { seed =>
            val random   = randomCase(seed)
            val expected = random.expected
            entries += expected.map(_.size).sum
            withClue(s"seed $seed: ")(random.completed shouldBe expected)
          }
          entries should be > Cases
      }

      "be compared on cases that tell the order of equally long paths apart" in {
          def isWorse(path: Vector[PathElement], than: Vector[PathElement]): Boolean =
              path != than && !ReferenceHeldTaskCompletion.BestEntries.isBetter(path, than)
          val different = (0 until Cases / 10).count { seed =>
            val random = randomCase(seed)
            random.sinkCells(ReferenceHeldTaskCompletion.complete(_, _, _, isWorse)) !=
                random.expected
          }
          different should be > 100
      }
  }
end HeldTaskCompletionEqualityTests
