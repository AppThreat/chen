package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.OverflowDbTestInstance
import io.shiftleft.codepropertygraph.generated.NodeTypes
import io.shiftleft.codepropertygraph.generated.nodes.Call
import org.scalatest.matchers.should.Matchers.*
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.*

import scala.collection.mutable
import scala.util.Random

class SharedPathTests extends AnyWordSpec:

  private val graph = OverflowDbTestInstance.create
  private val calls = Vector.fill(6)((graph + NodeTypes.CALL).asInstanceOf[Call])

  private def element(random: Random): PathElement =
      PathElement(
        calls(random.nextInt(calls.size)),
        List.fill(random.nextInt(2))(calls(random.nextInt(2))),
        isOutputArg = random.nextInt(4) == 0
      )

  private def compare(path: SharedPath, vector: Vector[PathElement], random: Random): Unit =
    path.length shouldBe vector.length
    path.isEmpty shouldBe vector.isEmpty
    path.headOption shouldBe vector.headOption
    path.lastOption shouldBe vector.lastOption
    path.toVector shouldBe vector
    path.iterator.toVector shouldBe vector
    path.lift(1) shouldBe vector.lift(1)
    path shouldBe vector
    path.hashCode shouldBe vector.hashCode
    SharedPath.from(vector) shouldBe path
    val node = calls(random.nextInt(calls.size))
    path.indexWhere(_.node == node) shouldBe vector.indexWhere(_.node == node)
    path.exists(_.node == node) shouldBe vector.exists(_.node == node)
    for count <- Seq(-1, 0, 1, random.nextInt(vector.size + 1), vector.size, vector.size + 1) do
      path.firstElements(count) shouldBe vector.take(count)
      path.sizeCompare(count).sign shouldBe vector.sizeCompare(count).sign

  "a shared path" should {
      "be empty without elements" in {
          compare(SharedPath.Empty, Vector.empty, new Random(1))
          (SharedPath.from(Nil) should be).theSameInstanceAs(SharedPath.Empty)
          an[NoSuchElementException] should be thrownBy SharedPath.Empty.head
          an[UnsupportedOperationException] should be thrownBy SharedPath.Empty.tail
      }

      "read like a vector with the same elements" in {
          for seed <- 1 to 50 do
            val random = new Random(seed)
            // each step goes on from any of the paths so far, so that paths share their ends
            val known = mutable.ArrayBuffer(SharedPath.Empty -> Vector.empty[PathElement])
            for _ <- 1 to 80 do
              val (path, vector) = known(math.max(random.nextInt(known.size), known.size - 3))
              val added          = element(random)
              known += (added :: path) -> (added +: vector)
            known.foreach((path, vector) => compare(path, vector, random))
            for (path, vector) <- known; (other, otherVector) <- known do
              (path == other) shouldBe (vector == otherVector)
      }

      "have its part from an element on replaced" in {
          for seed <- 1 to 300 do
            val random      = new Random(seed)
            def some        = Vector.fill(random.nextInt(12))(element(random))
            val (walk, end) = (some, some)
            val endPath     = SharedPath.from(end)
            val path        = walk.foldRight(endPath)(_ :: _)
            val node        = calls(random.nextInt(calls.size))
            val index       = walk.indexWhere(_.node == node)
            val found       = path.findBefore(endPath)(_.node == node)
            // an element of `end` does not count
            if index < 0 then (found should be).theSameInstanceAs(endPath)
            else found shouldBe path.drop(index)
            val other = some
            path.replaceFrom(found, SharedPath.from(other)) shouldBe
                (if index < 0 then walk else walk.take(index)) ++ other
      }

      "share the end it is built on" in {
          val end  = SharedPath.from(Vector.fill(5)(element(new Random(3))))
          val path = element(new Random(4)) :: end
          (path.tail should be).theSameInstanceAs(end)
      }

      "be compared and hashed without a deep recursion" in {
          val random   = new Random(5)
          val elements = Vector.fill(200000)(element(random))
          val path     = SharedPath.from(elements)
          path shouldBe SharedPath.from(elements)
          path.hashCode shouldBe elements.hashCode
          path.replaceFrom(SharedPath.Empty, path).length shouldBe 2 * elements.length
      }
  }
end SharedPathTests
