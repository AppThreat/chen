package io.appthreat.dataflowengineoss.queryengine

import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.util.concurrent.ForkJoinPool

class SourcesToStartingPointsTests extends AnyWordSpec with Matchers:

  "the number of threads that look for starting points" should {
      "be enough for a pool on a machine with one processor" in {
          val threads = SourcesToStartingPoints.numberOfThreads(1)
          threads shouldBe 1
          new ForkJoinPool(threads).shutdown()
      }

      "be half of the processors on other machines" in {
          List(2, 3, 4, 16).map(SourcesToStartingPoints.numberOfThreads) shouldBe List(1, 1, 2, 8)
      }
  }
