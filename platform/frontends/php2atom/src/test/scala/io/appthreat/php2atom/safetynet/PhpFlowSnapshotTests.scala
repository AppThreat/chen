package io.appthreat.php2atom.safetynet

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.php2atom.testfixtures.{BookshopFixture, Snapshot}
import io.appthreat.x2cpg.passes.taggers.{CdxPass, ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** Compares the tags and the data flows of the bookshop project with `safetynet/tags.txt` and
  * `safetynet/flows.txt`. The taggers run in the order atom runs them. A flow is compared with all
  * of its elements, so a change that keeps both ends but takes another way is seen too.
  */
class PhpFlowSnapshotTests extends BookshopFixture:

  private val Source = "framework-input"

  /** The categories of sinks that atom looks for by default and this project has. */
  private val Sinks = List("framework-output", "sql", "code-execution")

  private lazy val cpg: Cpg =
    val graph = bookshop()
    new CdxPass(graph).createAndApply()
    new EasyTagsPass(graph).createAndApply()
    new ChennaiTagsPass(graph).createAndApply()
    graph

  private def tagged(name: String): List[CfgNode] =
      cpg.all.collectAll[CfgNode].filter(_.tag.nameExact(name).nonEmpty).l

  /** The package names and component types that the SBOM gives an element. */
  private def fromSbom(node: AstNode): String =
    val names = node.tag.name.l.distinct.sorted
        .filter(name => name.startsWith("pkg:") || name.startsWith("comp-"))
    if names.isEmpty then "" else names.mkString(" {", ", ", "}")

  "the tags of the bookshop project" should {
      "be those of its snapshot, including the package names of the SBOM" in {
          Snapshot.check("tags.txt", tagLines(cpg))
      }
  }

  "the flows of the bookshop project" should {
      "take the paths of their snapshot" in {
          val lines = Sinks.flatMap { sink =>
            val flows = tagged(sink).iterator.reachableByFlows(tagged(Source).iterator).map(
              _.elements.map(node => describe(node) + fromSbom(node))
            ).toList
            // The number on the header line makes a flow that is reported twice differ from one that
            // is reported once.
            s"## $Source to $sink: ${flows.size} flows" ::
                flows.map(elements =>
                    s"${elements.head} => ${elements.last}" :: elements.map("  " + _)
                ).sortBy(_.mkString("\n")).flatten
          }
          Snapshot.check("flows.txt", lines)
      }
  }
end PhpFlowSnapshotTests
