package io.appthreat.x2cpg.passes.frontend

import io.appthreat.x2cpg.passes.frontend.AstCacheStore.{CacheKey, ParsedUnit}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.BatchedUpdate
import overflowdb.BatchedUpdate.DiffGraphBuilder
import overflowdb.util.DiffTool

import java.nio.file.Files
import scala.jdk.CollectionConverters.*

class SharedValuesTests extends AnyWordSpec with Matchers:

  /** A new string on every call, as a parser makes one. */
  private def text(s: String): String = new String(s.toCharArray)

  /** Every kind of node a frontend adds, each value in a string of its own. */
  private def file(): DiffGraphBuilder =
    val name = text("name")
    def t    = text("a.Type")
    val nodes = List(
      NewMethod().name(name).fullName(text("a.name")).filename(text("a.php")).signature(text("s"))
          .code(text("code")).lineNumber(1000).columnNumber(2000),
      NewCall().name(text("name")).methodFullName(text("a.name")).signature(text("s"))
          .dispatchType(text("STATIC_DISPATCH")).typeFullName(t).code(text("name()"))
          .lineNumber(1000),
      NewIdentifier().name(text("name")).typeFullName(t).code(text("$name")).argumentName(
        text("arg")
      ).possibleTypes(IndexedSeq(text("p"))),
      NewLiteral().typeFullName(t).code(text("'x'")),
      NewBlock().typeFullName(t),
      NewFieldIdentifier().canonicalName(text("name")).code(text("name")),
      NewLocal().name(text("name")).typeFullName(t).code(text("$name")).closureBindingId(text("b")),
      NewMember().name(text("name")).typeFullName(t).code(text("$name")),
      NewTypeRef().typeFullName(t).code(t),
      NewMethodRef().typeFullName(t).methodFullName(text("a.name")).code(text("ref")),
      NewMethodReturn().typeFullName(t).code(text("RET")).evaluationStrategy(text("BY_VALUE")),
      NewMethodParameterIn().name(text("name")).typeFullName(t).code(text("$name")).index(1),
      NewControlStructure().controlStructureType(text("IF")).parserTypeName(text("If"))
          .code(text("if")),
      NewTypeDecl().name(text("Type")).fullName(t).filename(text("a.php")).code(text("class")),
      NewTag().name(text("tag")).value(text("value")),
      NewReturn().code(text("return")),
      NewNamespaceBlock().name(text("a")).fullName(text("a")).filename(text("a.php")),
      NewComment().code(text("// c"))
    )
    val diff = new DiffGraphBuilder
    nodes.foreach(diff.addNode)
    val List(method, call, identifier) = nodes.take(3): @unchecked
    diff.addEdge(method, call, EdgeTypes.CONTAINS)
    diff.addEdge(call, identifier, EdgeTypes.ARGUMENT)
    diff
  end file

  private def graphOf(diffs: DiffGraphBuilder*): Cpg =
    val cpg = Cpg.emptyCpg
    diffs.foreach(BatchedUpdate.applyDiff(cpg.graph, _))
    cpg

  "SharedValues" should:
    "leave every property of the graph as it is" in:
      val shared = new SharedValues
      val first  = file()
      val second = file()
      shared.shareIn(first)
      shared.shareIn(second)
      val differences =
          DiffTool.compare(graphOf(file(), file()).graph, graphOf(first, second).graph).asScala
      withClue(differences.mkString("\n"))(differences shouldBe empty)

    "keep one string for equal values of different files and properties" in:
      val shared = new SharedValues
      val diffs  = List(file(), file())
      diffs.foreach(shared.shareIn)
      val cpg = graphOf(diffs*)
      cpg.call.size shouldBe 2
      val names =
          cpg.call.name.l ++ cpg.method.name ++ cpg.identifier.name ++ cpg.fieldAccess.code ++
              cpg.local.name
      names.toSet shouldBe Set("name")
      names.foreach(_ should be theSameInstanceAs names.head)
      val List(types, others) = cpg.identifier.l.map(_.possibleTypes): @unchecked
      types shouldBe IndexedSeq("p")
      (types should be).theSameInstanceAs(others)

  "AstCacheStore" should:
    for fragments <- List(false, true) do
      s"share the values of parsed and of cached files, fragments = $fragments" in:
        val dir = Files.createTempDirectory("sharedvalues").toString
        def run(): Cpg =
          val store = new AstCacheStore(true, dir, false, useFragmentCache = fragments)
          graphOf(List("a", "b").map { part =>
            val diff = new DiffGraphBuilder
            val key  = CacheKey(part, part.getBytes)
            store.process(diff, part, Some(key), "", _ => (), Some(ParsedUnit(file())))
            diff
          }*)
        val expected = graphOf(file(), file())
        // the first run parses, the second one reads what the first has cached
        for cpg <- List(run(), run()) do
          val differences = DiffTool.compare(expected.graph, cpg.graph).asScala
          withClue(differences.mkString("\n"))(differences shouldBe empty)
          val List(one, other) = cpg.call.code.l: @unchecked
          (one should be).theSameInstanceAs(other)
end SharedValuesTests
