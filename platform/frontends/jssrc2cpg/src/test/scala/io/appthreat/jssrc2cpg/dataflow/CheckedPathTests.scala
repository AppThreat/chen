package io.appthreat.jssrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.ChennaiTagsPass
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.{ICallResolver, NoResolve}
import overflowdb.BatchedUpdate

/** Between two places the engine keeps a path for each set of checks that no other path undercuts,
  * so a consumer that drops checked paths still sees the unchecked ones.
  */
class CheckedPathTests extends DataFlowCodeToCpgSuite:

  private given ICallResolver = NoResolve

  private def tagged(source: String): Cpg =
    val cpg = code(source)
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private def flowsTo(cpg: Cpg, sink: String): List[Path] =
      cpg.call.nameExact(sink).argument(1).reachableByFlows(
        cpg.call.code("req\\.query\\.[a-z]+")
      ).l

  private def names(path: Path): Set[String] =
      path.elements.collect { case call: Call => call.name }.toSet

  private def has(node: AstNode, tag: String): Boolean = node.tag.name(tag).nonEmpty

  /** Whether a path goes through no predicate and no sanitizer call, and takes no step from one
    * argument of a predicate to another, as atom judges it.
    */
  private def isUnchecked(path: Path): Boolean =
    def predicateOf(node: AstNode): Option[Call] = node match
      case expression: Expression => expression.inCall.find(has(_, "predicate"))
      case _                      => None
    !path.elements.exists(e => has(e, "predicate") || has(e, "sanitizer")) &&
    !path.elements.sliding(2).exists {
        case List(a, b) => predicateOf(a).exists(predicateOf(b).contains)
        case _          => false
    }

  "a path through a check" should {
      val cpg = tagged("""
          |function filtered(req) {
          |  const names = req.query.names.split(',');
          |  const listings = names.filter((name) => name.startsWith('ls'));
          |  exec(listings[0]);
          |}
          |function sorted(req) {
          |  const names = req.query.names.split(',');
          |  names.sort((a, b) => a.localeCompare(b));
          |  run(names[0]);
          |}
          |function some(req) {
          |  const names = req.query.names.split(',');
          |  if (names.some((name) => name.length > 40)) {
          |    log('a long name');
          |  }
          |  spawn(names[0]);
          |}
          |function sliced(req) {
          |  const name = req.query.name;
          |  const colon = name.indexOf(':');
          |  execFile(name.slice(colon + 1));
          |}
          |function numbered(req) {
          |  let id = req.query.id;
          |  if (req.query.numeric) {
          |    id = parseInt(id, 10);
          |  }
          |  execSync(`kill ${id}`);
          |}
          |""".stripMargin)

      "not hide an unchecked path through `filter`" in {
          flowsTo(cpg, "exec").filter(isUnchecked) should not be empty
      }

      "not hide an unchecked path through `sort`" in {
          flowsTo(cpg, "run").filter(isUnchecked) should not be empty
      }

      "not hide an unchecked path around `some`" in {
          flowsTo(cpg, "spawn").filter(isUnchecked) should not be empty
      }

      "not hide an unchecked path around `indexOf`" in {
          flowsTo(cpg, "execFile").filter(isUnchecked) should not be empty
      }

      "not hide an unchecked path around a conditional `parseInt`" in {
          flowsTo(cpg, "execSync").filter(isUnchecked) should not be empty
      }
  }

  "a value read beside the check of it" should {
      val cpg = tagged("""
          |const NAMES = ['ls', 'du'];
          |function found(req) {
          |  const names = req.query.names.split(',');
          |  const used = names.find((name) => NAMES.includes(name)) || names[0];
          |  run(used);
          |}
          |""".stripMargin)

      "keep its path" in {
          flowsTo(cpg, "run").filter(isUnchecked) should not be empty
      }
  }

  private def tag(cpg: Cpg, call: String, tags: String*): Unit =
    val diff = new BatchedUpdate.DiffGraphBuilder
    tags.foreach(t => cpg.call.nameExact(call).newTagNode(t).store()(using diff))
    BatchedUpdate.applyDiff(cpg.graph, diff)

  private val branches = """
      |function f(req) {
      |  let link = req.query.link;
      |  if (req.query.html) {
      |    link = purify(link);
      |  } else {
      |    link = encode(link.trim().slice(1));
      |  }
      |  assign(link);
      |}
      |""".stripMargin

  "paths through sanitizers of different categories" should {
      val cpg = code(branches)
      tag(cpg, "purify", "sanitizer", "sanitizer-xss")
      tag(cpg, "encode", "sanitizer", "sanitizer-redirect")

      "both be kept" in {
          val kept = flowsTo(cpg, "assign").map(names)
          kept.filter(n => n("purify") && !n("encode")) should not be empty
          kept.filter(n => n("encode") && !n("purify")) should not be empty
      }

      "give way to a path that has none" in {
          val withThird = branches.replace(
            "  } else {",
            "  } else if (req.query.url) {"
          )
          val both = code(withThird)
          tag(both, "purify", "sanitizer", "sanitizer-xss")
          tag(both, "encode", "sanitizer", "sanitizer-redirect")
          val kept = flowsTo(both, "assign").filter(_.elements.head.code == "req.query.link")
          kept.size shouldBe 1
          names(kept.head) should contain noneOf ("purify", "encode")
      }
  }

  "a path through a call that a profile may treat as a check" should {
      val cpg = code("""
          |function f(req) {
          |  let id = req.query.id;
          |  if (req.query.strict) {
          |    id = validate(id.trim());
          |  }
          |  exec(id);
          |  unrelated();
          |}
          |""".stripMargin)

      "not hide the other path, also when the tag is added after a query" in {
          flowsTo(cpg, "exec").count(path => !names(path)("validate")) shouldBe 0

          // A tag node that other calls share, so that only an edge is added
          val diff = new BatchedUpdate.DiffGraphBuilder
          val node = NewTag().name("validation").value("")
          diff.addNode(node)
          diff.addEdge(cpg.call.nameExact("unrelated").head, node, EdgeTypes.TAGGED_BY)
          BatchedUpdate.applyDiff(cpg.graph, diff)
          val shared = cpg.tag.nameExact("validation").head
          flowsTo(cpg, "exec")
          val edge = new BatchedUpdate.DiffGraphBuilder
          edge.addEdge(cpg.call.nameExact("validate").head, shared, EdgeTypes.TAGGED_BY)
          BatchedUpdate.applyDiff(cpg.graph, edge)

          flowsTo(cpg, "exec").filter(path => !names(path)("validate")) should not be empty
      }
  }
end CheckedPathTests
