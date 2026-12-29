package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.semanticcpg.language.*

/** A call is a predicate for what it returns, not for its name alone. */
class PredicateCallsTest extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  /** One graph for a whole table, with a file per call. */
  private def graph(calls: Seq[(String, String)]): Cpg =
    val sources = calls.zipWithIndex.map { case ((call, preamble), i) =>
        val body = s"export function run(x, y, list, el, check) {\n  const out = $call;\n}\n"
        s"$preamble\n$body" -> s"f$i.js"
    }
    tagged(sources.tail.foldLeft(code(sources.head._1, sources.head._2)) {
        case (cpg, (source, file)) => cpg.moreCode(source, file)
    })

  private def isTagged(cpg: Cpg, index: Int, call: String, tag: String): Boolean =
      cpg.tag.name(tag).call.filter(_.method.filename == s"f$index.js").code.l.contains(call)

  "A predicate" should {
      val predicates = Seq(
        "x.includes(y)"          -> "",
        "list.some(check)"       -> "",
        "list.every((v) => v)"   -> "",
        "new Set(list).has(y)"   -> "",
        "/a/.test(x)"            -> "",
        "isNaN(x)"               -> "",
        "includes(list, y)"      -> "import includes from 'lodash/includes';",
        "_.some(list, check)"    -> "import _ from 'lodash';",
        "Number.isFinite(x)"     -> "",
        "Number.isInteger(x)"    -> "",
        "Array.isArray(x)"       -> "",
        "Object.hasOwn(list, y)" -> "",
        "x.search(/a/)"          -> "",
        "test(x)"                -> "function test(v) { return v === 'a'; }",
        "includes(x)"            -> "const includes = (v) => v.length > 0;",
        "contains(x, y)"         -> "function contains(a, b) { return a.includes(b); }"
      )
      lazy val predicatesGraph = graph(predicates)
      predicates.zipWithIndex.foreach { case ((call, preamble), i) =>
          s"be tagged: $preamble $call" in {
              isTagged(predicatesGraph, i, call, "predicate") shouldBe true
          }
      }

      val others = Seq(
        "$(el).has('a')"            -> "import $ from 'jquery';",
        "$('ul').find('li').has(x)" -> "",
        "doc('ul').has('a')" -> "import * as cheerio from 'cheerio';\nconst doc = cheerio.load('<ul/>');",
        "test(x)"                          -> "function test(v) { return v; }",
        "includes(x)"                      -> "function includes(v) { return v; }",
        "contains(x)"                      -> "const contains = (v) => v;",
        "some(x)"                          -> "function some(v) { if (v) return true; return v; }",
        "every(check)"                     -> "import { every } from 'rxjs/operators';",
        "some(list, check)"                -> "import { some } from 'async';",
        "async.every(list, check)"         -> "import async from 'async';",
        "Promise.some(list, 1)"            -> "",
        "test('name', () => x)"            -> "",
        "x.test('name', 'no', () => true)" -> "",
        "cy.contains(x)"                   -> "",
        "includes(x, y)"                   -> "",
        "x.search(y)"                      -> ""
      )
      lazy val othersGraph = graph(others)
      others.zipWithIndex.foreach { case ((call, preamble), i) =>
          s"not be tagged: $preamble $call" in {
              isTagged(othersGraph, i, call, "predicate") shouldBe false
          }
      }

      "not be a method of the class that returns what it was given" in {
          val cpg = tagged(code(
            """
          |class Store {
          |  includes(v) { return v; }
          |  has(v) { return this.items.has(v); }
          |  run(x) { return this.includes(x) + this.has(x); }
          |}
          |""".stripMargin,
            "a.js"
          ))
          cpg.tag.name("predicate").call.code.l should contain("this.has(x)")
          cpg.tag.name("predicate").call.code.l should not contain "this.includes(x)"
      }
  }

  "A numeric builtin" should {
      val calls        = Seq("Number.parseInt(x, 10)", "Number.parseFloat(x)", "Math.floor(x)")
      lazy val numeric = graph(calls.map(_ -> ""))
      calls.zipWithIndex.foreach { (call, i) =>
          s"neutralise: $call" in {
              isTagged(numeric, i, call, "sanitizer") shouldBe true
          }
      }
  }

  "A lookup in a Map" should {
      lazy val maps = graph(
        Seq(
          "M.get(x)" -> "const M = new Map([['a', 'b']]);",
          "M.get(x)" -> "const M = new Map([['a', 'b']]);\nexport function put(v) { M.set('c', v); }"
        )
      )

      "return the code's own values" in {
          isTagged(maps, 0, "M.get(x)", "sanitizer") shouldBe true
      }

      "not once something else is put in it" in {
          isTagged(maps, 1, "M.get(x)", "sanitizer") shouldBe false
      }
  }
end PredicateCallsTest
