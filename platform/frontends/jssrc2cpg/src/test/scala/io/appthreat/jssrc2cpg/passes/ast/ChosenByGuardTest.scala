package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.semanticcpg.language.*

/** Which values a guard has checked. A shape wrongly taken for a guard hides a flow, so the shapes
  * that check nothing matter as much as those that do.
  */
class ChosenByGuardTest extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private val Preamble =
      """const A = ['ls', 'du'];
        |const B = new Set(['cat']);
        |""".stripMargin

  /** One graph for a whole table, with a file per shape. */
  private def graph(shapes: Seq[(String, String)]): Cpg =
    val sources = shapes.zipWithIndex.map { case ((preamble, body), i) =>
        s"$preamble\nexport function run(names, keep, jobs, input) {\n$body\n}\n" -> s"f$i.js"
    }
    tagged(sources.tail.foldLeft(code(sources.head._1, sources.head._2)) {
        case (cpg, (source, file)) => cpg.moreCode(source, file)
    })

  private def program(body: String, preamble: String = Preamble): Cpg =
      graph(Seq(preamble -> body))

  /** The checked calls of a file, and the checked variables read within its `exec` calls. */
  private def checked(cpg: Cpg, file: String = "f0.js"): Set[String] =
      (cpg.tag.name("sanitizer").call.filter(_.method.filename == file).code.l ++
          cpg.tag.name("sanitizer").identifier.filter(_.method.filename == file)
              .filter(_.inAstMinusLeaf.isCall.name("exec").nonEmpty).name.l).toSet

  private def guardsExec(cpg: Cpg, file: String): Boolean =
      checked(cpg, file).exists(Set("names", "input", "job", "jobs"))

  private def guardsExec(body: String): Boolean = guardsExec(program(body), "f0.js")

  private def chooses(cpg: Cpg, index: Int, expression: String): Boolean =
      checked(cpg, s"f$index.js").contains(expression)

  private def choosing(expression: String): String = s"const out = $expression;\nexec(out);"

  "A value chosen by a guard" should {
      val admitted = Seq(
        "names.filter((n) => A.includes(n))",
        "names.find((n) => A.includes(n))",
        "names.findLast((n) => A.includes(n))",
        "names.filter(function (n) { return A.includes(n); })",
        "names.filter((n) => A.includes(n) || B.has(n))",
        "names.filter((n) => n.length > 0 && A.includes(n))",
        "names.filter((n) => A.includes(n.trim()))",
        "names.filter((n) => /^[a-z]+$/.test(n))",
        "names.filter((n) => Object.hasOwn({ ls: 1 }, n))",
        "names.filter((n) => { if (!n) return false; return A.includes(n); })",
        "names.filter((n) => !(!A.includes(n) && !B.has(n)))",
        "names[names.findIndex((n) => A.includes(n))]",
        "names.flatMap((n) => A.includes(n) ? [n] : [])",
        "names.flatMap((n) => !A.includes(n) ? [] : [n])",
        "names.flatMap((n) => B.has(n) ? [n, 'x'] : ['ls'])"
      )
      lazy val admits = graph(admitted.map(e => Preamble -> choosing(e)))
      admitted.zipWithIndex.foreach { (expression, i) =>
          s"be checked: $expression" in {
              chooses(admits, i, expression) shouldBe true
          }
      }

      val refused = Seq(
        "names.filter((n) => !A.includes(n))",
        "names.filter((n) => A.includes(n) || n.length > 3)",
        "names.filter((n) => n.startsWith('ls'))",
        "jobs.filter((j) => A.includes(j.kind))",
        "jobs.filter((j) => j.host === 'build-1')",
        "jobs.filter((u) => new URL(u).host === 'example.com')",
        "names.filter((n) => { if (keep) return true; return A.includes(n); })",
        "names.filter((n, i) => A.includes(i))",
        "names.filter((n, i) => A.includes(n) || i === 0)",
        "names.filter((n) => A.includes(input))",
        "names.filter((n, i, all) => all.includes(n))",
        "names.filter(async (n) => A.includes(n))",
        "names.filter((n) => { n = input; return A.includes(n); })",
        "names.filter(({ name }) => A.includes(name))",
        "names.filter((n) => /^a$/m.test(n))",
        "names.filter((n) => /^a|b$/.test(n))",
        "names.filter((n) => /^.*$/.test(n))",
        "names.filter((n) => /ls/.test(n))",
        "names.filter((n) => new RegExp('^a$', 'm').test(n))",
        "names.filter(keep)",
        "names.some((n) => A.includes(n))",
        "names[names.findIndex((n) => !A.includes(n))]",
        "names[names.findIndex((n) => A.includes(n)) + 1]",
        "jobs[names.findIndex((n) => A.includes(n))]",
        "names.flatMap((n) => A.includes(n) ? [n] : [input])",
        "names.flatMap((n) => A.includes(n) ? [] : [n])",
        "names.flatMap((n) => [n])",
        "names.flatMap((n) => A.includes(n) ? [n.command] : [])"
      )
      lazy val refuses = graph(refused.map(e => Preamble -> choosing(e)))
      refused.zipWithIndex.foreach { (expression, i) =>
          s"not be checked: $expression" in {
              chooses(refuses, i, expression) shouldBe false
          }
      }

      "leave the fallback of find unchecked" in {
          val cpg = program("const out = names.find((n) => A.includes(n)) || names[0];\nexec(out);")
          checked(cpg) shouldBe Set("names.find((n) => A.includes(n))")
      }
  }

  "A guard on a whole list" should {

      val bodiesChecked = Seq(
        "if (!names.every((n) => A.includes(n))) return;\nexec(names[0]);",
        "if (names.some((n) => !A.includes(n))) return;\nexec(names[0]);",
        "if (names.some((n) => A.indexOf(n) === -1)) return;\nexec(names[0]);",
        "if (names.some((n) => n !== 'ls' && n !== 'du')) return;\nexec(names[0]);",
        "const ok = names.every((n) => A.includes(n));\nif (ok) exec(names[0]);"
      )
      lazy val graphChecked = graph(bodiesChecked.map(Preamble -> _))
      bodiesChecked.zipWithIndex.foreach { (body, i) =>
          s"check it: $body" in {
              guardsExec(graphChecked, s"f$i.js") shouldBe true
          }
      }

      val bodiesUnchecked = Seq(
        "if (!names.some((n) => A.includes(n))) return;\nexec(names[0]);",
        "if (names.every((n) => !A.includes(n))) return;\nexec(names[0]);",
        "if (names.some((n) => !A.includes(n) && n.length > 3)) return;\nexec(names[0]);",
        "if (names.some((n) => { if (n) return !A.includes(n); })) return;\nexec(names[0]);",
        "if (!jobs.every((j) => j.host === 'build-1')) return;\nexec(jobs[0].command);",
        "if (!names.every((n) => A.includes(n))) console.error('no');\nexec(names[0]);",
        "if (!names.every((n) => A.includes(n))) return;\nnames.push(input);\nexec(names[1]);",
        "if (!names.every((n) => A.includes(n))) return;\nnames[0] = input;\nexec(names[0]);",
        "if (!A.includes(input)) return;\ninput = names[0];\nexec(input);",
        "let ok = A.includes(input);\nif (keep) ok = true;\nif (ok) exec(input);"
      )
      lazy val graphUnchecked = graph(bodiesUnchecked.map(Preamble -> _))
      bodiesUnchecked.zipWithIndex.foreach { (body, i) =>
          s"not check it: $body" in {
              guardsExec(graphUnchecked, s"f$i.js") shouldBe false
          }
      }

      "keep narrowing a check through its own value" in {
          guardsExec("let ok = A.includes(input);\nok = ok && keep;\nif (ok) exec(input);") shouldBe
              true
      }
  }

  "A host comparison" should {
      "speak for a URL" in {
          guardsExec(
            "const u = new URL(input);\nif (u.host !== 'example.com') return;\nexec(input);"
          ) shouldBe true
      }

      "not speak for another object's members" in {
          guardsExec(
            "const job = jobs[0];\nif (job.host !== 'build-1') return;\nexec(job.command);"
          ) shouldBe false
      }
  }

  "A constant list" should {
      val use = choosing("names.filter((n) => LIST.includes(n))")
      def listed(cpg: Cpg, index: Int): Boolean =
          chooses(cpg, index, "names.filter((n) => LIST.includes(n))")

      val constant = Seq(
        "const LIST = ['ls', 'du'];",
        "const LIST = Object.freeze(['ls']);",
        "const BASE = ['ls'];\nconst LIST = [...BASE, 'du'];",
        "const LS = 'ls';\nconst LIST = [LS];",
        "const LIST = Object.keys({ ls: run, du: run });",
        "const LIST = Object.values({ a: 'ls' });"
      )
      lazy val constantGraph = graph(constant.map(_ -> use))
      constant.zipWithIndex.foreach { (preamble, i) =>
          s"be taken for one: $preamble" in {
              listed(constantGraph, i) shouldBe true
          }
      }

      val other = Seq(
        "const LIST = [];\nexport function add(req) { LIST.push(req.query.x); }",
        "const LIST = ['ls'];\nexport function add(req) { LIST.push(req.query.x); }",
        "const LIST = ['ls'];\nexport function add(req) { LIST[1] = req.query.x; }",
        "const LIST = process.argv.slice(2);",
        "const LIST = ['ls', process.argv[2]].concat([]);",
        "const LIST = [process.argv];\nLIST.splice(0);",
        "let LIST = ['ls'];\nexport function set(v) { LIST = v; }",
        "const extra = location.hash;\nconst LIST = ['ls', extra];",
        "const extra = location.hash;\nconst LIST = new Set([extra]);",
        "const LIST = Object.values({ a: location.hash });",
        "const x = location.hash;\nconst LIST = Object.keys({ [x]: 1 });"
      )
      lazy val otherGraph = graph(other.map(_ -> use))
      other.zipWithIndex.foreach { (preamble, i) =>
          s"not be taken for one: $preamble" in {
              listed(otherGraph, i) shouldBe false
          }
      }

      "not be a parameter, whatever its name" in {
          guardsExec(
            "const check = (LIST) => { if (!LIST.includes(input)) return; exec(input); };"
          ) shouldBe false
      }

      "be imported from a module of the project" in {
          val cpg = tagged(
            code(
              """
            |import { PROGRAMS } from './lists';
            |export function run(names) {
            |  exec(names.filter((n) => PROGRAMS.includes(n)));
            |}
            |""".stripMargin,
              "a.js"
            ).moreCode("export const PROGRAMS = ['ls', 'du'];\n", "lists.js")
          )
          checked(cpg, "a.js") should contain("names.filter((n) => PROGRAMS.includes(n))")
      }

      "not be one that another module changes" in {
          val cpg = tagged(
            code(
              """
            |import { PROGRAMS } from './lists';
            |export function run(names) {
            |  exec(names.filter((n) => PROGRAMS.includes(n)));
            |}
            |""".stripMargin,
              "a.js"
            ).moreCode("export const PROGRAMS = ['ls'];\n", "lists.js").moreCode(
              "import { PROGRAMS } from './lists';\nexport function add(x) { PROGRAMS.push(x); }\n",
              "add.js"
            )
          )
          checked(cpg, "a.js") shouldBe empty
      }
  }

  "A constant compared with" should {
      val compare = "if (input === EXPECTED) exec(input);"
      lazy val compared = graph(
        Seq("const EXPECTED = 'ls';" -> compare, "const EXPECTED = location.hash;" -> compare)
      )

      "be a value the code fixes" in {
          guardsExec(compared, "f0.js") shouldBe true
      }

      "not be one that comes from outside" in {
          guardsExec(compared, "f1.js") shouldBe false
      }
  }
end ChosenByGuardTest
