package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** Server-side sinks of a JavaScript project: code the `vm` module runs, calls on a database
  * handle, template sources, and requests of a server module.
  */
class JsSinkTagsTest extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private def codeTagged(cpg: Cpg, tag: String): List[String] =
      cpg.tag.name(tag).call.code.l.sorted

  "the vm module" should {

      "run computed code, or constant code that evaluates its context" in {
          val cpg = tagged(code(
            """
            |import vm from 'node:vm'
            |export function order(body: any, src: string) {
            |  const sandbox = { safeEval, lines: body.lines }
            |  vm.createContext(sandbox)
            |  vm.runInContext('safeEval(lines)', sandbox, { timeout: 2000 })
            |  vm.runInNewContext('a + 1', { a: body.a })
            |  vm.runInThisContext(src)
            |  vm.compileFunction(src, ['a'])
            |  return new vm.Script(src)
            |}
            |""".stripMargin,
            "order.ts"
          ))
          codeTagged(cpg, "code-execution") shouldBe List(
            "new vm.Script(src)",
            "vm.compileFunction(src, ['a'])",
            "vm.runInContext('safeEval(lines)', sandbox, { timeout: 2000 })",
            "vm.runInThisContext(src)"
          )
      }

      "be followed through require and named imports" in {
          val cpg = tagged(code(
            """
            |const vm = require('vm')
            |function run(code, ctx) { return vm.runInContext(code, ctx) }
            |""".stripMargin,
            "run.js"
          ).moreCode(
            """
            |import { runInNewContext, Script } from 'node:vm'
            |export function go(code: string) { runInNewContext(code); return new Script(code) }
            |""".stripMargin,
            "go.ts"
          ))
          codeTagged(cpg, "code-execution") shouldBe List(
            "new Script(code)",
            "runInNewContext(code)",
            "vm.runInContext(code, ctx)"
          )
      }

      "not tag constant code with nothing to read, or a Script of another module" in {
          val cpg = tagged(code(
            """
            |import vm from 'node:vm'
            |import Script from 'next/script'
            |export function f(src: string) {
            |  vm.runInThisContext('1 + 1', { filename: src })
            |  vm.runInNewContext('1 + 1', {})
            |  vm.runInNewContext('1 + 1')
            |  vm.createContext({ a: src })
            |  new vm.Script('1 + 1')
            |  return new Script(src)
            |}
            |""".stripMargin,
            "f.ts"
          ))
          codeTagged(cpg, "code-execution") shouldBe empty
      }
  }

  "a call on a database handle" should {

      "be a library call and no response output" in {
          val cpg = tagged(code(
            """
            |import * as db from '../data/mongodb'
            |export function like(req: any, res: any) {
            |  db.reviews.findOne({ _id: req.body.id })
            |  db.reviews.update({ _id: req.body.id }, {}).then((r: any) => res.json(r))
            |}
            |""".stripMargin,
            "routes/like.ts"
          ))
          val onDb = cpg.call.nameExact("findOne", "update", "then").l
          onDb.filter(_.tag.name("framework-output").nonEmpty).map(_.name) shouldBe empty
          codeTagged(cpg, "library-call").filter(_.startsWith("db.")).size shouldBe 2
          cpg.call.nameExact("then").tag.name.l shouldBe empty
          codeTagged(cpg, "framework-output") shouldBe List("res.json(r)")
      }
  }

  "a template engine" should {

      "compile a computed template source, however it is bound" in {
          val cpg = tagged(code(
            """
            |import ejs from 'ejs';
            |export async function profile(source: string) {
            |  const pug = (await import('pug')).default;
            |  pug.compile(source);
            |  return ejs.render(source, {});
            |}
            |""".stripMargin,
            "profile.ts"
          ))
          codeTagged(cpg, "template-injection") shouldBe List(
            "ejs.render(source, {})",
            "pug.compile(source)"
          )
      }

      "not tag a constant template or another compile" in {
          val cpg = tagged(code(
            """
            |import pug from 'pug';
            |import schema from 'ajv';
            |export function f(user: any, rules: any) {
            |  pug.compile('p hello');
            |  pug.compileFile(user.path);
            |  return schema.compile(rules);
            |}
            |""".stripMargin,
            "f.ts"
          ))
          codeTagged(cpg, "template-injection") shouldBe empty
      }
  }

  "a request of a module that imports a server framework" should {

      "be an SSRF sink" in {
          val cpg = tagged(code(
            """
            |import { type Request } from 'express';
            |export function upload(req: Request) { return fetch(req.body.url); }
            |""".stripMargin,
            "routes/upload.ts"
          ).moreCode(
            """
            |export function load(url: string) { return fetch(url); }
            |""".stripMargin,
            "src/client.ts"
          ))
          codeTagged(cpg, "ssrf") shouldBe List("req.body.url")
      }
  }
end JsSinkTagsTest
