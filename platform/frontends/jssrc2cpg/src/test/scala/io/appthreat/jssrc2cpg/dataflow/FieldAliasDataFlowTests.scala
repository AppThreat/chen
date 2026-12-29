package io.appthreat.jssrc2cpg.dataflow

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.language.*

/** A field is not only read and written under its own name: a rest element holds the fields that
  * are not named, an accessor writes other fields, and one object can be held by two fields.
  */
class FieldAliasDataFlowTests extends DataFlowCodeToCpgSuite:

  /** The code of every `exec` argument that a value from the request reaches. */
  private def reached(statements: String, before: String = "", file: String = "a.js"): Set[String] =
    val cpg = code(
      s"""import { exec } from 'node:child_process';
         |import express from 'express';
         |const app = express();
         |${before.stripMargin}
         |app.get('/x', (req, res) => {
         |${statements.stripMargin}
         |});
         |""".stripMargin,
      file
    )
    def source = cpg.call.code("req\\.query\\.\\w+")
    def sink   = cpg.call.nameExact("exec").argument(1)
    sink.reachableByFlows(source).map(_.elements.last.code).toSet

  private val literal = "run({ shell: 'sh', cmd: req.query.c });"

  "a rest element of a parameter" should {

      def rest(function: String, call: String = literal): Set[String] = reached(call, function)

      "hold the fields that are not named" in {
          rest("function run({ shell, ...others }) { exec(others.cmd); }") shouldBe
              Set("others.cmd")
      }

      "hold a field that was written after the object was made" in {
          rest(
            "function save({ id, ...data }) { exec(data.cmd); }",
            "const dto = { id: 1 }; dto.cmd = req.query.c; save(dto);"
          ) shouldBe Set("data.cmd")
      }

      "hold them in a nested pattern" in {
          rest(
            "function run({ a: { b, ...others } }) { exec(others.cmd); }",
            "run({ a: { b: 'x', cmd: req.query.c } });"
          ) shouldBe Set("others.cmd")
      }

      "hold them in an arrow function, with a default and under another key" in {
          rest("const run = ({ shell, ...others }) => exec(others.cmd);") shouldBe
              Set("others.cmd")
          rest("function run({ shell = 'sh', ...others } = {}) { exec(others.cmd); }") shouldBe
              Set("others.cmd")
          rest("function run({ shell: s, ...others }) { exec(others.cmd); }") shouldBe
              Set("others.cmd")
      }

      "hold them next to a computed key" in {
          rest("function run({ [key]: s, ...others }) { exec(others.cmd); }") shouldBe
              Set("others.cmd")
      }

      "hold them in TypeScript" in {
          reached(
            literal,
            "function run({ shell, ...others }: any) { exec(others.cmd); }",
            "a.ts"
          ) shouldBe Set("others.cmd")
      }

      "not hold a field that is named" in {
          rest(
            "function run({ shell, ...others }) { exec(others.shell); }",
            "run({ shell: req.query.s, cmd: 'ls' });"
          ) shouldBe Set.empty[String]
      }

      "keep the fields apart" in {
          rest(
            "function run({ shell, ...others }) { exec(others.path); }"
          ) shouldBe Set.empty[String]
      }

      "hold the rest of an array" in {
          rest(
            "function run([a, ...others]) { exec(others[0]); }",
            "run(['x', req.query.c]);"
          ) shouldBe Set("others[0]")
      }
  }

  "a computed key of a pattern" should {

      "not name a field of a parameter" in {
          reached(
            "run({ cmd: req.query.c });",
            "function run({ [key]: v }) { exec(v); }"
          ) shouldBe Set("v")
      }

      "not name a field of a declaration" in {
          reached(
            "const o = { cmd: req.query.c }; const { [key]: v } = o; exec(v);"
          ) shouldBe Set("v")
      }
  }

  "a rest element outside a parameter" should {

      val made = "const o = { shell: 'sh', cmd: req.query.c };\n"

      "hold the fields that are not named in a declaration" in {
          reached(made + "const { shell, ...others } = o; exec(others.cmd);") shouldBe
              Set("others.cmd")
      }

      "hold them in an assignment pattern" in {
          reached(
            made + "let shell, others; ({ shell, ...others } = o); exec(others.cmd);"
          ) shouldBe Set("others.cmd")
      }

      "hold them in the head of a loop" in {
          reached(
            made + "for (const { shell, ...others } of [o]) exec(others.cmd);"
          ) shouldBe Set("others.cmd")
      }

      "not hold a field that is named" in {
          reached(
            """const o = { shell: req.query.s, cmd: 'ls' };
              |const { shell, ...others } = o; exec(others.shell);"""
          ) shouldBe Set.empty[String]
      }
  }

  "a field written by a setter" should {

      val command = "const j = new J(); j.command = req.query.c; run(j);"
      val run     = "function run(j) { exec(j._c); }\n"

      "be an unknown field" in {
          reached(command, run + "class J { set command(v) { this._c = v; } }") shouldBe Set("j._c")
      }

      "be an unknown field when the constructor writes it" in {
          reached(
            "run(new J(req.query.c));",
            run + "class J { constructor(v) { this.command = v; } set command(v) { this._c = v.trim(); } }"
          ) shouldBe Set("j._c")
      }

      "be an unknown field on an object literal" in {
          reached(
            "job.command = req.query.c; run(job);",
            run + "const job = { set command(v) { this._c = v; } };"
          ) shouldBe Set("j._c")
      }

      "be an unknown field when the setter is inherited" in {
          reached(
            command,
            run + "class B { set command(v) { this._c = v; } }\nclass J extends B {}"
          ) shouldBe Set("j._c")
      }

      "be an unknown field when the property is defined by a call" in {
          reached(
            "const j = {}; define(j); j.command = req.query.c; run(j);",
            run + """function define(o) {
                    |  Object.defineProperty(o, 'command', { set(v) { this._c = v; } });
                    |}"""
          ) shouldBe Set("j._c")
      }

      "be an unknown field when a method reads it" in {
          reached(
            "const t = new Temp(); t.celsius = req.query.c; report(t);",
            "class Temp { set celsius(v) { this.f = v; } }\nfunction report(t) { exec(t.f); }"
          ) shouldBe Set("t.f")
      }

      "be an unknown field in an injected service" in {
          reached(
            "new Svc(new Repo()).go(req.query.c);",
            """class Repo { private last = ''; set query(q: string) { this.last = q; } flush() { exec(this.last); } }
              |class Svc { constructor(private repo: Repo) {} go(v: string) { this.repo.query = v; this.repo.flush(); } }""",
            "a.ts"
          ) shouldBe Set("this.last")
      }

      "leave the fields of an object without one apart" in {
          reached(
            "const o = {}; o.other = req.query.c; exec(o._c);",
            "class J { set command(v) { this._c = v; } }"
          ) shouldBe Set.empty[String]
      }
  }

  "an object held by two fields" should {

      val filled = "import { fillIn } from 'filler';"

      "be read through either of them" in {
          reached(
            "const o = { inner: {} }; o.other = o.inner; fillIn(o.other, req.query.c); exec(pick(o).v);",
            filled + "\nfunction pick(o) { return o.inner; }"
          ) shouldBe Set("pick(o).v")
      }

      "be read through either field that got the same value" in {
          reached(
            "const s = {}; const o = {}; o.a = s; o.b = s; fillIn(o.a, req.query.c); exec(pick(o).v);",
            filled + "\nfunction pick(o) { return o.b; }"
          ) shouldBe Set("pick(o).v")
          reached(
            "const s = {}; const o = { a: s, b: s }; fillIn(o.a, req.query.c); exec(pick(o).v);",
            filled + "\nfunction pick(o) { return o.b; }"
          ) shouldBe Set("pick(o).v")
      }

      "leave the fields apart when nothing writes through them" in {
          reached(
            "const s = 'ls'; const o = {}; o.a = req.query.c; o.b = s; exec(o.b);"
          ) shouldBe Set.empty[String]
      }
  }
end FieldAliasDataFlowTests
