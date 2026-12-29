package io.appthreat.jssrc2cpg.dataflow

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.language.*

/** A field is not only read and written under its own name: a rest element holds the fields that
  * are not named.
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
end FieldAliasDataFlowTests
