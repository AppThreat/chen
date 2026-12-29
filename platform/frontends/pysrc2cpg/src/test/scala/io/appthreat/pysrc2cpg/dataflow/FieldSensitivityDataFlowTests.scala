package io.appthreat.pysrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.toExtendedCfgNode
import io.appthreat.pysrc2cpg.PySrc2CpgFixture
import io.shiftleft.semanticcpg.language.*

class FieldSensitivityDataFlowTests extends PySrc2CpgFixture(withOssDataflow = true):

  private def reached(code0: String): Set[String] =
    val cpg    = code(code0.stripMargin)
    def source = cpg.call.code("request\\.args")
    def sink   = cpg.call.name("system", "popen").argument.argumentIndex(1)
    sink.reachableByFlows(source).map(_.elements.last.code).toSet

  "each field of an object that another function filled is reached on its own" in {
      reached(
        """
          |import os
          |from flask import request
          |
          |def fill(options, title):
          |    options.title = title
          |    options.program = 'ls'
          |
          |def run_and_print(options):
          |    os.system(options.program)
          |    os.popen("echo " + options.title)
          |
          |def handler(options):
          |    fill(options, request.args)
          |    run_and_print(options)
          |"""
      ) shouldBe Set("\"echo \" + options.title")
  }

  "a field built from another one by a function of a library is reached" in {
      reached(
        """
          |import os
          |from flask import request
          |from filler import fill_in
          |
          |def handler(options):
          |    options.title = request.args
          |    fill_in(options)
          |    os.system(options.program)
          |"""
      ) shouldBe Set("options.program")
  }

  private def filledAndShown(classes: String): Set[String] =
      reached(
        s"""
           |import os
           |from flask import request
           |$classes
           |def fill(options, title):
           |    options.title = title
           |
           |def show(options):
           |    os.system(options.program)
           |
           |def handler(options):
           |    fill(options, request.args)
           |    show(options)
           |""".stripMargin
      )

  "an attribute that nothing writes is not reached" in {
      filledAndShown("") shouldBe Set.empty[String]
  }

  "an attribute that __getattr__ may answer from the others is reached" in {
      filledAndShown(
        """
          |class Options:
          |    def __getattr__(self, name):
          |        return "echo " + self.title
          |""".stripMargin
      ) shouldBe Set("options.program")
  }

end FieldSensitivityDataFlowTests
