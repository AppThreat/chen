package io.appthreat.pysrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.toExtendedCfgNode
import io.appthreat.pysrc2cpg.PySrc2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** Container element typing must carry taint through iteration and subscripts, not only produce
  * pretty TYPE_FULL_NAMEs.
  */
class PythonContainerFlowTests extends PySrc2CpgFixture(withOssDataflow = true):

  "taint through iteration over an annotated list" should:
    "reach the sink inside the loop body" in:
      val cpg = code(
        """
            |import helpers
            |def handle(items: list[str]) -> None:
            |    for x in items:
            |        helpers.sink(x)
            |""".stripMargin,
        "forflow.py"
      )
      val source = cpg.parameter.name("items")
      val sink   = cpg.call.name("sink").argument
      sink.reachableByFlows(source).size should be >= 1

  "taint through subscript of an annotated dict" should:
    "reach the sink" in:
      val cpg = code(
        """
            |import helpers
            |def handle(mapping: dict[str, str], key: str) -> None:
            |    value = mapping[key]
            |    helpers.sink(value)
            |""".stripMargin,
        "indexflow.py"
      )
      val source = cpg.parameter.name("mapping")
      val sink   = cpg.call.name("sink").argument
      sink.reachableByFlows(source).size should be >= 1

  "taint through a read of a read" should:
    "reach the sink" in:
      val cpg = code(
        """
            |import helpers
            |def handle(spec: dict) -> None:
            |    name = spec["table"][-1]
            |    helpers.sink(name)
            |""".stripMargin,
        "nestedread.py"
      )
      val source = cpg.parameter.name("spec")
      val sink   = cpg.call.name("sink").argument
      sink.reachableByFlows(source).size should be >= 1
end PythonContainerFlowTests
