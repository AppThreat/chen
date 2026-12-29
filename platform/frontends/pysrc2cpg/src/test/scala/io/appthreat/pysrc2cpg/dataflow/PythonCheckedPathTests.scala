package io.appthreat.pysrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.pysrc2cpg.PySrc2CpgFixture
import io.appthreat.x2cpg.passes.taggers.ChennaiTagsPass
import io.shiftleft.semanticcpg.language.*

/** A sanitizer that only one branch calls does not hide the flow past the other branch. */
class PythonCheckedPathTests extends PySrc2CpgFixture(withOssDataflow = true):

  "a sanitizer declared in a tag config" should:
    lazy val cpg = code(
      """
        |import os
        |import shlex
        |
        |def run(name, quoted):
        |    if quoted:
        |        name = shlex.quote(name)
        |    os.system("ls " + name)
        |""".stripMargin,
      "a.py"
    )

    "not hide the path that does not call it" in:
      new ChennaiTagsPass(
        cpg,
        Some("""{"sanitizers": [{"name": "shell", "methods": [".*quote"]}]}""")
      ).createAndApply()
      cpg.call.name("quote").tag.name.toSet should contain("sanitizer")
      val flows = cpg.call.name("system").argument(1)
          .reachableByFlows(cpg.parameter.name("name")).l
      flows.filterNot(_.elements.exists(_.tag.name("sanitizer").nonEmpty)) should not be empty
end PythonCheckedPathTests
