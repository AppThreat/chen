package io.appthreat.ruby2atom.parsing

import io.appthreat.ruby2atom.testfixtures.RubyCode2CpgFixture
import io.shiftleft.semanticcpg.language.*

/** The per-run unknown-type report: instead of one warn log per offending node, the count is
  * aggregated per type.
  */
class UnknownTypeReportTests extends RubyCode2CpgFixture:

  "lowered node types leave an empty report (itblock included)" in {
      // it_block.rb contains two `itblock` nodes; they used to be counted as unknown
      // and now lower fully.
      val (cpg, unknowns) = fixtureWithReport("it_block")

      unknowns shouldBe Map.empty
      cpg.local.name.l should contain("items")
      cpg.literal.code.l should contain("1")
  }

  "rare syntax is read, and costs neither its file nor the rest of it" in {
      val (cpg, unknowns) = fixtureWithReport("rare_syntax")
      unknowns shouldBe Map.empty
      (cpg.method.isExternal(false).name.l should contain).allOf("latest", "described")
      (cpg.call.nameExact("<operator>.assignment").code.l should contain).allOf(
        "self.$first = 1",
        "encoding = __ENCODING__",
        "self.$total = 1"
      )
  }

  "files without unknown types produce an empty report" in {
      val (cpg, unknowns) = fixtureWithReport("safe_navigation", "percent_array")
      unknowns shouldBe Map.empty
      cpg.local.name.l should contain("names")
  }
end UnknownTypeReportTests
