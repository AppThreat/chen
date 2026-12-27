package io.appthreat.c2cpg.dataflow

import io.appthreat.c2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.language.*

/** A read from a value that no variable names: a call's result, or another read. */
class ComputedBaseReadTests extends DataFlowCodeToCpgSuite:

  private val cpg = code(
    """
      |struct msg { struct msg *next; char *text; };
      |char *getenv(const char *name);
      |struct msg *receive(void);
      |void sink(char c);
      |void sink_text(char *s);
      |void from_call_result(void) { sink(getenv("A")[0]); }
      |void from_member_chain(void) { sink_text(receive()->next->text); }
      |void unrelated(struct msg *kept) { receive(); sink_text(kept->next->text); }
      |""".stripMargin,
    "reads.c"
  )

  private def flows(method: String, source: String) =
      cpg.method.nameExact(method).call.name("sink.*").argument
          .reachableByFlows(cpg.call.nameExact(source)).l

  "a read from a computed value" should {
      "take its value from a call's result" in {
          flows("from_call_result", "getenv") should not be empty
      }

      "take its value from another read" in {
          flows("from_member_chain", "receive") should not be empty
      }

      "not take its value from a call beside it" in {
          flows("unrelated", "receive") shouldBe empty
      }
  }
end ComputedBaseReadTests
