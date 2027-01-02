package io.appthreat.php2atom.dataflow

import io.appthreat.php2atom.testfixtures.PhpCode2CpgFixture
import io.shiftleft.semanticcpg.language.*
import io.appthreat.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.utils.Limits

class IntraMethodDataflowTests extends PhpCode2CpgFixture(runOssDataflow = true):
  "flows from parameters to corresponding identifiers should be found" in {
      val cpg = code("""<?php
        |function runShell($cmd) {
        |  system($cmd);
        |}
        |""".stripMargin)

      cpg.identifier.name("cmd").reachableBy(cpg.parameter.name("cmd")).size shouldBe 1
  }

  "flows between function calls should be found" in {
      val cpg = code("""<?php
        |function Foo() {
        |  $my_input = input();
        |  sink($my_input);
        |}
        |""".stripMargin)

      val source = cpg.call("input")
      val sink   = cpg.call("sink")
      val flows  = sink.reachableByFlows(source)

      flows.size shouldBe 1
  }

  private def flowsThrough(snippet: String): Int =
    val cpg = code(snippet)
    cpg.call("sink").argument.reachableByFlows(cpg.call("input")).size

  private def calls(n: Int): String = (1 to n).map(i => s"$$a$i = clean('x$i');").mkString("\n")

  "a flow through a function should be found however many other call sites the function has" in {
      // 99 other calls are the last count at which the parameter is within `maxArgsToAllow`
      Seq(99, 100, 150).foreach { n =>
          flowsThrough(s"""<?php
            |function clean($$v) { return trim($$v); }
            |${calls(n)}
            |$$t = clean(input());
            |sink($$t);
            |""".stripMargin) shouldBe 1
      }
  }

  "a flow into a sink inside a function is followed to its callers up to the limit" in {
      def program(n: Int) = s"""<?php
        |function run($$v) { sink($$v); }
        |${(1 to n).map(i => s"run('x$i');").mkString("\n")}
        |run(input());
        |""".stripMargin

      val limit = Limits.PhpAlternatives
      flowsThrough(program(limit - 1)) shouldBe 1
      // one argument more than the limit over all the callers: the walk has no call site to
      // return to
      flowsThrough(program(limit)) shouldBe 0
  }

  "a read of a computed value should take its value from it" in {
      Seq(
        "$a = input(); sink($a[\"b\"][\"c\"]);",
        "$a = input(); sink($a[\"b\"][\"c\"][\"d\"]);",
        "sink(input()[\"a\"][\"b\"]);",
        "$o = input(); sink($o->a->b);",
        "$o = input(); sink($o?->a?->b);",
        "$o = input(); sink($o->a[\"b\"]);",
        "$o = input(); sink($o[\"a\"]->b);",
        "$t = explode(\",\", input())[1]; sink($t);",
        "sink(json_decode(input())->cmd);",
        "function f() { return array(\"a\" => input()); } sink(f()[\"a\"]);",
        "sink((input() ?? [])[\"b\"]);",
        "$a = input(); sink(($x ? $a : [])[\"b\"]);",
        "$a = input(); sink(((array) $a)[\"b\"]);",
        "$a = input(); sink(\"ls {$a['b']['c']}\");"
      ).foreach { body =>
          withClue(body)(flowsThrough(s"<?php\n$body\n") shouldBe 1)
      }
  }

  "a two-level read through a copy should take its value from the copied value" in {
      flowsThrough(
        """<?php
          |$a = input();
          |sink($a["u"]["name"]);
          |""".stripMargin
      ) shouldBe 1
  }

  "a read of a computed value should not connect unrelated values" in {
      Seq(
        "$a = [\"x\" => [\"y\" => \"ls\"]]; $k = input(); sink($a[\"x\"][\"y\"]);",
        "$a = input(); $ab = [\"x\" => [\"y\" => \"ls\"]]; sink($ab[\"x\"][\"y\"]);",
        "$ab = input(); $a = [\"x\" => [\"y\" => \"ls\"]]; sink($a[\"x\"][\"y\"]);",
        "$y = input(); $c = [\"x\" => [\"y\" => \"ls\"]]; sink($c[\"x\"][\"y\"]);",
        "function f($s) { return array(\"a\" => \"ls\"); } sink(f(\"x\")[\"a\"]); input();"
      ).foreach { body =>
          withClue(body)(flowsThrough(s"<?php\n$body\n") shouldBe 0)
      }
  }

  "a flow through a function should be found however many return statements it has" in {
      // one statement returns the argument, the others a constant: 99, 100 and 101 in total
      Seq(99, 100, 101).foreach { n =>
        val constants =
            (1 until n).map(i => s"  if ($$m == $i) return 'c$i';").mkString("\n")
        withClue(s"$n returns") {
            flowsThrough(s"""<?php
              |function pick($$v, $$m) {
              |$constants
              |  return $$v;
              |}
              |sink(pick(input(), 0));
              |""".stripMargin) shouldBe 1
        }
      }
  }

  "an argument of a function whose result does not depend on it should not reach a sink" in {
      flowsThrough("""<?php
        |function strip($v) { return "x"; }
        |sink(strip(input()));
        |""".stripMargin) shouldBe 0
  }

  "a value reaching a sink from many calls should not be lost to the number of them" in {
      val functions = (1 to 120).map(i => s"function f$i() { return 'c$i'; }").mkString("\n")
      val calls     = (1 to 120).map(i => s"f$i()").mkString(" . ")

      flowsThrough(s"""<?php
        |$functions
        |function read() { return input(); }
        |sink($calls . read());
        |""".stripMargin) shouldBe 1
  }
end IntraMethodDataflowTests
